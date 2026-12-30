package scanner

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sync"

	"github.com/20TIET04/envguard/internal/gitutil"
)

type HistoryOptions struct {
	MaxCommits int
	NoIgnore   bool
	// WarnWriter receives non-fatal scan warnings. When nil, falls back to
	// the deprecated package-level WarningWriter (default os.Stderr).
	WarnWriter io.Writer
	// Workers controls bounded scanning concurrency (same rules as ScanOptions.Workers).
	Workers int
}

type historyBlobJob struct {
	content []byte
	paths   []gitutil.HistoryPath
}

// ScanHistory scans unique file blobs across Git commit history.
// If maxCommits > 0, scanning is limited to the most recent maxCommits commits.
func ScanHistory(dir string, maxCommits int) ([]Finding, error) {
	return ScanHistoryWithOptions(dir, HistoryOptions{MaxCommits: maxCommits})
}

func ScanHistoryWithOptions(dir string, opts HistoryOptions) ([]Finding, error) {
	workers, err := resolveWorkerCount(opts.Workers)
	if err != nil {
		return nil, err
	}
	sink := newWarnSink(opts.WarnWriter)

	if _, err := rejectSymlinkTarget(dir, false); err != nil {
		return nil, err
	}
	cleanDir := filepath.Clean(dir)
	dotGitInsp, err := discoverDotGit(cleanDir)
	if err != nil {
		return nil, err
	}
	if err := validateGitConfigForScan(dotGitInsp); err != nil {
		return nil, err
	}
	repoRoot, err := gitutil.RepoRoot(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("not a git repository: %w", err)
	}
	if _, err := rejectSymlinkTarget(repoRoot, false); err != nil {
		return nil, err
	}
	if err := rejectSymlinkDotGit(repoRoot); err != nil {
		return nil, err
	}
	if err := validateRepoRootAgainstDotGit(repoRoot, dotGitInsp); err != nil {
		return nil, err
	}

	blobs, err := gitutil.HistoryBlobs(repoRoot, opts.MaxCommits)
	if err != nil {
		return nil, err
	}

	var findings []Finding
	var scanErrs []error

	matcher := &IgnoreMatcher{}
	if !opts.NoIgnore {
		var mErr error
		matcher, mErr = loadIgnoreMatcherWithWarn(repoRoot, sink)
		if mErr != nil {
			scanErrs = append(scanErrs, mErr)
			matcher = &IgnoreMatcher{}
		}
	}
	rules := DefaultRules()

	activePathsBySHA := make(map[string][]gitutil.HistoryPath, len(blobs))
	shas := make([]string, 0, len(blobs))

	for _, b := range blobs {
		var active []gitutil.HistoryPath
		for _, hp := range b.Paths {
			if !opts.NoIgnore && matcher.Match(hp.Path) {
				continue
			}
			active = append(active, hp)
			if IsSensitiveEnvFile(hp.Path) {
				findings = append(findings, Finding{
					File:        hp.Path,
					Line:        0,
					RuleID:      "HYGIENE-HISTORY-ENV-FILE",
					Description: "Sensitive environment file found in Git commit history",
					Match:       hp.Path,
					Severity:    SeverityCritical,
					FixHint:     "Rotate all credentials in this file and scrub it from Git history using git-filter-repo.",
					Commit:      hp.Commit,
				})
			}
		}
		if len(active) == 0 {
			continue
		}
		activePathsBySHA[b.BlobSHA] = active
		shas = append(shas, b.BlobSHA)
	}

	if len(shas) > 0 {
		var mu sync.Mutex
		scanOpts := ScanOptions{NoIgnore: opts.NoIgnore, WarnWriter: opts.WarnWriter}

		processBlob := func(j historyBlobJob) {
			var localFindings []Finding
			var localErrs []error
			for _, hp := range j.paths {
				pathFindings, _, _, fErr := scanFileContentInternal(j.content, hp.Path, rules, scanOpts, IsSensitiveEnvFile(hp.Path), sink, false)
				if fErr != nil {
					localErrs = append(localErrs, fErr)
				}
				for i := range pathFindings {
					pathFindings[i].Commit = hp.Commit
				}
				localFindings = append(localFindings, pathFindings...)
			}
			if len(localFindings) > 0 || len(localErrs) > 0 {
				mu.Lock()
				findings = append(findings, localFindings...)
				scanErrs = append(scanErrs, localErrs...)
				mu.Unlock()
			}
		}

		usePool := workers > 1 && len(shas) > 1
		var jobCh chan historyBlobJob
		var wg sync.WaitGroup
		if usePool {
			poolSize := workers
			if len(shas) < poolSize {
				poolSize = len(shas)
			}
			jobCh = make(chan historyBlobJob)
			wg.Add(poolSize)
			for i := 0; i < poolSize; i++ {
				go func() {
					defer wg.Done()
					for j := range jobCh {
						processBlob(j)
					}
				}()
			}
		}

		batchErr := gitutil.ReadBlobsBatch(repoRoot, shas, func(sha string, size int64, r io.Reader) error {
			paths := activePathsBySHA[sha]
			if size == 0 || len(paths) == 0 {
				return nil
			}

			if size > maxFileSizeBytes {
				sample := make([]byte, 4096)
				n, readErr := io.ReadFull(r, sample)
				if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
					return fmt.Errorf("failed to inspect history blob %s (%s): %w", paths[0].Path, paths[0].Commit, readErr)
				}
				var oversizedFindings []Finding
				for _, hp := range paths {
					if shouldSkipOversizedBinary(hp.Path, sample[:n]) {
						continue
					}
					sink.warnf("skipping history file %s@%s (%d bytes exceeds %d byte limit)", hp.Path, shortCommit(hp.Commit), size, maxFileSizeBytes)
					f := oversizedFileFinding(hp.Path, size)
					f.Commit = hp.Commit
					oversizedFindings = append(oversizedFindings, f)
				}
				if len(oversizedFindings) > 0 {
					mu.Lock()
					findings = append(findings, oversizedFindings...)
					mu.Unlock()
				}
				return nil
			}

			content := make([]byte, size)
			if _, readErr := io.ReadFull(r, content); readErr != nil {
				return fmt.Errorf("failed to read history blob %s (%s): %w", paths[0].Path, paths[0].Commit, readErr)
			}

			job := historyBlobJob{content: content, paths: paths}
			if usePool {
				jobCh <- job
			} else {
				processBlob(job)
			}
			return nil
		})

		if usePool {
			close(jobCh)
			wg.Wait()
		}
		if batchErr != nil {
			scanErrs = append(scanErrs, batchErr)
		}
	}

	sortFindings(findings)
	return findings, errors.Join(scanErrs...)
}

func shortCommit(sha string) string {
	if len(sha) > 8 {
		return sha[:8]
	}
	return sha
}
