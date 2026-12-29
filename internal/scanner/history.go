package scanner

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"github.com/20TIET04/envguard/internal/gitutil"
)

type HistoryOptions struct {
	MaxCommits int
	NoIgnore   bool
}

// ScanHistory scans unique file blobs across Git commit history.
// If maxCommits > 0, scanning is limited to the most recent maxCommits commits.
func ScanHistory(dir string, maxCommits int) ([]Finding, error) {
	return ScanHistoryWithOptions(dir, HistoryOptions{MaxCommits: maxCommits})
}

func ScanHistoryWithOptions(dir string, opts HistoryOptions) ([]Finding, error) {
	if _, err := rejectSymlinkTarget(dir, false); err != nil {
		return nil, err
	}
	cleanDir := filepath.Clean(dir)
	if err := rejectSymlinkDotGit(cleanDir); err != nil {
		return nil, err
	}
	repoRoot, err := gitutil.RepoRoot(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("not a git repository: %w", err)
	}
	if err := rejectSymlinkDotGit(repoRoot); err != nil {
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
		matcher, mErr = LoadIgnoreMatcher(repoRoot)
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

	batchErr := gitutil.ReadBlobsBatch(repoRoot, shas, func(sha string, size int64, r io.Reader) error {
		paths := activePathsBySHA[sha]
		if size == 0 || len(paths) == 0 {
			return nil
		}

		if size > maxFileSizeBytes {
			sample := make([]byte, 4096)
			n, err := io.ReadFull(r, sample)
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				return fmt.Errorf("failed to inspect history blob %s (%s): %w", paths[0].Path, paths[0].Commit, err)
			}
			for _, hp := range paths {
				if shouldSkipOversizedBinary(hp.Path, sample[:n]) {
					continue
				}
				warnf("skipping history file %s@%s (%d bytes exceeds %d byte limit)", hp.Path, shortCommit(hp.Commit), size, maxFileSizeBytes)
				f := oversizedFileFinding(hp.Path, size)
				f.Commit = hp.Commit
				findings = append(findings, f)
			}
			return nil
		}

		content, err := io.ReadAll(r)
		if err != nil {
			return fmt.Errorf("failed to read history blob %s (%s): %w", paths[0].Path, paths[0].Commit, err)
		}

		scanOpts := ScanOptions{NoIgnore: opts.NoIgnore}
		var blobErrs []error
		for _, hp := range paths {
			pathFindings, fErr := scanFileContentWithRules(content, hp.Path, rules, scanOpts, IsSensitiveEnvFile(hp.Path))
			if fErr != nil {
				blobErrs = append(blobErrs, fErr)
			}
			for i := range pathFindings {
				pathFindings[i].Commit = hp.Commit
			}
			findings = append(findings, pathFindings...)
		}
		return errors.Join(blobErrs...)
	})
	if batchErr != nil {
		scanErrs = append(scanErrs, batchErr)
	}

	return findings, errors.Join(scanErrs...)
}

func shortCommit(sha string) string {
	if len(sha) > 8 {
		return sha[:8]
	}
	return sha
}
