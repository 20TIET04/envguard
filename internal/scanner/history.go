package scanner

import (
	"bytes"
	"errors"
	"fmt"
	"io"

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
	repoRoot, err := gitutil.RepoRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("not a git repository: %w", err)
	}

	blobs, err := gitutil.HistoryBlobs(repoRoot, opts.MaxCommits)
	if err != nil {
		return nil, err
	}

	matcher := &IgnoreMatcher{}
	if !opts.NoIgnore {
		matcher = LoadIgnoreMatcher(repoRoot)
	}
	rules := DefaultRules()

	activePathsBySHA := make(map[string][]gitutil.HistoryPath, len(blobs))
	shas := make([]string, 0, len(blobs))

	var findings []Finding
	var scanErrs []error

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
			if _, isBin := prepareTextContent(sample[:n]); isBin {
				return nil
			}
			for _, hp := range paths {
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
		text, isBin := prepareTextContent(content)
		var extractedText []byte

		scanOpts := ScanOptions{NoIgnore: opts.NoIgnore}
		var blobErrs []error
		for _, hp := range paths {
			scanData := text
			if isBin {
				if !isTextExtensionPath(hp.Path) {
					continue
				}
				warnf("binary/NUL bytes detected in text-extension history file %s@%s; scanning extracted printable text", hp.Path, shortCommit(hp.Commit))
				if extractedText == nil {
					extractedText = extractPrintableText(content)
				}
				scanData = extractedText
			}

			var pathFindings []Finding

			if IsSensitiveEnvFile(hp.Path) {
				envFindings, envErr := checkUnsafeEnvFlagsReaderWithOptions(bytes.NewReader(scanData), hp.Path, scanOpts)
				pathFindings = append(pathFindings, envFindings...)
				if envErr != nil {
					blobErrs = append(blobErrs, envErr)
				}
			}

			if IsDockerComposeFile(hp.Path) {
				dcFindings, dcErr := CheckDockerComposeReaderWithOptions(bytes.NewReader(scanData), hp.Path, scanOpts)
				pathFindings = append(pathFindings, dcFindings...)
				if dcErr != nil {
					blobErrs = append(blobErrs, dcErr)
				}
			}

			fileFindings, fErr := scanReaderWithOptions(bytes.NewReader(scanData), hp.Path, rules, scanOpts)
			pathFindings = append(pathFindings, fileFindings...)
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
