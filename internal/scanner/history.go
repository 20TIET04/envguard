package scanner

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"github.com/20TIET04/envguard/internal/gitutil"
)

// ScanHistory scans unique file blobs across Git commit history.
// If maxCommits > 0, scanning is limited to the most recent maxCommits commits.
func ScanHistory(dir string, maxCommits int) ([]Finding, error) {
	repoRoot, err := gitutil.RepoRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("not a git repository: %w", err)
	}

	blobs, err := gitutil.HistoryBlobs(repoRoot, maxCommits)
	if err != nil {
		return nil, err
	}

	matcher := LoadIgnoreMatcher(repoRoot)
	rules := DefaultRules()

	var filtered []gitutil.HistoryBlob
	blobBySHA := make(map[string]gitutil.HistoryBlob, len(blobs))
	shas := make([]string, 0, len(blobs))

	for _, b := range blobs {
		if matcher.Match(b.Path) {
			continue
		}
		filtered = append(filtered, b)
		blobBySHA[b.BlobSHA] = b
		shas = append(shas, b.BlobSHA)
	}

	var findings []Finding
	var scanErrs []error

	for _, b := range filtered {
		if IsSensitiveEnvFile(b.Path) {
			findings = append(findings, Finding{
				File:        b.Path,
				Line:        0,
				RuleID:      "HYGIENE-HISTORY-ENV-FILE",
				Description: "Sensitive environment file found in Git commit history",
				Match:       b.Path,
				Severity:    SeverityCritical,
				FixHint:     "Rotate all credentials in this file and scrub it from Git history using git-filter-repo.",
				Commit:      b.Commit,
			})
		}
	}

	batchErr := gitutil.ReadBlobsBatch(repoRoot, shas, func(sha string, size int64, r io.Reader) error {
		meta := blobBySHA[sha]
		if size == 0 {
			return nil
		}

		if size > maxFileSizeBytes {
			sample := make([]byte, 512)
			n, err := io.ReadFull(r, sample)
			if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				return fmt.Errorf("failed to inspect history blob %s (%s): %w", meta.Path, meta.Commit, err)
			}
			if _, isBin := prepareTextContent(sample[:n]); isBin {
				return nil
			}
			warnf("skipping history file %s@%s (%d bytes exceeds %d byte limit)", meta.Path, shortCommit(meta.Commit), size, maxFileSizeBytes)
			f := oversizedFileFinding(meta.Path, size)
			f.Commit = meta.Commit
			findings = append(findings, f)
			return nil
		}

		content, err := io.ReadAll(r)
		if err != nil {
			return fmt.Errorf("failed to read history blob %s (%s): %w", meta.Path, meta.Commit, err)
		}
		text, isBin := prepareTextContent(content)
		if isBin {
			return nil
		}

		var blobFindings []Finding
		var blobErrs []error

		if IsSensitiveEnvFile(meta.Path) {
			envFindings, envErr := checkUnsafeEnvFlagsReader(bytes.NewReader(text), meta.Path)
			blobFindings = append(blobFindings, envFindings...)
			if envErr != nil {
				blobErrs = append(blobErrs, envErr)
			}
		}

		if IsDockerComposeFile(meta.Path) {
			dcFindings, dcErr := CheckDockerComposeReader(bytes.NewReader(text), meta.Path)
			blobFindings = append(blobFindings, dcFindings...)
			if dcErr != nil {
				blobErrs = append(blobErrs, dcErr)
			}
		}

		fileFindings, fErr := scanReader(bytes.NewReader(text), meta.Path, rules)
		blobFindings = append(blobFindings, fileFindings...)
		if fErr != nil {
			blobErrs = append(blobErrs, fErr)
		}

		for i := range blobFindings {
			blobFindings[i].Commit = meta.Commit
		}
		findings = append(findings, blobFindings...)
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
