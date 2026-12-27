package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

const baselineSchemaVersion = 2

// BaselineEntry stores an auditable, secret-free fingerprint of a known finding.
type BaselineEntry struct {
	Fingerprint string   `json:"fingerprint"`
	RuleID      string   `json:"rule_id"`
	File        string   `json:"file"`
	Commit      string   `json:"commit,omitempty"`
	Severity    Severity `json:"severity"`
}

// Baseline represents a saved set of known findings so CI can fail only on new issues.
type Baseline struct {
	Version int             `json:"version"`
	Entries []BaselineEntry `json:"entries"`
}

// FindingFingerprint computes a stable, line-number-independent SHA-256 fingerprint.
// When an internal hash of the raw secret is present, it is used instead of the
// redacted Match so rotating/replacing a secret always produces a distinct fingerprint.
func FindingFingerprint(f Finding) string {
	material := f.secretHash
	if material == "" {
		material = f.Match
	}
	h := sha256.New()
	h.Write([]byte(f.RuleID))
	h.Write([]byte{0})
	h.Write([]byte(filepath.ToSlash(f.File)))
	h.Write([]byte{0})
	h.Write([]byte(material))
	h.Write([]byte{0})
	h.Write([]byte(f.Commit))
	return hex.EncodeToString(h.Sum(nil))
}

func BuildBaseline(findings []Finding) Baseline {
	entries := make([]BaselineEntry, 0, len(findings))
	for _, f := range findings {
		entries = append(entries, BaselineEntry{
			Fingerprint: FindingFingerprint(f),
			RuleID:      f.RuleID,
			File:        filepath.ToSlash(f.File),
			Commit:      f.Commit,
			Severity:    f.Severity,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].File != entries[j].File {
			return entries[i].File < entries[j].File
		}
		if entries[i].RuleID != entries[j].RuleID {
			return entries[i].RuleID < entries[j].RuleID
		}
		if entries[i].Commit != entries[j].Commit {
			return entries[i].Commit < entries[j].Commit
		}
		return entries[i].Fingerprint < entries[j].Fingerprint
	})
	return Baseline{
		Version: baselineSchemaVersion,
		Entries: entries,
	}
}

func WriteBaseline(path string, findings []Finding) error {
	cleanPath := filepath.Clean(path)
	if info, err := os.Lstat(cleanPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("security error: refusing to write baseline to symlink %s", path)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("security error: refusing to write baseline to non-regular file %s", path)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("failed to inspect baseline path %s: %w", path, err)
	}

	b := BuildBaseline(findings)
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to encode baseline: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(cleanPath)
	tmpFile, err := os.CreateTemp(dir, ".envguard-baseline.*.tmp")
	if err != nil {
		return fmt.Errorf("failed to write baseline to %s: %w", path, err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to write baseline to %s: %w", path, err)
	}
	if err := tmpFile.Chmod(0644); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to set permissions on baseline %s: %w", path, err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("failed to close baseline %s: %w", path, err)
	}
	if err := os.Rename(tmpPath, cleanPath); err != nil {
		return fmt.Errorf("failed to write baseline to %s: %w", path, err)
	}
	cleanup = false
	return nil
}

func LoadBaseline(path string) (Baseline, error) {
	data, err := readRegularFileLimited(path, maxFileSizeBytes)
	if err != nil {
		return Baseline{}, fmt.Errorf("failed to read baseline %s: %w", path, err)
	}
	var b Baseline
	if err := json.Unmarshal(data, &b); err != nil {
		return Baseline{}, fmt.Errorf("failed to parse baseline %s: %w", path, err)
	}
	if b.Version != baselineSchemaVersion {
		return Baseline{}, fmt.Errorf("unsupported baseline version %d in %s (regenerate with --write-baseline)", b.Version, path)
	}
	return b, nil
}

// FilterWithBaseline removes findings already accounted for in baseline using a
// multiset count so newly introduced duplicate secrets are still reported.
func FilterWithBaseline(findings []Finding, baseline Baseline) []Finding {
	if len(baseline.Entries) == 0 {
		return findings
	}
	counts := make(map[string]int, len(baseline.Entries))
	for _, e := range baseline.Entries {
		counts[e.Fingerprint]++
	}

	var remaining []Finding
	for _, f := range findings {
		fp := FindingFingerprint(f)
		if counts[fp] > 0 {
			counts[fp]--
			continue
		}
		remaining = append(remaining, f)
	}
	return remaining
}
