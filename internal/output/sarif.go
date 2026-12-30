package output

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/20TIET04/envguard/internal/sanitize"
	"github.com/20TIET04/envguard/internal/scanner"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version"`
	Rules          []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID               string        `json:"id"`
	ShortDescription sarifMessage  `json:"shortDescription"`
	Help             *sarifMessage `json:"help,omitempty"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             sarifMessage      `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysicalLocation `json:"physicalLocation"`
}

type sarifPhysicalLocation struct {
	ArtifactLocation sarifArtifactLocation `json:"artifactLocation"`
	Region           *sarifRegion          `json:"region,omitempty"`
}

type sarifArtifactLocation struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

func severityToSARIFLevel(s scanner.Severity) string {
	switch s {
	case scanner.SeverityCritical, scanner.SeverityHigh:
		return "error"
	case scanner.SeverityMedium:
		return "warning"
	default:
		return "note"
	}
}

func isWindowsDrivePrefix(s string) bool {
	return len(s) >= 2 &&
		((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) &&
		s[1] == ':' &&
		(len(s) == 2 || s[2] == '/')
}

func encodeSARIFURI(p string) string {
	isUNC := strings.HasPrefix(p, `\\`) && len(p) > 2 && p[2] != '?'
	norm := strings.ReplaceAll(filepath.ToSlash(p), `\`, "/")
	slash := sanitize.TerminalText(norm)

	if isUNC && strings.HasPrefix(slash, "//") {
		parts := strings.Split(slash[2:], "/")
		for i, part := range parts {
			parts[i] = url.PathEscape(part)
		}
		return "file://" + strings.Join(parts, "/")
	}

	if isWindowsDrivePrefix(slash) {
		parts := strings.Split(slash, "/")
		for i := 1; i < len(parts); i++ {
			parts[i] = url.PathEscape(parts[i])
		}
		return "file:///" + strings.Join(parts, "/")
	}

	parts := strings.Split(slash, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}

func PrintSARIF(findings []scanner.Finding, version string) error {
	return WriteSARIF(os.Stdout, findings, version)
}

func WriteSARIF(w io.Writer, findings []scanner.Finding, version string) error {
	seenRules := make(map[string]bool)
	rules := make([]sarifRule, 0)
	results := make([]sarifResult, 0, len(findings))

	for _, f := range findings {
		// Compute fingerprint from the original unsanitized finding to keep
		// partialFingerprints identical across releases.
		fp := scanner.FindingFingerprint(f)
		sf := sanitizeFindingForDisplay(f)

		if !seenRules[sf.RuleID] {
			seenRules[sf.RuleID] = true
			rule := sarifRule{
				ID:               sf.RuleID,
				ShortDescription: sarifMessage{Text: sf.Description},
			}
			if sf.FixHint != "" {
				rule.Help = &sarifMessage{Text: sf.FixHint}
			}
			rules = append(rules, rule)
		}

		msg := sf.Description
		if sf.Match != "" {
			msg = msg + " (match: " + sf.Match + ")"
		}
		if sf.Commit != "" {
			short := sf.Commit
			if len(short) > 8 {
				short = short[:8]
			}
			msg = msg + " [commit: " + short + "]"
		}

		loc := sarifPhysicalLocation{
			ArtifactLocation: sarifArtifactLocation{
				URI: encodeSARIFURI(f.File),
			},
		}
		if sf.Line > 0 {
			loc.Region = &sarifRegion{StartLine: sf.Line}
		}

		results = append(results, sarifResult{
			RuleID:    sf.RuleID,
			Level:     severityToSARIFLevel(sf.Severity),
			Message:   sarifMessage{Text: msg},
			Locations: []sarifLocation{{PhysicalLocation: loc}},
			PartialFingerprints: map[string]string{
				"primaryLocationLineHash": fp,
			},
		})
	}

	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "envguard",
						InformationURI: "https://github.com/20TIET04/envguard",
						Version:        version,
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}

// WriteSARIFFile writes SARIF 2.1.0 output atomically to a regular file,
// rejecting symlinked paths, symlinked ancestor directories, and non-regular
// targets (FIFOs, devices, directories).
func WriteSARIFFile(path string, findings []scanner.Finding, version string) error {
	if err := scanner.RejectSymlinkOutputPath(path); err != nil {
		return err
	}
	cleanPath := filepath.Clean(path)

	var buf bytes.Buffer
	if err := WriteSARIF(&buf, findings, version); err != nil {
		return fmt.Errorf("failed to encode sarif: %w", err)
	}

	dir := filepath.Dir(cleanPath)
	dirRoot, err := os.OpenRoot(dir)
	if err != nil {
		return fmt.Errorf("failed to open output directory for %s: %w", path, err)
	}
	defer dirRoot.Close()

	var tmpName string
	var tmpFile *os.File
	for attempt := 0; attempt < 16; attempt++ {
		var rnd [8]byte
		if _, err := rand.Read(rnd[:]); err != nil {
			return fmt.Errorf("failed to generate temporary sarif filename: %w", err)
		}
		candidate := ".envguard-sarif." + hex.EncodeToString(rnd[:]) + ".tmp"
		f, err := dirRoot.OpenFile(candidate, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err == nil {
			tmpName = candidate
			tmpFile = f
			break
		}
		if !os.IsExist(err) {
			return fmt.Errorf("failed to write sarif to %s: %w", path, err)
		}
	}
	if tmpFile == nil {
		return fmt.Errorf("failed to write sarif to %s: temporary filename collision", path)
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = dirRoot.Remove(tmpName)
		}
	}()

	if _, err := tmpFile.Write(buf.Bytes()); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to write sarif to %s: %w", path, err)
	}
	if err := tmpFile.Chmod(0644); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to set permissions on sarif %s: %w", path, err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("failed to close sarif %s: %w", path, err)
	}
	if err := scanner.RejectSymlinkOutputPath(path); err != nil {
		return err
	}
	if err := os.Rename(filepath.Join(dir, tmpName), cleanPath); err != nil {
		return fmt.Errorf("failed to write sarif to %s: %w", path, err)
	}
	cleanup = false
	return nil
}
