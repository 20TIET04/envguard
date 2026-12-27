package output

import (
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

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

func encodeSARIFURI(p string) string {
	slash := filepath.ToSlash(p)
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
		if !seenRules[f.RuleID] {
			seenRules[f.RuleID] = true
			rule := sarifRule{
				ID:               f.RuleID,
				ShortDescription: sarifMessage{Text: f.Description},
			}
			if f.FixHint != "" {
				rule.Help = &sarifMessage{Text: f.FixHint}
			}
			rules = append(rules, rule)
		}

		msg := f.Description
		if f.Match != "" {
			msg = msg + " (match: " + f.Match + ")"
		}
		if f.Commit != "" {
			short := f.Commit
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
		if f.Line > 0 {
			loc.Region = &sarifRegion{StartLine: f.Line}
		}

		results = append(results, sarifResult{
			RuleID:    f.RuleID,
			Level:     severityToSARIFLevel(f.Severity),
			Message:   sarifMessage{Text: msg},
			Locations: []sarifLocation{{PhysicalLocation: loc}},
			PartialFingerprints: map[string]string{
				"primaryLocationLineHash": scanner.FindingFingerprint(f),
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
