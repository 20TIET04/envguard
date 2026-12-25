package output

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/20TIET04/envguard/internal/scanner"
)

func TestWriteSARIF(t *testing.T) {
	findings := []scanner.Finding{
		{
			File:        "config/app.go",
			Line:        12,
			RuleID:      "AWS-ACCESS-KEY",
			Description: "AWS Access Key ID detected",
			Match:       "AKIA****CDEF",
			Severity:    scanner.SeverityCritical,
			FixHint:     "Rotate key.",
		},
		{
			File:        ".env.example",
			Line:        0,
			RuleID:      "HYGIENE-ENV-DRIFT",
			Description: "Keys missing from .env.example",
			Match:       "DB_PASS",
			Severity:    scanner.SeverityMedium,
		},
	}

	var buf bytes.Buffer
	if err := WriteSARIF(&buf, findings, "1.2.0"); err != nil {
		t.Fatalf("WriteSARIF failed: %v", err)
	}

	var log sarifLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}

	if log.Version != "2.1.0" {
		t.Fatalf("expected SARIF version 2.1.0, got %q", log.Version)
	}
	if len(log.Runs) != 1 {
		t.Fatalf("expected 1 SARIF run, got %d", len(log.Runs))
	}
	run := log.Runs[0]
	if run.Tool.Driver.Name != "envguard" || run.Tool.Driver.Version != "1.2.0" {
		t.Fatalf("unexpected SARIF driver metadata: %+v", run.Tool.Driver)
	}
	if len(run.Results) != 2 || len(run.Tool.Driver.Rules) != 2 {
		t.Fatalf("expected 2 results and 2 rules, got %d results and %d rules", len(run.Results), len(run.Tool.Driver.Rules))
	}
	if run.Results[0].Level != "error" || run.Results[0].Locations[0].PhysicalLocation.Region == nil || run.Results[0].Locations[0].PhysicalLocation.Region.StartLine != 12 {
		t.Fatalf("unexpected first SARIF result: %+v", run.Results[0])
	}
	if run.Results[1].Level != "warning" || run.Results[1].Locations[0].PhysicalLocation.Region != nil {
		t.Fatalf("unexpected second SARIF result: %+v", run.Results[1])
	}
}
