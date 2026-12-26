package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/20TIET04/envguard/internal/scanner"
)

func TestWriteSARIFEncodesSpacesAndOmitsEmptyHelp(t *testing.T) {
	findings := []scanner.Finding{
		{
			File:        "my dir/my secrets.env.example",
			Line:        0,
			RuleID:      "HYGIENE-ENV-DRIFT",
			Description: "Keys missing",
			Match:       "API_KEY",
			Severity:    scanner.SeverityMedium,
		},
	}

	var buf bytes.Buffer
	if err := WriteSARIF(&buf, findings, "1.6.0"); err != nil {
		t.Fatalf("WriteSARIF failed: %v", err)
	}

	raw := buf.String()
	if strings.Contains(raw, `"help"`) {
		t.Fatalf("expected empty FixHint to omit help field in SARIF, got:\n%s", raw)
	}

	var log sarifLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	gotURI := log.Runs[0].Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI
	wantURI := "my%20dir/my%20secrets.env.example"
	if gotURI != wantURI {
		t.Fatalf("SARIF URI = %q, want %q", gotURI, wantURI)
	}
}
