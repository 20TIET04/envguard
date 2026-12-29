package output

import (
	"bytes"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/20TIET04/envguard/internal/scanner"
)

func containsUnsafeBidiOrC1(s string) bool {
	for _, r := range s {
		if (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || (r >= 0x80 && r <= 0x9f) {
			return true
		}
	}
	return false
}

func captureStdout(t *testing.T, fn func() error) string {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	defer func() { os.Stdout = orig }()

	fnErr := fn()
	_ = w.Close()
	data, readErr := io.ReadAll(r)
	_ = r.Close()

	if fnErr != nil {
		t.Fatalf("captured function returned error: %v", fnErr)
	}
	if readErr != nil {
		t.Fatalf("failed to read captured stdout: %v", readErr)
	}
	return string(data)
}

func TestJSONAndSARIFSanitizeBidiAndC1PreservingFingerprints(t *testing.T) {
	// Include all Bidi override/isolate code points (U+202A..U+202E, U+2066..U+2069)
	// and C1 control characters (U+0085 NEL, U+009B CSI).
	orig := scanner.Finding{
		File:        "dir/evil\u202e\u2066\u0085gnp.env",
		Line:        9,
		RuleID:      "CUSTOM-\u202aRULE\u2069\u009b31m",
		Description: "Secret in \u202bdesc\u2067\u0085text",
		Match:       "tok_\u202c****\u2068\u0090end",
		Severity:    scanner.SeverityHigh,
		FixHint:     "Fix \u202dnow\u2066\u0085please",
		Commit:      "1234\u202e567890abcdef",
	}
	wantFP := scanner.FindingFingerprint(orig)
	findings := []scanner.Finding{orig}

	// Verify PrintJSON sanitizes all display fields on a copy without mutating input.
	jsonOut := captureStdout(t, func() error {
		return PrintJSON(findings)
	})
	if findings[0] != orig {
		t.Fatalf("PrintJSON mutated caller's finding slice: got %+v, want %+v", findings[0], orig)
	}
	if containsUnsafeBidiOrC1(jsonOut) {
		t.Fatalf("PrintJSON raw output still contains raw Bidi or C1 control characters:\n%q", jsonOut)
	}
	var report jsonReport
	if err := json.Unmarshal([]byte(jsonOut), &report); err != nil {
		t.Fatalf("PrintJSON produced invalid JSON: %v\n%s", err, jsonOut)
	}
	if report.Total != 1 || len(report.Findings) != 1 {
		t.Fatalf("expected 1 finding in JSON report, got %+v", report)
	}
	jf := report.Findings[0]
	for name, val := range map[string]string{
		"File":        jf.File,
		"RuleID":      jf.RuleID,
		"Description": jf.Description,
		"Match":       jf.Match,
		"FixHint":     jf.FixHint,
		"Commit":      jf.Commit,
	} {
		if containsUnsafeBidiOrC1(val) {
			t.Errorf("JSON field %s still contains Bidi/C1 character: %q", name, val)
		}
	}
	if !strings.Contains(jf.File, `\u202e`) || !strings.Contains(jf.File, `\u2066`) || !strings.Contains(jf.File, `\u0085`) {
		t.Errorf("JSON File field did not escape Bidi/C1 as expected: %q", jf.File)
	}

	// Verify WriteSARIF sanitizes all display fields and artifactLocation.uri
	// while keeping partialFingerprints identical to the original unsanitized finding.
	var sarifBuf bytes.Buffer
	if err := WriteSARIF(&sarifBuf, findings, "1.6.7"); err != nil {
		t.Fatalf("WriteSARIF failed: %v", err)
	}
	if findings[0] != orig {
		t.Fatalf("WriteSARIF mutated caller's finding slice: got %+v, want %+v", findings[0], orig)
	}
	sarifRaw := sarifBuf.String()
	if containsUnsafeBidiOrC1(sarifRaw) {
		t.Fatalf("WriteSARIF raw output still contains raw Bidi or C1 control characters:\n%q", sarifRaw)
	}

	var log sarifLog
	if err := json.Unmarshal(sarifBuf.Bytes(), &log); err != nil {
		t.Fatalf("WriteSARIF produced invalid JSON: %v\n%s", err, sarifRaw)
	}
	if len(log.Runs) != 1 || len(log.Runs[0].Results) != 1 || len(log.Runs[0].Tool.Driver.Rules) != 1 {
		t.Fatalf("unexpected SARIF structure: %+v", log)
	}

	res := log.Runs[0].Results[0]
	rule := log.Runs[0].Tool.Driver.Rules[0]

	// Critical fingerprint invariant: computed from original unsanitized finding.
	if gotFP := res.PartialFingerprints["primaryLocationLineHash"]; gotFP != wantFP {
		t.Fatalf("SARIF partialFingerprint = %q, want original unsanitized %q", gotFP, wantFP)
	}

	for name, val := range map[string]string{
		"result.RuleID":         res.RuleID,
		"result.Message":        res.Message.Text,
		"rule.ID":               rule.ID,
		"rule.ShortDescription": rule.ShortDescription.Text,
		"rule.Help":             rule.Help.Text,
		"artifactLocation.URI":  res.Locations[0].PhysicalLocation.ArtifactLocation.URI,
	} {
		if containsUnsafeBidiOrC1(val) {
			t.Errorf("SARIF %s still contains Bidi/C1 character: %q", name, val)
		}
	}

	// Even if a SARIF viewer percent-decodes artifactLocation.uri, Bidi/C1 must remain neutralized.
	decodedURI, err := url.PathUnescape(res.Locations[0].PhysicalLocation.ArtifactLocation.URI)
	if err != nil {
		t.Fatalf("failed to unescape SARIF URI %q: %v", res.Locations[0].PhysicalLocation.ArtifactLocation.URI, err)
	}
	if containsUnsafeBidiOrC1(decodedURI) {
		t.Errorf("percent-decoded SARIF artifactLocation.uri still contains Bidi/C1: %q (raw URI: %q)",
			decodedURI, res.Locations[0].PhysicalLocation.ArtifactLocation.URI)
	}
}
