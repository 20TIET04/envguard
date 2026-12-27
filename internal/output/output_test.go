package output

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/20TIET04/envguard/internal/scanner"
)

func TestWriteFindingsDisablesColorOnNonTTYAndNoColor(t *testing.T) {
	findings := []scanner.Finding{
		{
			File:        "config/app.go",
			Line:        7,
			RuleID:      "AWS-ACCESS-KEY",
			Description: "AWS Access Key ID detected",
			Match:       "AKIA****CDEF",
			Severity:    scanner.SeverityCritical,
			FixHint:     "Rotate key.",
		},
	}

	// bytes.Buffer is not a TTY: colors must be disabled automatically.
	var buf bytes.Buffer
	WriteFindings(&buf, findings)
	if strings.Contains(buf.String(), "\x1b[") {
		t.Fatalf("expected no ANSI escape sequences when writing to non-TTY buffer, got:\n%q", buf.String())
	}

	// Regular file is not a TTY: shouldUseColor must be false.
	tmpFile, err := os.Create(filepath.Join(t.TempDir(), "out.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer tmpFile.Close()
	if shouldUseColor(tmpFile) {
		t.Fatalf("expected shouldUseColor to be false for regular file")
	}

	// NO_COLOR disables color even for a character device.
	t.Setenv("NO_COLOR", "1")
	if devNull, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0); err == nil {
		defer devNull.Close()
		if shouldUseColor(devNull) {
			t.Fatalf("expected NO_COLOR=1 to disable colors even on char device")
		}
	}

	// Explicit color mode emits ANSI sequences.
	var colorBuf bytes.Buffer
	writeFindingsWithColor(&colorBuf, findings, true)
	if !strings.Contains(colorBuf.String(), "\x1b[") {
		t.Fatalf("expected ANSI colors when useColor=true, got:\n%q", colorBuf.String())
	}
}

func TestWriteFindingsSanitizesTerminalInjection(t *testing.T) {
	evilFile := "evil\x1b[31mFAKE\x1b[0m\x1b]52;c;ZGF0YQ==\x07\r\n\tdir/\x08file.env"
	findings := []scanner.Finding{
		{
			File:        evilFile,
			Line:        3,
			RuleID:      "HYGIENE-DEBUG-ENABLED",
			Description: "Debug mode is enabled in " + evilFile,
			Match:       "DEBUG=true\x1b[2J",
			Severity:    scanner.SeverityMedium,
			FixHint:     "Fix " + evilFile,
		},
	}

	var plain bytes.Buffer
	writeFindingsWithColor(&plain, findings, false)
	out := plain.String()

	if strings.Contains(out, "\x1b") {
		t.Fatalf("expected all ESC bytes to be stripped in plain output, got:\n%q", out)
	}
	if strings.Contains(out, "\x07") || strings.Contains(out, "\x08") || strings.Contains(out, "\r") {
		t.Fatalf("expected control bytes to be sanitized, got:\n%q", out)
	}
	if strings.Contains(out, "52;c;ZGF0YQ==") {
		t.Fatalf("expected OSC payload to be stripped, got:\n%q", out)
	}
	if !strings.Contains(out, `evilFAKE\r\n\tdir/\x08file.env:3`) {
		t.Fatalf("expected sanitized readable filename in output, got:\n%s", out)
	}

	// Even with ANSI colors enabled, attacker escape sequences must not survive.
	var colored bytes.Buffer
	writeFindingsWithColor(&colored, findings, true)
	if strings.Contains(colored.String(), "52;c;ZGF0YQ==") || strings.Contains(colored.String(), "\x1b[2J") || strings.Contains(colored.String(), "\x07") {
		t.Fatalf("attacker escape sequence survived in colored output:\n%q", colored.String())
	}
}

func TestWriteSARIFIncludesPartialFingerprints(t *testing.T) {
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
			File:        "docker-compose.yml",
			Line:        5,
			RuleID:      "HYGIENE-DOCKER-PRIVILEGED",
			Description: "Docker container is configured with privileged: true",
			Match:       "privileged: true",
			Severity:    scanner.SeverityHigh,
		},
	}

	var buf bytes.Buffer
	if err := WriteSARIF(&buf, findings, "1.6.4"); err != nil {
		t.Fatalf("WriteSARIF failed: %v", err)
	}

	var log sarifLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	results := log.Runs[0].Results
	if len(results) != 2 {
		t.Fatalf("expected 2 SARIF results, got %d", len(results))
	}

	for i, res := range results {
		want := scanner.FindingFingerprint(findings[i])
		got := res.PartialFingerprints["primaryLocationLineHash"]
		if got == "" || got != want {
			t.Errorf("result[%d] partialFingerprints[primaryLocationLineHash] = %q, want %q", i, got, want)
		}
	}
	if results[0].PartialFingerprints["primaryLocationLineHash"] == results[1].PartialFingerprints["primaryLocationLineHash"] {
		t.Errorf("expected distinct partialFingerprints for distinct findings")
	}
}
