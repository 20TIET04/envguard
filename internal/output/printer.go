package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/20TIET04/envguard/internal/sanitize"
	"github.com/20TIET04/envguard/internal/scanner"
)

const (
	colorReset  = "\033[0m"
	colorRed    = "\033[31m"
	colorYellow = "\033[33m"
	colorGreen  = "\033[32m"
	colorCyan   = "\033[36m"
	colorBold   = "\033[1m"
)

type jsonReport struct {
	Total    int               `json:"total"`
	Findings []scanner.Finding `json:"findings"`
}

func isTerminalWriter(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return (info.Mode() & os.ModeCharDevice) != 0
}

func shouldUseColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	return isTerminalWriter(w)
}

func sanitizeTerminalText(s string) string {
	return sanitize.TerminalText(s)
}

func sanitizeFindingForDisplay(f scanner.Finding) scanner.Finding {
	cp := f
	cp.File = sanitize.TerminalText(f.File)
	cp.RuleID = sanitize.TerminalText(f.RuleID)
	cp.Description = sanitize.TerminalText(f.Description)
	cp.Match = sanitize.TerminalText(f.Match)
	cp.FixHint = sanitize.TerminalText(f.FixHint)
	cp.Commit = sanitize.TerminalText(f.Commit)
	return cp
}

func PrintJSON(findings []scanner.Finding) error {
	return WriteJSON(os.Stdout, findings)
}

func WriteJSON(w io.Writer, findings []scanner.Finding) error {
	sanitized := make([]scanner.Finding, len(findings))
	for i, f := range findings {
		sanitized[i] = sanitizeFindingForDisplay(f)
	}
	report := jsonReport{
		Total:    len(sanitized),
		Findings: sanitized,
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func PrintFindings(findings []scanner.Finding) {
	WriteFindings(os.Stdout, findings)
}

func WriteFindings(w io.Writer, findings []scanner.Finding) {
	writeFindingsWithColor(w, findings, shouldUseColor(w))
}

func writeFindingsWithColor(w io.Writer, findings []scanner.Finding, useColor bool) {
	cReset, cRed, cYellow, cGreen, cCyan, cBold := "", "", "", "", "", ""
	if useColor {
		cReset = colorReset
		cRed = colorRed
		cYellow = colorYellow
		cGreen = colorGreen
		cCyan = colorCyan
		cBold = colorBold
	}

	if len(findings) == 0 {
		fmt.Fprintf(w, "%s%s✓ No secrets or config hygiene issues found. Safe to push!%s\n", cBold, cGreen, cReset)
		return
	}

	fmt.Fprintf(w, "%s%s✗ Found %d issue(s):%s\n\n", cBold, cRed, len(findings), cReset)

	for i, f := range findings {
		sevColor := cYellow
		if f.Severity == scanner.SeverityCritical || f.Severity == scanner.SeverityHigh {
			sevColor = cRed
		}

		safeFile := sanitizeTerminalText(f.File)
		location := safeFile
		if f.Line > 0 {
			location = fmt.Sprintf("%s:%d", safeFile, f.Line)
		}
		if f.Commit != "" {
			short := sanitizeTerminalText(f.Commit)
			if len(short) > 8 {
				short = short[:8]
			}
			location = fmt.Sprintf("%s @ %s", location, short)
		}

		fmt.Fprintf(w, "%d. [%s%s%s] %s%s%s (%s)\n", i+1, sevColor, sanitizeTerminalText(string(f.Severity)), cReset, cBold, sanitizeTerminalText(f.RuleID), cReset, location)
		fmt.Fprintf(w, "   Detail : %s\n", sanitizeTerminalText(f.Description))
		fmt.Fprintf(w, "   Match  : %s%s%s\n", cCyan, sanitizeTerminalText(f.Match), cReset)
		if f.FixHint != "" {
			fmt.Fprintf(w, "   Fix    : %s\n", sanitizeTerminalText(f.FixHint))
		}
		fmt.Fprintln(w)
	}
}
