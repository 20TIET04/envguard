package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode"
	"unicode/utf8"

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

func skipANSISequence(s string, i int) int {
	if i+1 >= len(s) {
		return i + 1
	}
	switch s[i+1] {
	case '[':
		j := i + 2
		for j < len(s) {
			c := s[j]
			j++
			if c >= 0x40 && c <= 0x7e {
				return j
			}
			if c < 0x20 || c > 0x3f {
				return j
			}
		}
		return j
	case ']', 'P', 'X', '^', '_':
		j := i + 2
		for j < len(s) {
			if s[j] == 0x07 {
				return j + 1
			}
			if s[j] == 0x1b && j+1 < len(s) && s[j+1] == '\\' {
				return j + 2
			}
			j++
		}
		return j
	default:
		if s[i+1] >= 0x20 && s[i+1] <= 0x7e {
			return i + 2
		}
		return i + 1
	}
}

// sanitizeTerminalText strips ANSI/VT escape sequences and escapes control or
// bidirectional override characters so untrusted filenames cannot inject terminal commands.
func sanitizeTerminalText(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		ch := s[i]
		if ch == 0x1b {
			i = skipANSISequence(s, i)
			continue
		}
		if ch < 0x80 {
			switch {
			case ch == '\t':
				b.WriteString(`\t`)
			case ch == '\n':
				b.WriteString(`\n`)
			case ch == '\r':
				b.WriteString(`\r`)
			case ch < 0x20 || ch == 0x7f:
				fmt.Fprintf(&b, `\x%02x`, ch)
			default:
				b.WriteByte(ch)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, `\x%02x`, s[i])
			i++
			continue
		}
		if r == 0x9b {
			i += size
			for i < len(s) {
				c := s[i]
				i++
				if c >= 0x40 && c <= 0x7e {
					break
				}
			}
			continue
		}
		if unicode.IsControl(r) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			fmt.Fprintf(&b, `\u%04x`, r)
			i += size
			continue
		}
		b.WriteString(s[i : i+size])
		i += size
	}
	return b.String()
}

func PrintJSON(findings []scanner.Finding) error {
	if findings == nil {
		findings = []scanner.Finding{}
	}
	report := jsonReport{
		Total:    len(findings),
		Findings: findings,
	}
	enc := json.NewEncoder(os.Stdout)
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
