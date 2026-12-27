package sanitize

import (
	"strings"
	"testing"
)

func FuzzTerminalText(f *testing.F) {
	seeds := []string{
		"clean text",
		"\x1b[31mRed Alert\x1b[0m",
		"\x1b]0;Title\x07Malicious",
		"\x1b[2J\x1b[HCleared",
		"line1\nline2\rline3\tline4\x00line5",
		"\x1b[?25hCursor\x1b[?25l",
		strings.Repeat("\x1b[", 50),
		"\x9b31m8bit CSI\x9c",
		"hello\x08\x08\x08world",
		"",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, s string) {
		res := TerminalText(s)
		// Must not contain unescaped ESC \x1b
		if strings.ContainsRune(res, '\x1b') {
			t.Fatalf("TerminalText output contains escape character: %q (input: %q)", res, s)
		}
		// Must not contain raw C0 control codes other than \t, \n, \r
		for _, r := range res {
			if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
				t.Fatalf("TerminalText output contains forbidden control character %U in %q", r, res)
			}
			if r == 0x7f {
				t.Fatalf("TerminalText output contains DEL character in %q", res)
			}
		}
	})
}
