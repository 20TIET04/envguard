package sanitize

import (
	"strings"
	"testing"
	"unicode"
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

func FuzzTerminalTextPreservesSuffixAndEscapesFormatRunes(f *testing.F) {
	seeds := []struct {
		prefix string
		suffix string
	}{
		{"\x1b]", "secret.env"},
		{"\x1bP", "secret.env"},
		{"\x1bX", "secret.env"},
		{"\x1b^", "secret.env"},
		{"\x1b_", "secret.env"},
		{"\x1b[31", "12345"},
		{"\u009b31", "12345"},
		{"\u009b\n", "secret.env"},
		{"\u200b\u200d\u200f\u202e\ufeff", "real_file.go"},
	}
	for _, s := range seeds {
		f.Add(s.prefix, s.suffix)
	}

	f.Fuzz(func(t *testing.T, prefix, rawSuffix string) {
		// 1. No Cc or Cf rune may ever survive unescaped in TerminalText output.
		out := TerminalText(prefix + rawSuffix)
		for _, r := range out {
			if unicode.In(r, unicode.Cc, unicode.Cf) {
				t.Fatalf("EG-RT6-09: TerminalText leaked Cc/Cf rune %U in %q (input %q)", r, out, prefix+rawSuffix)
			}
		}

		// 2. Unterminated OSC/DCS/SOS/PM/APC or unterminated 0x9b CSI must never drop an alphanumeric suffix.
		var cleanSuffix strings.Builder
		for _, r := range rawSuffix {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '.' {
				cleanSuffix.WriteRune(r)
			}
		}
		if cleanSuffix.Len() == 0 {
			cleanSuffix.WriteString("sentinel.env")
		}
		suf := cleanSuffix.String()

		for _, intro := range []string{"\x1b]", "\x1bP", "\x1bX", "\x1b^", "\x1b_", "\u009b\n"} {
			got := TerminalText("dir/" + intro + suf)
			if !strings.Contains(got, suf) {
				t.Fatalf("EG-RT6-09: unterminated introducer %q truncated suffix %q -> %q", intro, suf, got)
			}
		}
	})
}
