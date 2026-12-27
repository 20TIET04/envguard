package sanitize

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// SkipANSISequence skips an ANSI escape sequence starting at index i (where s[i] == 0x1b).
func SkipANSISequence(s string, i int) int {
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

// TerminalText strips ANSI/VT escape sequences and escapes control or
// bidirectional override characters so untrusted inputs cannot inject terminal commands or deceive users.
func TerminalText(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		ch := s[i]
		if ch == 0x1b {
			i = SkipANSISequence(s, i)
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
