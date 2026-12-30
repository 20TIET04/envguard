package sanitize

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

func skipCompleteCSIParams(s string, j int) (int, bool) {
	for j < len(s) {
		c := s[j]
		if c >= 0x40 && c <= 0x7e {
			return j + 1, true
		}
		if c < 0x20 || c > 0x3f {
			return 0, false
		}
		j++
	}
	return 0, false
}

// skipCompleteANSISequence returns (nextIdx, true) when s[i:] begins a
// complete, properly terminated ANSI/VT escape sequence (with s[i] == 0x1b).
// Unterminated CSI or OSC/DCS/SOS/PM/APC sequences return (i, false) so callers
// never silently truncate trailing text.
func skipCompleteANSISequence(s string, i int) (int, bool) {
	if i+1 >= len(s) {
		return i, false
	}
	switch s[i+1] {
	case '[':
		return skipCompleteCSIParams(s, i+2)
	case ']', 'P', 'X', '^', '_':
		j := i + 2
		for j < len(s) {
			if s[j] == 0x07 {
				return j + 1, true
			}
			if s[j] == 0x1b && j+1 < len(s) && s[j+1] == '\\' {
				return j + 2, true
			}
			// 8-bit ST (U+009C) in UTF-8: 0xC2 0x9C.
			if s[j] == 0xc2 && j+1 < len(s) && s[j+1] == 0x9c {
				return j + 2, true
			}
			j++
		}
		return i, false
	default:
		if s[i+1] >= 0x20 && s[i+1] <= 0x7e {
			return i + 2, true
		}
		return i, false
	}
}

// SkipANSISequence skips a complete ANSI escape sequence starting at index i
// (where s[i] == 0x1b). If the sequence is unterminated, it advances only past
// the ESC byte so trailing text is never truncated.
func SkipANSISequence(s string, i int) int {
	if next, ok := skipCompleteANSISequence(s, i); ok {
		return next
	}
	if i < len(s) {
		return i + 1
	}
	return i
}

// TerminalText strips complete ANSI/VT escape sequences and escapes unterminated
// escape introducers, control characters (Cc), and Unicode format characters (Cf)
// so untrusted inputs cannot inject terminal commands, truncate filenames, or
// deceive users with invisible/bidi characters.
func TerminalText(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		ch := s[i]
		if ch == 0x1b {
			if next, ok := skipCompleteANSISequence(s, i); ok {
				i = next
				continue
			}
			b.WriteString(`\x1b`)
			i++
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
			if next, ok := skipCompleteCSIParams(s, i+size); ok {
				i = next
				continue
			}
			fmt.Fprintf(&b, `\u%04x`, r)
			i += size
			continue
		}
		if unicode.In(r, unicode.Cc, unicode.Cf) {
			if r <= 0xffff {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				fmt.Fprintf(&b, `\U%08x`, r)
			}
			i += size
			continue
		}
		b.WriteString(s[i : i+size])
		i += size
	}
	return b.String()
}
