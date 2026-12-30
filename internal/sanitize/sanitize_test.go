package sanitize

import (
	"testing"
)

func TestTerminalText(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "clean string",
			input:    "hello world",
			expected: "hello world",
		},
		{
			name:     "ansi color escape",
			input:    "\033[31mred\033[0m",
			expected: "red",
		},
		{
			name:     "ansi cursor jump and clear",
			input:    "safe\033[2J\033[Hmalicious",
			expected: "safemalicious",
		},
		{
			name:     "osc title escape",
			input:    "prefix\033]0;title\007suffix",
			expected: "prefixsuffix",
		},
		{
			name:     "carriage return and line feed",
			input:    "line1\r\nline2\tline3",
			expected: `line1\r\nline2\tline3`,
		},
		{
			name:     "bidi override characters",
			input:    "test\u202Ereversed",
			expected: `test\u202ereversed`,
		},
		{
			name:     "bidi isolate characters",
			input:    "test\u2067isolate",
			expected: `test\u2067isolate`,
		},
		{
			name:     "c1 control escape 0x9b",
			input:    "test\u009b31mcolor",
			expected: "testcolor",
		},
		{
			name:     "nul and bell bytes",
			input:    "a\x00b\x07c",
			expected: `a\x00b\x07c`,
		},
		{
			name:     "unterminated OSC preserves suffix",
			input:    "evil\x1b]secret.env",
			expected: `evil\x1b]secret.env`,
		},
		{
			name:     "unterminated DCS preserves suffix",
			input:    "evil\x1bPsecret.env",
			expected: `evil\x1bPsecret.env`,
		},
		{
			name:     "unterminated CSI preserves suffix",
			input:    "evil\x1b[31",
			expected: `evil\x1b[31`,
		},
		{
			name:     "unterminated 0x9b CSI preserves suffix",
			input:    "evil\u009b31",
			expected: `evil\u009b31`,
		},
		{
			name:     "0x9b followed by non-parameter byte preserves suffix",
			input:    "evil\u009b\nsecret.env",
			expected: `evil\u009b\nsecret.env`,
		},
		{
			name:     "unicode Cf format runes escaped (ZWJ, ZWS, RLM, BOM, tag)",
			input:    "a\u200bb\u200dc\u200fd\ufeffe\U000e0041f",
			expected: `a\u200bb\u200dc\u200fd\ufeffe\U000e0041f`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := TerminalText(tc.input)
			if got != tc.expected {
				t.Errorf("TerminalText(%q) = %q; want %q", tc.input, got, tc.expected)
			}
		})
	}
}
