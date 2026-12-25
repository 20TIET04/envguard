package cmd

import "testing"

func TestInitHookDetectionRejectsNonEnforcingHooks(t *testing.T) {
	cases := []struct {
		name   string
		script string
		want   bool
	}{
		{
			name:   "or true bypasses failure",
			script: "#!/bin/sh\nenvguard scan --staged || true\n",
			want:   false,
		},
		{
			name:   "or colon bypasses failure",
			script: "#!/bin/sh\nenvguard scan --staged || :\n",
			want:   false,
		},
		{
			name:   "or exit 0 bypasses failure",
			script: "#!/bin/sh\nenvguard scan --staged || exit 0\n",
			want:   false,
		},
		{
			name:   "piped output masks exit code",
			script: "#!/bin/sh\nenvguard scan --staged | cat\n",
			want:   false,
		},
		{
			name:   "negated invocation inverts exit code",
			script: "#!/bin/sh\n! envguard scan --staged\n",
			want:   false,
		},
		{
			name:   "trailing exit 0 without set -e masks failure",
			script: "#!/bin/sh\nenvguard scan --staged\nexit 0\n",
			want:   false,
		},
		{
			name:   "explicit or exit 1 enforces",
			script: "#!/bin/sh\nenvguard scan --staged || exit 1\n",
			want:   true,
		},
		{
			name:   "set -e with trailing exit 0 enforces",
			script: "#!/bin/sh\nset -e\nenvguard scan --staged\nexit 0\n",
			want:   true,
		},
		{
			name:   "direct last command enforces",
			script: "#!/bin/sh\nenvguard scan --staged\n",
			want:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isEnvguardHookInstalled(tc.script); got != tc.want {
				t.Fatalf("isEnvguardHookInstalled(%q) = %v, want %v", tc.script, got, tc.want)
			}
		})
	}
}
