package scanner

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestV170Batch3HighSignalProviderRules(t *testing.T) {
	rules := DefaultRules()

	// Construct test fixtures via concatenation so repository self-scans report zero false positives.
	positives := []struct {
		name      string
		wantRule  string
		wantSev   Severity
		token     string
		wantStart string
		wantEnd   string
	}{
		{
			name:      "Linear API key",
			wantRule:  "LINEAR-API-KEY",
			wantSev:   SeverityCritical,
			token:     "lin_api_" + "9kL2mN8pQ4rS7tU1vW3xY5zA6bC0dE2fG8hJ4kM9",
			wantStart: "lin_",
			wantEnd:   "4kM9",
		},
		{
			name:      "PlanetScale service token",
			wantRule:  "PLANETSCALE-TOKEN",
			wantSev:   SeverityCritical,
			token:     "pscale_tkn_" + "aB3cD4eF5gH6iJ7kL8mN9pQ0rS1tU2vW3xY4zA5bC6d",
			wantStart: "psca",
			wantEnd:   "5bC6d"[1:],
		},
		{
			name:      "PlanetScale OAuth token",
			wantRule:  "PLANETSCALE-TOKEN",
			wantSev:   SeverityCritical,
			token:     "pscale_oauth_" + "Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3h2G1f0E9d",
			wantStart: "psca",
			wantEnd:   "0E9d",
		},
		{
			name:      "PlanetScale database password",
			wantRule:  "PLANETSCALE-TOKEN",
			wantSev:   SeverityCritical,
			token:     "pscale_pw_" + "k9J8h7G6f5D4s3A2q1W0e9R8t7Y6u5I4o3P2l1K0j9H",
			wantStart: "psca",
			wantEnd:   "0j9H",
		},
		{
			name:      "Supabase personal access token",
			wantRule:  "SUPABASE-TOKEN",
			wantSev:   SeverityCritical,
			token:     "sbp_" + "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d",
			wantStart: "sbp_",
			wantEnd:   "3c4d",
		},
		{
			name:      "Supabase secret API key",
			wantRule:  "SUPABASE-TOKEN",
			wantSev:   SeverityCritical,
			token:     "sb_secret_" + "Qm7nK2pL9xR4vT8wZ1cF6hJ3bN5mP0qS",
			wantStart: "sb_s",
			wantEnd:   "P0qS",
		},
		{
			name:      "Groq API key",
			wantRule:  "GROQ-API-KEY",
			wantSev:   SeverityCritical,
			token:     "gsk_" + "8aB9cD0eF1gH2iJ3kL4mN5oP6qR7sT8uV9wX0yZ1aB2cD3eF4gH5",
			wantStart: "gsk_",
			wantEnd:   "4gH5",
		},
		{
			name:      "Doppler service token",
			wantRule:  "DOPPLER-TOKEN",
			wantSev:   SeverityCritical,
			token:     "dp.st." + "7mN8pQ9rS0tU1vW2xY3zA4bC5dE6fG7hJ8kL9mN0pQ1r",
			wantStart: "dp.s",
			wantEnd:   "pQ1r",
		},
		{
			name:      "Doppler personal token",
			wantRule:  "DOPPLER-TOKEN",
			wantSev:   SeverityCritical,
			token:     "dp.pt." + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0u1V2",
			wantStart: "dp.p",
			wantEnd:   "u1V2",
		},
		{
			name:      "Grafana service account token",
			wantRule:  "GRAFANA-TOKEN",
			wantSev:   SeverityCritical,
			token:     "glsa_" + "9aB8cD7eF6gH5iJ4kL3mN2oP1qR0sT9u" + "_a1b2c3d4",
			wantStart: "glsa",
			wantEnd:   "c3d4",
		},
		{
			name:      "Grafana Cloud API token",
			wantRule:  "GRAFANA-TOKEN",
			wantSev:   SeverityCritical,
			token:     "glc_" + "eyJvIjoiMTIzNDU2IiwibiI6InByb2Qta2V5IiwiayI6IjloN2s2ajVtNG4zYjJ2MWMifQ==",
			wantStart: "glc_",
			wantEnd:   "fQ==",
		},
	}

	for _, tc := range positives {
		t.Run("positive/"+tc.name, func(t *testing.T) {
			line := "CONFIG_VALUE=" + tc.token + "\n"
			findings, err := scanReader(strings.NewReader(line), "config.env", rules)
			if err != nil {
				t.Fatalf("scanReader failed: %v", err)
			}
			if len(findings) != 1 {
				t.Fatalf("expected exactly 1 non-overlapping finding for %s, got %d: %+v", tc.name, len(findings), findings)
			}
			f := findings[0]
			if f.RuleID != tc.wantRule {
				t.Fatalf("RuleID = %q, want %q", f.RuleID, tc.wantRule)
			}
			if f.Severity != tc.wantSev {
				t.Fatalf("Severity = %q, want %q", f.Severity, tc.wantSev)
			}
			wantRedacted := tc.wantStart + "****" + tc.wantEnd
			if f.Match != wantRedacted {
				t.Fatalf("Match = %q, want redacted %q", f.Match, wantRedacted)
			}
			if strings.Contains(f.Match, tc.token[6:len(tc.token)-6]) {
				t.Fatalf("Match leaked middle secret bytes: %q", f.Match)
			}
		})
	}

	negatives := []struct {
		name    string
		content string
	}{
		{
			name:    "Linear too short",
			content: "val = \"lin_api_" + "9kL2mN8pQ4rS7tU1vW3xY5zA6bC0dE2fG8hJ4kM\"\n",
		},
		{
			name:    "Linear placeholder",
			content: "val = \"lin_api_" + "your_api_key_placeholder_123456789012345\"\n",
		},
		{
			name:    "Linear low-entropy dummy",
			content: "val = \"lin_api_" + "0000000000000000000000000000000000000000\"\n",
		},
		{
			name:    "PlanetScale too short",
			content: "val = \"pscale_tkn_" + "aB3cD4eF5gH6iJ7kL8mN9pQ0\"\n",
		},
		{
			name:    "PlanetScale placeholder",
			content: "val = \"pscale_tkn_" + "replace_me_with_your_token_1234567890abcd\"\n",
		},
		{
			name:    "PlanetScale repeated dummy",
			content: "val = \"pscale_pw_" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n",
		},
		{
			name:    "Supabase publishable key is public and not flagged",
			content: "val = \"sb_publishable_" + "Qm7nK2pL9xR4vT8wZ1cF6hJ3bN5mP0qS\"\n",
		},
		{
			name:    "Supabase sbp too short",
			content: "val = \"sbp_" + "1a2b3c4d5e6f708192a3b4c5d6e7f809\"\n",
		},
		{
			name:    "Supabase sbp non-hex",
			content: "val = \"sbp_" + "1a2b3c4d5e6f708192a3b4c5d6e7f809zzzzzzzz\"\n",
		},
		{
			name:    "Supabase sb_secret placeholder",
			content: "val = \"sb_secret_" + "your_secret_placeholder_1234567890\"\n",
		},
		{
			name:    "Groq too short",
			content: "val = \"gsk_" + "8aB9cD0eF1gH2iJ3kL4mN5oP6qR7sT8uV9wX0yZ1\"\n",
		},
		{
			name:    "Groq repeated dummy",
			content: "val = \"gsk_" + "1234123412341234123412341234123412341234123412341234\"\n",
		},
		{
			name:    "Doppler unknown subtype",
			content: "val = \"dp.xx." + "7mN8pQ9rS0tU1vW2xY3zA4bC5dE6fG7hJ8kL9mN0pQ1r\"\n",
		},
		{
			name:    "Doppler too short",
			content: "val = \"dp.st." + "7mN8pQ9rS0tU1vW2xY3zA4bC5dE6fG7h\"\n",
		},
		{
			name:    "Doppler dummy zeros",
			content: "val = \"dp.pt." + "000000000000000000000000000000000000000000\"\n",
		},
		{
			name:    "Grafana glsa invalid checksum length",
			content: "val = \"glsa_" + "9aB8cD7eF6gH5iJ4kL3mN2oP1qR0sT9u" + "_a1b2\"\n",
		},
		{
			name:    "Grafana glc non-eyJ payload",
			content: "val = \"glc_" + "notbase64jsonpayload1234567890abcdef\"\n",
		},
		{
			name:    "Grafana glc placeholder",
			content: "val = \"glc_" + "eyJplaceholder_replace_me_1234567890\"\n",
		},
	}

	for _, tc := range negatives {
		t.Run("negative/"+tc.name, func(t *testing.T) {
			findings, err := scanReader(strings.NewReader(tc.content), "app.go", rules)
			if err != nil {
				t.Fatalf("scanReader failed: %v", err)
			}
			if len(findings) != 0 {
				t.Fatalf("expected 0 findings for %s, got %+v", tc.name, findings)
			}
		})
	}
}

func TestV170Batch3DefaultRulesUniqueAndShallowCopy(t *testing.T) {
	r1 := DefaultRules()
	if len(r1) < 32 {
		t.Fatalf("expected at least 32 compiled default rules, got %d", len(r1))
	}
	seen := make(map[string]bool, len(r1))
	for _, r := range r1 {
		if r.ID == "" || r.Pattern == nil {
			t.Fatalf("invalid rule entry: %+v", r)
		}
		if seen[r.ID] {
			t.Fatalf("duplicate default rule ID %q", r.ID)
		}
		seen[r.ID] = true
	}

	origFirstID := r1[0].ID
	r1[0].ID = "MUTATED"
	r2 := DefaultRules()
	if r2[0].ID != origFirstID {
		t.Fatalf("DefaultRules() did not return an isolated shallow copy: got %q, want %q", r2[0].ID, origFirstID)
	}
}

func TestV170Batch3RepoSelfScanNoFalsePositives(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	findings, err := ScanDir(repoRoot)
	if err != nil {
		t.Fatalf("self-scan of repo root %q failed: %v", repoRoot, err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 self-scan findings across repository, got %d: %+v", len(findings), findings)
	}
}
