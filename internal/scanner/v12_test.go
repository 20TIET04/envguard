package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIgnoreDirectiveCannotBeBypassedInStrings(t *testing.T) {
	aws := testAWSKey()
	rules := DefaultRules()

	cases := []struct {
		name       string
		line       string
		wantDetect bool
	}{
		{
			name:       "directive inside string literal must not bypass",
			line:       `k := "` + aws + ` envguard:ignore"`,
			wantDetect: true,
		},
		{
			name:       "comment syntax inside string literal must not bypass",
			line:       `k := "` + aws + ` // envguard:ignore"`,
			wantDetect: true,
		},
		{
			name:       "plain token outside comment must not bypass",
			line:       `k := "` + aws + `" envguard:ignore`,
			wantDetect: true,
		},
		{
			name:       "real line comment suppresses",
			line:       `k := "` + aws + `" // envguard:ignore`,
			wantDetect: false,
		},
		{
			name:       "real hash comment suppresses",
			line:       `AWS_KEY=` + aws + ` # envguard:ignore`,
			wantDetect: false,
		},
		{
			name:       "scoped ignore for other rule still detects AWS key",
			line:       `k := "` + aws + `" // envguard:ignore:HIGH-ENTROPY-SECRET`,
			wantDetect: true,
		},
		{
			name:       "scoped ignore for matching rule suppresses AWS key",
			line:       `k := "` + aws + `" // envguard:ignore:AWS-ACCESS-KEY`,
			wantDetect: false,
		},
		{
			name:       "block comment suppresses",
			line:       `k := "` + aws + `" /* envguard:ignore */`,
			wantDetect: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fname := "bypass.go"
			if strings.Contains(tc.name, "hash") {
				fname = "bypass.env"
			}
			findings, err := scanReader(strings.NewReader(tc.line+"\n"), fname, rules)
			if err != nil {
				t.Fatalf("scanReader returned error: %v", err)
			}
			got := hasRule(findings, "AWS-ACCESS-KEY")
			if got != tc.wantDetect {
				t.Fatalf("line %q: detected=%v, want=%v (findings=%+v)", tc.line, got, tc.wantDetect, findings)
			}
		})
	}
}

func TestRedactionNeverLeaksSecrets(t *testing.T) {
	compose := "services:\n  db:\n    environment:\n      MYSQL_ROOT_" + "PASSWORD: " + "changeme\n      APP_" + "SECRET=" + "123456\n"
	findings, err := CheckDockerComposeReader(strings.NewReader(compose), "docker-compose.yml")
	if err != nil {
		t.Fatalf("CheckDockerComposeReader failed: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 weak password findings, got %+v", findings)
	}
	for _, f := range findings {
		if f.RuleID != "HYGIENE-WEAK-PASSWORD" {
			t.Fatalf("unexpected rule %s", f.RuleID)
		}
		if strings.Contains(f.Match, "changeme") || strings.Contains(f.Match, "123456") {
			t.Fatalf("weak password leaked in Match field: %q", f.Match)
		}
		if !strings.Contains(f.Match, "****") {
			t.Fatalf("expected redacted placeholder in Match field, got %q", f.Match)
		}
	}

	if got := Redact("shortsecret"); got != "****" {
		t.Errorf("expected short secret to redact to ****, got %q", got)
	}
	if got := Redact("-----BEGIN RSA " + "PRIVATE KEY-----"); strings.Contains(got, "RSA") {
		t.Errorf("expected private key header to be redacted, got %q", got)
	}
	slackTail := "abcdefghijklmnopqrstuvwx"
	slackURL := "https://hooks.slack.com/" + "services/T12345678/B12345678/" + slackTail
	if got := Redact(slackURL); strings.Contains(got, slackTail) {
		t.Errorf("expected Slack webhook secret tail to be redacted, got %q", got)
	}
}

func TestScanStagedDecoupledFromWorkingDirAndSkipsSubmodule(t *testing.T) {
	repo := initScannerRepo(t)

	// Unstaged .env in working directory should NOT pollute ScanStaged.
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte("DEBUG=true\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, repo, "add", "main.go")
	runGitScanner(t, repo, "update-index", "--add", "--cacheinfo", "160000,1111111111111111111111111111111111111111,submod")

	stagedFindings, err := ScanStaged(repo)
	if err != nil {
		t.Fatalf("ScanStaged returned unexpected error: %v", err)
	}
	if len(stagedFindings) != 0 {
		t.Fatalf("expected 0 findings in ScanStaged when only clean file is staged, got %+v", stagedFindings)
	}

	// ScanDir still catches working-directory .env hygiene issues.
	dirFindings, err := ScanDir(repo)
	if err != nil {
		t.Fatalf("ScanDir returned unexpected error: %v", err)
	}
	if !hasRule(dirFindings, "HYGIENE-ENV-NOT-IGNORED") || !hasRule(dirFindings, "HYGIENE-DEBUG-ENABLED") {
		t.Fatalf("expected ScanDir to report working-dir .env hygiene issues, got %+v", dirFindings)
	}

	// Once .env itself is staged, ScanStaged flags both staged .env and DEBUG=true.
	runGitScanner(t, repo, "add", "-f", ".env")
	stagedEnvFindings, err := ScanStaged(repo)
	if err != nil {
		t.Fatalf("ScanStaged failed after staging .env: %v", err)
	}
	if !hasRule(stagedEnvFindings, "HYGIENE-STAGED-ENV-FILE") {
		t.Errorf("expected HYGIENE-STAGED-ENV-FILE, got %+v", stagedEnvFindings)
	}
	if !hasRule(stagedEnvFindings, "HYGIENE-DEBUG-ENABLED") {
		t.Errorf("expected HYGIENE-DEBUG-ENABLED for staged .env, got %+v", stagedEnvFindings)
	}
}

func TestNewRulesMultiSecretAndPlaceholderFilter(t *testing.T) {
	awsTemp := "ASIA" + "1234567890ABCDEF"
	awsSec := "aws_secret_access_" + "key = " + "wJalrXUtnFEMI/K7MDENG/bPxRfiCY" + "EXAMPLEKEY"
	gitlabTok := "glpat-" + "AbCdEfGhIjKlMnOpQrSt"
	npmTok := "npm_" + "1234567890abcdefghijklmnopqrstuvwxyz"
	hfTok := "hf_" + "abcdefghijklmnopqrstuvwxyzABCDEFGH"
	sgKey := "SG." + "abcdefghijklmnopqrstuv." + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefg"
	jwtTok := "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
	slackWH := "https://hooks.slack.com/" + "services/T12345678/B12345678/abcdefghijklmnopqrstuvwx"
	discordWH := "https://discord.com/api/" + "webhooks/123456789012345678/" + strings.Repeat("a", 64)
	highEnt := "a9B8c7D6e5F4" + "g3H2i1J0kLmN"

	content := strings.Join([]string{
		// Multiple secrets on a single line (regex + regex + high entropy)
		`a := "` + awsTemp + `"; b := "` + gitlabTok + `"; api_` + `secret = "` + highEnt + `"`,
		awsSec,
		npmTok,
		hfTok,
		sgKey,
		jwtTok,
		slackWH,
		discordWH,
		// Placeholder value must NOT trigger high-entropy false positive
		`api_` + `key = "your_api_key_placeholder_9876543210"`,
	}, "\n")

	findings, err := scanReader(strings.NewReader(content), "multi.go", DefaultRules())
	if err != nil {
		t.Fatalf("scanReader failed: %v", err)
	}

	expectedRules := []string{
		"AWS-ACCESS-KEY",
		"AWS-SECRET-KEY",
		"GITLAB-TOKEN",
		"NPM-TOKEN",
		"HUGGINGFACE-TOKEN",
		"SENDGRID-API-KEY",
		"JWT-TOKEN",
		"SLACK-WEBHOOK",
		"DISCORD-WEBHOOK",
		"HIGH-ENTROPY-SECRET",
	}
	for _, ruleID := range expectedRules {
		if !hasRule(findings, ruleID) {
			t.Errorf("expected rule %s to be detected", ruleID)
		}
	}

	for _, f := range findings {
		if f.Line == 9 {
			t.Errorf("expected placeholder on line 9 to be ignored, got %+v", f)
		}
	}
}
