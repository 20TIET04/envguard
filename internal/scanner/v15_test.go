package scanner

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func gitHeadSHA(t *testing.T, repo string) string {
	t.Helper()
	out, err := exec.Command("git", "-C", repo, "rev-parse", "HEAD").Output()
	if err != nil {
		t.Fatalf("git rev-parse HEAD failed: %v", err)
	}
	return strings.TrimSpace(string(out))
}

func TestSubdirEnvRespectsExplicitEnvguardIgnore(t *testing.T) {
	repo := initScannerRepo(t)
	fixturesDir := filepath.Join(repo, "fixtures")
	backendDir := filepath.Join(repo, "backend")
	if err := os.MkdirAll(fixturesDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(backendDir, 0755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(fixturesDir, ".env"), []byte("DEBUG=true\nSAMPLE=1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backendDir, ".env"), []byte("DEBUG=true\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// Broad directory/wildcard patterns must NOT suppress sensitive .env files.
	if err := os.WriteFile(filepath.Join(repo, ".envguardignore"), []byte("fixtures/\n*.env\n"), 0644); err != nil {
		t.Fatal(err)
	}
	findings, err := ScanDir(repo)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}
	hasFixtures := false
	for _, f := range findings {
		if f.Match == "fixtures/.env" || f.File == "fixtures/.env" {
			hasFixtures = true
		}
	}
	if !hasFixtures {
		t.Fatalf("expected broad patterns not to hide fixtures/.env, got %+v", findings)
	}

	// Explicit path in .envguardignore suppresses fixtures/.env while keeping backend/.env flagged.
	if err := os.WriteFile(filepath.Join(repo, ".envguardignore"), []byte("fixtures/.env\n"), 0644); err != nil {
		t.Fatal(err)
	}
	afterExplicit, err := ScanDir(repo)
	if err != nil {
		t.Fatalf("ScanDir after explicit ignore failed: %v", err)
	}
	hasBackend := false
	for _, f := range afterExplicit {
		if f.Match == "fixtures/.env" || f.File == "fixtures/.env" {
			t.Fatalf("expected explicit fixtures/.env ignore to suppress hygiene findings, got %+v", f)
		}
		if f.Match == "backend/.env" {
			hasBackend = true
		}
	}
	if !hasBackend {
		t.Fatalf("expected backend/.env to remain flagged, got %+v", afterExplicit)
	}
}

func TestScanHistoryDetectsDeletedSecretsAndEnvFiles(t *testing.T) {
	repo := initScannerRepo(t)

	// Empty repo with no commits should return cleanly.
	emptyFindings, err := ScanHistory(repo, 0)
	if err != nil {
		t.Fatalf("ScanHistory on empty repo failed: %v", err)
	}
	if len(emptyFindings) != 0 {
		t.Fatalf("expected 0 findings on empty repo, got %+v", emptyFindings)
	}

	// Commit 1: introduces a leaked key and a .env file.
	if err := os.WriteFile(filepath.Join(repo, "leaked.go"), []byte("package main\nvar k = \""+testAWSKey()+"\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte("DEBUG=true\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, repo, "add", "leaked.go", ".env")
	runGitScanner(t, repo, "commit", "-m", "initial leak")
	commit1 := gitHeadSHA(t, repo)

	// Commit 2: deletes both files and adds a clean file.
	runGitScanner(t, repo, "rm", "leaked.go", ".env")
	if err := os.WriteFile(filepath.Join(repo, "clean.go"), []byte("package main\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, repo, "add", "clean.go")
	runGitScanner(t, repo, "commit", "-m", "remove secrets")

	// Working directory is now clean.
	dirFindings, err := ScanDir(repo)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}
	if len(dirFindings) != 0 {
		t.Fatalf("expected clean working tree, got %+v", dirFindings)
	}

	// Full history scan must still catch the deleted secret and .env with commit1 SHA.
	histFindings, err := ScanHistory(repo, 0)
	if err != nil {
		t.Fatalf("ScanHistory failed: %v", err)
	}
	var gotAWS, gotEnv, gotDebug bool
	for _, f := range histFindings {
		if f.RuleID == "AWS-ACCESS-KEY" && f.Commit == commit1 {
			gotAWS = true
		}
		if f.RuleID == "HYGIENE-HISTORY-ENV-FILE" && f.Commit == commit1 {
			gotEnv = true
		}
		if f.RuleID == "HYGIENE-DEBUG-ENABLED" && f.Commit == commit1 {
			gotDebug = true
		}
	}
	if !gotAWS || !gotEnv || !gotDebug {
		t.Fatalf("missing expected history findings (aws=%v env=%v debug=%v), got %+v", gotAWS, gotEnv, gotDebug, histFindings)
	}

	// Limiting to the latest commit only should skip commit1.
	limited, err := ScanHistory(repo, 1)
	if err != nil {
		t.Fatalf("ScanHistory(maxCommits=1) failed: %v", err)
	}
	if len(limited) != 0 {
		t.Fatalf("expected 0 findings in latest commit only, got %+v", limited)
	}
}

func TestBaselineSuppressesKnownAndReportsNew(t *testing.T) {
	aws := testAWSKey()
	known := Finding{
		File:        "legacy.go",
		Line:        10,
		RuleID:      "AWS-ACCESS-KEY",
		Description: "AWS Access Key ID detected",
		Match:       Redact(aws),
		Severity:    SeverityCritical,
	}

	basePath := filepath.Join(t.TempDir(), ".envguard-baseline.json")
	if err := WriteBaseline(basePath, []Finding{known}); err != nil {
		t.Fatalf("WriteBaseline failed: %v", err)
	}

	raw, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), aws) {
		t.Fatalf("baseline file leaked raw secret: %s", string(raw))
	}

	loaded, err := LoadBaseline(basePath)
	if err != nil {
		t.Fatalf("LoadBaseline failed: %v", err)
	}

	// Moving the known finding to another line must still match the baseline.
	moved := known
	moved.Line = 42

	// Adding a brand-new finding (or a second occurrence) must be reported.
	second := Finding{
		File:        "new.go",
		Line:        5,
		RuleID:      "GITHUB-TOKEN",
		Description: "GitHub Personal Access Token detected",
		Match:       "ghp_****1234",
		Severity:    SeverityCritical,
	}
	duplicate := known
	duplicate.Line = 88

	remaining := FilterWithBaseline([]Finding{moved, second, duplicate}, loaded)
	if len(remaining) != 2 {
		t.Fatalf("expected 2 new findings after baseline filter, got %+v", remaining)
	}
	if remaining[0].File != "new.go" || remaining[1].Line != 88 {
		t.Fatalf("unexpected remaining findings: %+v", remaining)
	}
}
