package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV14CamelCaseAndTrailingDashTokens(t *testing.T) {
	highVal := "k9M8p7Q6r5S4" + "t3U2v1W0xYzA"
	gitlabDash := "glpat-" + "AbCdEfGhIjKlMnOpQrS-"
	openAIDash := "sk-" + "proj-" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op5-"

	lines := []string{
		`secret` + `Key = "` + highVal + `"`,
		`{"api` + `Key": "` + highVal + `"}`,
		`basic` + `Auth = "` + highVal + `"`,
		`access` + `Token: "` + highVal + `"`,
		`author = "` + highVal + `"`,
		`authority = "` + highVal + `"`,
		`gl := "` + gitlabDash + `"`,
		`oa := "` + openAIDash + `"`,
	}

	findings, err := scanReader(strings.NewReader(strings.Join(lines, "\n")+"\n"), "v14.go", DefaultRules())
	if err != nil {
		t.Fatalf("scanReader failed: %v", err)
	}

	byLine := map[int][]string{}
	for _, f := range findings {
		byLine[f.Line] = append(byLine[f.Line], f.RuleID)
	}

	wantLines := map[int]string{
		1: "HIGH-ENTROPY-SECRET",
		2: "HIGH-ENTROPY-SECRET",
		3: "HIGH-ENTROPY-SECRET",
		4: "HIGH-ENTROPY-SECRET",
		7: "GITLAB-TOKEN",
		8: "OPENAI-API-KEY",
	}
	for lineNum, wantRule := range wantLines {
		found := false
		for _, r := range byLine[lineNum] {
			if r == wantRule {
				found = true
			}
		}
		if !found {
			t.Errorf("line %d: expected rule %s, got %v", lineNum, wantRule, byLine[lineNum])
		}
	}

	for _, fpLine := range []int{5, 6} {
		if len(byLine[fpLine]) > 0 {
			t.Errorf("line %d should not trigger false positives, got %v", fpLine, byLine[fpLine])
		}
	}
}

func TestSubdirectoryEnvHygiene(t *testing.T) {
	repo := initScannerRepo(t)
	backendDir := filepath.Join(repo, "backend")
	if err := os.MkdirAll(backendDir, 0755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(backendDir, ".env"), []byte("DEBUG=true\nDB_HOST=localhost\nNEW_FLAG=1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backendDir, ".env.example"), []byte("DB_HOST=\n"), 0644); err != nil {
		t.Fatal(err)
	}

	findings, err := ScanDir(repo)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}

	var gotNotIgnored, gotDebug, gotDrift bool
	for _, f := range findings {
		if f.RuleID == "HYGIENE-ENV-NOT-IGNORED" && f.Match == "backend/.env" {
			gotNotIgnored = true
		}
		if f.RuleID == "HYGIENE-DEBUG-ENABLED" && f.File == "backend/.env" {
			gotDebug = true
		}
		if f.RuleID == "HYGIENE-ENV-DRIFT" && f.File == "backend/.env.example" && strings.Contains(f.Match, "NEW_FLAG") {
			gotDrift = true
		}
	}
	if !gotNotIgnored || !gotDebug || !gotDrift {
		t.Fatalf("missing expected subdir .env findings (notIgnored=%v debug=%v drift=%v), got %+v", gotNotIgnored, gotDebug, gotDrift, findings)
	}

	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("backend/.env\n"), 0644); err != nil {
		t.Fatal(err)
	}
	afterIgnore, err := ScanDir(repo)
	if err != nil {
		t.Fatalf("ScanDir after .gitignore update failed: %v", err)
	}
	if hasRule(afterIgnore, "HYGIENE-ENV-NOT-IGNORED") || hasRule(afterIgnore, "HYGIENE-DEBUG-ENABLED") {
		t.Fatalf("expected ignored backend/.env not to trigger unignored/debug findings, got %+v", afterIgnore)
	}
	if !hasRule(afterIgnore, "HYGIENE-ENV-DRIFT") {
		t.Fatalf("expected drift check to still run for backend/.env.example, got %+v", afterIgnore)
	}
}

func TestScanStagedReadsEnvguardIgnoreFromIndexOnly(t *testing.T) {
	repo := initScannerRepo(t)
	secretFile := filepath.Join(repo, "staged_secret.go")
	if err := os.WriteFile(secretFile, []byte("package main\nvar k = \""+testAWSKey()+"\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, repo, "add", "staged_secret.go")

	// Unstaged .envguardignore on disk must NOT hide the staged secret.
	ignorePath := filepath.Join(repo, ".envguardignore")
	if err := os.WriteFile(ignorePath, []byte("staged_secret.go\n"), 0644); err != nil {
		t.Fatal(err)
	}

	findings, err := ScanStaged(repo)
	if err != nil {
		t.Fatalf("ScanStaged failed: %v", err)
	}
	if !hasRule(findings, "AWS-ACCESS-KEY") {
		t.Fatalf("unstaged .envguardignore must not suppress staged secret, got %+v", findings)
	}

	// Once .envguardignore is staged in the Git index, ScanStaged respects it.
	runGitScanner(t, repo, "add", ".envguardignore")
	afterStage, err := ScanStaged(repo)
	if err != nil {
		t.Fatalf("ScanStaged after staging .envguardignore failed: %v", err)
	}
	if len(afterStage) != 0 {
		t.Fatalf("expected 0 findings after staging .envguardignore, got %+v", afterStage)
	}
}
