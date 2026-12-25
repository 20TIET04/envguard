package scanner

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestScanDirSkipsSubmoduleAndPreservesGitignore(t *testing.T) {
	repo := initScannerRepo(t)

	// Create .gitignore that ignores ignored.txt
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte("ignored.txt\n"), 0644); err != nil {
		t.Fatal(err)
	}
	// Put a secret in ignored.txt — it must remain ignored (proving git check-ignore succeeded).
	if err := os.WriteFile(filepath.Join(repo, "ignored.txt"), []byte("K="+testAWSKey()+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package main\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// Create a nested git repository / submodule directory containing a file.
	subDir := filepath.Join(repo, "submod")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, subDir, "init")
	if err := os.WriteFile(filepath.Join(subDir, "inside.txt"), []byte("K="+testAWSKey()+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	findings, err := ScanDir(repo)
	if err != nil {
		t.Fatalf("ScanDir failed with submodule present: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected 0 findings (submodule skipped and ignored.txt respected), got %+v", findings)
	}
}

func TestOversizedTextBlocksCommitAndBinarySkipped(t *testing.T) {
	var warnBuf bytes.Buffer
	oldWriter := WarningWriter
	WarningWriter = &warnBuf
	t.Cleanup(func() { WarningWriter = oldWriter })

	bigText := bytes.Repeat([]byte("a"), maxFileSizeBytes+1024)
	bigBin := append([]byte{0x89, 'P', 'N', 'G', 0x00, 0x00, 0x01, 0x02}, bytes.Repeat([]byte("a"), maxFileSizeBytes+1024)...)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "dump.log"), bigText, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "video.bin"), bigBin, 0644); err != nil {
		t.Fatal(err)
	}

	dirFindings, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}
	if len(dirFindings) != 1 || dirFindings[0].RuleID != "SCAN-FILE-TOO-LARGE" || dirFindings[0].File != "dump.log" {
		t.Fatalf("expected exactly 1 SCAN-FILE-TOO-LARGE finding for dump.log, got %+v", dirFindings)
	}

	repo := initScannerRepo(t)
	if err := os.WriteFile(filepath.Join(repo, "staged_dump.log"), bigText, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "staged_asset.bin"), bigBin, 0644); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, repo, "add", "staged_dump.log", "staged_asset.bin")

	stagedFindings, err := ScanStaged(repo)
	if err != nil {
		t.Fatalf("ScanStaged failed: %v", err)
	}
	if len(stagedFindings) != 1 || stagedFindings[0].RuleID != "SCAN-FILE-TOO-LARGE" || stagedFindings[0].File != "staged_dump.log" {
		t.Fatalf("expected exactly 1 SCAN-FILE-TOO-LARGE finding for staged_dump.log, got %+v", stagedFindings)
	}
}

func TestV13MissedPatternsHexEntropyAndOpenAIFalsePositive(t *testing.T) {
	highVal := "k9M8p7Q6r5S4" + "t3U2v1W0xYzA"
	hexVal := "a3f9c2e1b4d80756" + "9a2c4f8e1b7d3056"
	openAISvc := "sk-" + "svcacct-" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56"

	lines := []string{
		// 1. JSON quoted key format
		`{"api_` + `key": "` + highVal + `"}`,
		// 2. Suffixed key name SECRET_KEY=...
		`SECRET_` + `KEY=` + highVal,
		// 3. Redis URL with empty username
		`redis` + `://:myS3cr3tP4ss@localhost:6379/0`,
		// 4. Pure hex secret (entropy <= 4.0, previously missed at 4.2)
		`hmac_` + `secret = "` + hexVal + `"`,
		// 5. OpenAI service account key (must be detected)
		`k := "` + openAISvc + `"`,
		// 6. False positive check: OpenAI word boundary ("task-...")
		`name := "task-management-application-configuration-file"`,
		// 7. False positive check: lowercase-only "sk-..." phrase
		`slug := "sk-this-is-only-lowercase-words-and-hyphens-only"`,
		// 8. False positive check: "author" must not match "auth"
		`author = "` + highVal + `"`,
	}

	findings, err := scanReader(strings.NewReader(strings.Join(lines, "\n")+"\n"), "patterns.go", DefaultRules())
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
		3: "DATABASE-URL-SECRET",
		4: "HIGH-ENTROPY-SECRET",
		5: "OPENAI-API-KEY",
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

	for _, fpLine := range []int{6, 7, 8} {
		if len(byLine[fpLine]) > 0 {
			t.Errorf("line %d should not trigger false positives, got %v", fpLine, byLine[fpLine])
		}
	}
}

func TestV13NewRulesAndDockerHostNetwork(t *testing.T) {
	azureVal := "Account" + "Key=" + strings.Repeat("AbCdEf0123", 8) + "AbCdEf=="
	doVal := "dop_" + "v1_" + strings.Repeat("a1b2c3d4", 8)
	pmVal := "PMAK-" + strings.Repeat("a1b2c3", 4) + "-" + strings.Repeat("d4e5", 8) + "f6"
	shopVal := "shpat_" + strings.Repeat("a1b2c3d4", 4)

	content := strings.Join([]string{azureVal, doVal, pmVal, shopVal}, "\n") + "\n"
	findings, err := scanReader(strings.NewReader(content), "cloud.env", DefaultRules())
	if err != nil {
		t.Fatalf("scanReader failed: %v", err)
	}

	for _, ruleID := range []string{"AZURE-STORAGE-KEY", "DIGITALOCEAN-TOKEN", "POSTMAN-API-KEY", "SHOPIFY-TOKEN"} {
		if !hasRule(findings, ruleID) {
			t.Errorf("expected rule %s to be detected", ruleID)
		}
	}

	compose := "services:\n  web:\n    network_mode: host\n"
	dcFindings, err := CheckDockerComposeReader(strings.NewReader(compose), "docker-compose.yml")
	if err != nil {
		t.Fatalf("CheckDockerComposeReader failed: %v", err)
	}
	if !hasRule(dcFindings, "HYGIENE-DOCKER-HOST-NETWORK") {
		t.Fatalf("expected HYGIENE-DOCKER-HOST-NETWORK, got %+v", dcFindings)
	}
}
