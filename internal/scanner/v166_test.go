package scanner

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV166EG01HistoryMultiPathOversizedPolyglot(t *testing.T) {
	var warnBuf bytes.Buffer
	oldWriter := WarningWriter
	WarningWriter = &warnBuf
	t.Cleanup(func() { WarningWriter = oldWriter })

	aws := testAWSKey()
	pngHeader := []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}
	polyglot := make([]byte, maxFileSizeBytes+512)
	copy(polyglot, pngHeader)
	copy(polyglot[len(polyglot)-64:], []byte("AWS_KEY="+aws+"\n"))

	shebangNul := make([]byte, maxFileSizeBytes+512)
	copy(shebangNul, []byte("#!/bin/sh\n"))
	copy(shebangNul[len(shebangNul)-64:], []byte("AWS_KEY="+aws+"\n"))

	repo := initScannerRepo(t)
	for _, sub := range []string{"assets", "src", "scripts"} {
		if err := os.MkdirAll(filepath.Join(repo, sub), 0755); err != nil {
			t.Fatal(err)
		}
	}

	// Same blob SHA committed under "assets/a.png" (sorts first, non-text ext)
	// and "src/secrets.py" (sorts second, text ext).
	if err := os.WriteFile(filepath.Join(repo, "assets", "a.png"), polyglot, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "src", "secrets.py"), polyglot, 0644); err != nil {
		t.Fatal(err)
	}
	// Same shebang NUL-padded oversized blob under "scripts/deploy" (extensionless shebang).
	if err := os.WriteFile(filepath.Join(repo, "scripts", "deploy"), shebangNul, 0755); err != nil {
		t.Fatal(err)
	}

	runGitScanner(t, repo, "add", ".")
	// Verify --staged mode symmetry first.
	stagedFindings, err := ScanStaged(repo)
	if err != nil {
		t.Fatalf("ScanStaged failed: %v", err)
	}
	stagedLarge := map[string]bool{}
	for _, f := range stagedFindings {
		if f.RuleID == "SCAN-FILE-TOO-LARGE" {
			stagedLarge[f.File] = true
		}
	}
	if !stagedLarge["src/secrets.py"] || !stagedLarge["scripts/deploy"] || stagedLarge["assets/a.png"] {
		t.Errorf("ScanStaged oversized classification mismatch: got %v", stagedLarge)
	}

	// Commit and delete so only --history inspects the blobs.
	runGitScanner(t, repo, "commit", "-m", "add oversized multi-path blobs")
	runGitScanner(t, repo, "rm", "assets/a.png", "src/secrets.py", "scripts/deploy")
	runGitScanner(t, repo, "commit", "-m", "delete blobs")

	histFindings, err := ScanHistory(repo, 0)
	if err != nil {
		t.Fatalf("ScanHistory failed: %v", err)
	}
	histLarge := map[string]bool{}
	for _, f := range histFindings {
		if f.RuleID == "SCAN-FILE-TOO-LARGE" {
			histLarge[f.File] = true
		}
	}
	if !histLarge["src/secrets.py"] {
		t.Errorf("EG-01 reproduced: expected SCAN-FILE-TOO-LARGE for src/secrets.py in history, got %+v", histFindings)
	}
	if !histLarge["scripts/deploy"] {
		t.Errorf("expected SCAN-FILE-TOO-LARGE for scripts/deploy in history, got %+v", histFindings)
	}
	if histLarge["assets/a.png"] {
		t.Errorf("did not expect true binary path assets/a.png to emit SCAN-FILE-TOO-LARGE: %+v", histFindings)
	}
}

func TestV166EG02IgnoreDirectiveLexerSmuggling(t *testing.T) {
	aws := testAWSKey()
	rules := DefaultRules()

	cases := []struct {
		name     string
		filename string
		content  string
		wantFind bool
	}{
		{
			name:     "rust lifetime followed by string containing apostrophe and smuggled ignore",
			filename: "lib.rs",
			content:  `let k: &'static str = "it's ` + aws + ` // envguard:ignore ";` + "\n",
			wantFind: true,
		},
		{
			name:     "rust raw string ending in backslash followed by smuggled ignore string",
			filename: "lib.rs",
			content:  `let p = r"\"; let k = "` + aws + ` // envguard:ignore ";` + "\n",
			wantFind: true,
		},
		{
			name:     "rust hashed raw string containing quotes and smuggled ignore",
			filename: "lib.rs",
			content:  `let k = r#" " ` + aws + ` // envguard:ignore "#;` + "\n",
			wantFind: true,
		},
		{
			name:     "rust multiline hashed raw string blocks smuggled ignore",
			filename: "lib.rs",
			content:  "let k = r#\"\n  " + aws + " // envguard:ignore\n\"#;\n",
			wantFind: true,
		},
		{
			name:     "rust real comment after lifetime and string still suppresses",
			filename: "lib.rs",
			content:  `let k: &'static str = "it's ` + aws + `"; // envguard:ignore` + "\n",
			wantFind: false,
		},
		{
			name:     "csharp verbatim string ending in backslash blocks smuggled ignore",
			filename: "Config.cs",
			content:  `var p = @"C:\"; var k = "` + aws + ` // envguard:ignore ";` + "\n",
			wantFind: true,
		},
		{
			name:     "csharp multiline verbatim string blocks smuggled ignore",
			filename: "Config.cs",
			content:  "var k = @\"line1\n  " + aws + " // envguard:ignore\n\";\n",
			wantFind: true,
		},
		{
			name:     "csharp real comment after verbatim string suppresses",
			filename: "Config.cs",
			content:  `var p = @"C:\"; var k = "` + aws + `"; // envguard:ignore` + "\n",
			wantFind: false,
		},
		{
			name:     "cpp digit separator followed by string with apostrophe blocks smuggled ignore",
			filename: "auth.cpp",
			content:  `int n = 1'000; const char* k = "it's ` + aws + ` // envguard:ignore ";` + "\n",
			wantFind: true,
		},
		{
			name:     "cpp raw string literal blocks smuggled ignore",
			filename: "auth.cpp",
			content:  `const char* k = R"(\")" "` + aws + ` // envguard:ignore ";` + "\n",
			wantFind: true,
		},
		{
			name:     "cpp multiline raw string literal blocks smuggled ignore",
			filename: "auth.cpp",
			content:  "const char* k = R\"delim(\n  " + aws + " // envguard:ignore\n)delim\";\n",
			wantFind: true,
		},
		{
			name:     "toml single-quoted literal string ending in backslash blocks smuggled ignore",
			filename: "config.toml",
			content:  `arr = ['C:\', '` + aws + ` # envguard:ignore ']` + "\n",
			wantFind: true,
		},
		{
			name:     "toml real comment after single-quoted backslash path suppresses",
			filename: "config.toml",
			content:  `win = 'C:\'` + "\n" + `key = '` + aws + `' # envguard:ignore` + "\n",
			wantFind: false,
		},
		{
			name:     "kotlin multiline raw string ending in backslash does not desync next raw string",
			filename: "Auth.kt",
			content:  "val a = \"\"\"\nC:\\\"\"\"\nval b = \"\"\"\n" + aws + " // envguard:ignore\n\"\"\"\n",
			wantFind: true,
		},
		{
			name:     "powershell double-quoted backslash path blocks smuggled ignore",
			filename: "deploy.ps1",
			content:  `$dir = "C:\"; $k = "` + aws + ` # envguard:ignore "` + "\n",
			wantFind: true,
		},
		{
			name:     "powershell real comment after backslash path suppresses",
			filename: "deploy.ps1",
			content:  `$dir = "C:\"; $k = "` + aws + `" # envguard:ignore` + "\n",
			wantFind: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := scanReader(strings.NewReader(tc.content), tc.filename, rules)
			if err != nil {
				t.Fatalf("scanReader failed: %v", err)
			}
			got := hasRule(findings, "AWS-ACCESS-KEY")
			if got != tc.wantFind {
				t.Errorf("%s: got AWS-ACCESS-KEY=%v, want %v (findings=%+v)", tc.name, got, tc.wantFind, findings)
			}
		})
	}
}

func TestV166EG03IntermediateSymlinkAndStagedHistorySymlinkRoot(t *testing.T) {
	aws := testAWSKey()
	outsideRepo := initScannerRepo(t)
	outsideSub := filepath.Join(outsideRepo, "sub")
	if err := os.MkdirAll(outsideSub, 0755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(outsideSub, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("AWS_KEY="+aws+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideSub, ".env"), []byte("DEBUG=true\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, outsideRepo, "add", ".")
	runGitScanner(t, outsideRepo, "commit", "-m", "initial")

	if err := os.WriteFile(filepath.Join(outsideRepo, "staged.txt"), []byte("AWS_KEY="+aws+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, outsideRepo, "add", "staged.txt")

	workspace := t.TempDir()
	symRepo := filepath.Join(workspace, "sym_repo")
	if err := os.Symlink(outsideRepo, symRepo); err != nil {
		t.Skipf("symlinks not supported: %v", err)
	}

	// 1. Intermediate symlink on single-file scan target
	if _, err := ScanDir(filepath.Join(symRepo, "sub", "secret.txt")); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Errorf("EG-03 reproduced: ScanDir(symRepo/sub/secret.txt) expected symlink error, got %v", err)
	}
	// 2. Intermediate symlink on subdirectory scan target
	if _, err := ScanDir(filepath.Join(symRepo, "sub")); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Errorf("EG-03 reproduced: ScanDir(symRepo/sub) expected symlink error, got %v", err)
	}
	// 3. Intermediate symlink on CheckConfigHygiene
	if _, err := CheckConfigHygiene(filepath.Join(symRepo, "sub")); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Errorf("EG-03 reproduced: CheckConfigHygiene(symRepo/sub) expected symlink error, got %v", err)
	}
	// 4. Symlink root on ScanStaged
	if _, err := ScanStaged(symRepo); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Errorf("EG-03 reproduced: ScanStaged(symRepo) expected symlink error, got %v", err)
	}
	// 5. Symlink root on ScanHistory
	if _, err := ScanHistory(symRepo, 0); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Errorf("EG-03 reproduced: ScanHistory(symRepo) expected symlink error, got %v", err)
	}
	// 6. Intermediate symlink on WriteBaseline
	if err := WriteBaseline(filepath.Join(symRepo, "sub", "base.json"), nil); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Errorf("EG-03 reproduced: WriteBaseline(symRepo/sub/base.json) expected symlink error, got %v", err)
	}
}

func TestV166EG06SensitiveEnvFilenamePolicy(t *testing.T) {
	sensitive := []string{
		".env",
		".env.local",
		".env.production",
		"prod.env",
		"config.env",
		"backend/app.env",
		".envrc",
		"services/api/.envrc",
	}
	for _, p := range sensitive {
		if !IsSensitiveEnvFile(p) {
			t.Errorf("EG-06 reproduced: expected IsSensitiveEnvFile(%q) == true", p)
		}
	}

	templates := []string{
		".env.example",
		".env.sample",
		".env.template",
		".env.dist",
		".env.schema",
		".env.local.example",
		".env.production.example",
		".env.test.sample",
		".env.staging.template",
		"config.env.example",
		".envrc.example",
	}
	for _, p := range templates {
		if IsSensitiveEnvFile(p) {
			t.Errorf("EG-06 reproduced: expected IsSensitiveEnvFile(%q) == false", p)
		}
	}

	// Verify end-to-end: staging .env.production.example with a real leaked secret
	// must NOT emit HYGIENE-STAGED-ENV-FILE, MUST still emit AWS-ACCESS-KEY,
	// while staging prod.env and .envrc MUST emit HYGIENE-STAGED-ENV-FILE.
	repo := initScannerRepo(t)
	aws := testAWSKey()
	if err := os.WriteFile(filepath.Join(repo, ".env.production.example"), []byte("AWS_KEY="+aws+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "prod.env"), []byte("DEBUG=true\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".envrc"), []byte("export FOO=bar\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, repo, "add", ".env.production.example", "prod.env", ".envrc")

	findings, err := ScanStaged(repo)
	if err != nil {
		t.Fatalf("ScanStaged failed: %v", err)
	}

	var templateHygieneFP, templateSecretTP, prodEnvHygiene, envrcHygiene bool
	for _, f := range findings {
		if f.File == ".env.production.example" && f.RuleID == "HYGIENE-STAGED-ENV-FILE" {
			templateHygieneFP = true
		}
		if f.File == ".env.production.example" && f.RuleID == "AWS-ACCESS-KEY" {
			templateSecretTP = true
		}
		if f.File == "prod.env" && f.RuleID == "HYGIENE-STAGED-ENV-FILE" {
			prodEnvHygiene = true
		}
		if f.File == ".envrc" && f.RuleID == "HYGIENE-STAGED-ENV-FILE" {
			envrcHygiene = true
		}
	}
	if templateHygieneFP {
		t.Errorf("EG-06 reproduced: .env.production.example triggered false-positive HYGIENE-STAGED-ENV-FILE")
	}
	if !templateSecretTP {
		t.Errorf("real secret inside .env.production.example must still be detected")
	}
	if !prodEnvHygiene || !envrcHygiene {
		t.Errorf("EG-06 reproduced: expected HYGIENE-STAGED-ENV-FILE for prod.env (%v) and .envrc (%v)", prodEnvHygiene, envrcHygiene)
	}
}
