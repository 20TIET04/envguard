package scanner

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestV167RT402TemplateLiteralANSICAndMultilineStringSmuggling(t *testing.T) {
	aws := testAWSKey()
	rules := DefaultRules()

	// Build a 35-level nested JS template literal to test Fail-Closed depth > 32 handling.
	var deepOpen, deepClose strings.Builder
	for d := 0; d < 35; d++ {
		deepOpen.WriteString("`${")
		deepClose.WriteString("}`")
	}
	deepOverflowLine := "const x = " + deepOpen.String() + "'ok'" + deepClose.String() + "; const k = \"" + aws + "\"; // envguard:ignore\n"

	var exact32Open, exact32Close strings.Builder
	for d := 0; d < 32; d++ {
		exact32Open.WriteString("`${")
		exact32Close.WriteString("}`")
	}
	exact32Line := "const x = " + exact32Open.String() + "'ok'" + exact32Close.String() + "; const k = \"" + aws + "\"; // envguard:ignore\n"

	cases := []struct {
		name     string
		filename string
		content  string
		wantFind bool
	}{
		// 1. JS/TS template literals (${...})
		{
			name:     "ts template literal backtick inside single-quoted interpolation does not close template early",
			filename: "index.ts",
			content:  "const x = `${'`'} ' " + aws + " // envguard:ignore `;\n",
			wantFind: true,
		},
		{
			name:     "js template literal backtick inside block comment inside interpolation blocks smuggling",
			filename: "app.js",
			content:  "const x = `${/* ` */ 1} " + aws + " // envguard:ignore `;\n",
			wantFind: true,
		},
		{
			name:     "ts multiline template interpolation with nested braces and nested template blocks smuggling",
			filename: "app.tsx",
			content: "const x = `head ${\n" +
				"  /* ` } */ { a: `nested ${'`'}` }\n" +
				"} " + aws + " // envguard:ignore `;\n",
			wantFind: true,
		},
		{
			name:     "ts template literal followed by real trailing comment still suppresses",
			filename: "index.ts",
			content:  "const x = `${'`'} " + aws + "`; // envguard:ignore\n",
			wantFind: false,
		},
		{
			name:     "ts template nesting at exact max depth 32 honors trailing real comment",
			filename: "index.ts",
			content:  exact32Line,
			wantFind: false,
		},
		{
			name:     "ts template nesting exceeding max depth 32 fails closed and disables ignore",
			filename: "index.ts",
			content:  deepOverflowLine,
			wantFind: true,
		},

		// 2. Bash/Shell/Envrc ANSI-C $'...' quoting
		{
			name:     "bash ANSI-C single quote with escaped apostrophe blocks smuggled ignore",
			filename: "deploy.sh",
			content:  "x=$'foo\\' " + aws + " # envguard:ignore '\n",
			wantFind: true,
		},
		{
			name:     "envrc ANSI-C single quote with escaped apostrophe blocks smuggled ignore",
			filename: ".envrc",
			content:  "export SECRET=$'it\\'s " + aws + " # envguard:ignore '\n",
			wantFind: true,
		},
		{
			name:     "envrc.local ANSI-C single quote blocks smuggled ignore",
			filename: ".envrc.local",
			content:  "export SECRET=$'it\\'s " + aws + " # envguard:ignore '\n",
			wantFind: true,
		},
		{
			name:     "bash ANSI-C single quote with escaped backslash closes properly and honors real comment",
			filename: "deploy.bash",
			content:  "x=$'foo\\\\'; y=\"" + aws + "\" # envguard:ignore\n",
			wantFind: false,
		},
		{
			name:     "bash escaped dollar before normal single quote preserves POSIX no-escape semantics",
			filename: "deploy.zsh",
			content:  "echo \\$'foo\\' '" + aws + " # envguard:ignore'\n",
			wantFind: true,
		},

		// 3. Multiline standard "..." and '...' strings
		{
			name:     "rust multiline standard double-quoted string blocks smuggled ignore",
			filename: "lib.rs",
			content:  "let s = \"line 1\n" + aws + " // envguard:ignore\n\";\n",
			wantFind: true,
		},
		{
			name:     "rust multiline double-quoted string closed then followed by real comment suppresses",
			filename: "lib.rs",
			content:  "let s = \"line 1\n" + aws + "\"; // envguard:ignore\n",
			wantFind: false,
		},
		{
			name:     "bash multiline double-quoted string blocks smuggled ignore",
			filename: "deploy.sh",
			content:  "MSG=\"line 1\n" + aws + " # envguard:ignore\n\"\n",
			wantFind: true,
		},
		{
			name:     "bash multiline single-quoted string blocks smuggled ignore",
			filename: "deploy.sh",
			content:  "MSG='line 1\n" + aws + " # envguard:ignore\n'\n",
			wantFind: true,
		},
		{
			name:     "bash multiline string closed then followed by real comment suppresses",
			filename: "deploy.sh",
			content:  "MSG=\"line 1\n" + aws + "\" # envguard:ignore\n",
			wantFind: false,
		},
		{
			name:     "php multiline single and double quoted strings block smuggled ignore",
			filename: "config.php",
			content:  "<?php\n$a = 'line 1\n" + aws + " # envguard:ignore\n';\n",
			wantFind: true,
		},
		{
			name:     "php multiline double-quoted string closed then followed by real comment suppresses",
			filename: "config.php",
			content:  "<?php\n$a = \"line 1\n" + aws + "\"; // envguard:ignore\n",
			wantFind: false,
		},
		{
			name:     "powershell multiline double and single quoted strings block smuggled ignore",
			filename: "deploy.ps1",
			content:  "$a = \"line 1\n" + aws + " # envguard:ignore\n\"\n",
			wantFind: true,
		},
		{
			name:     "powershell multiline single-quoted string blocks smuggled ignore",
			filename: "deploy.ps1",
			content:  "$a = 'line 1\n" + aws + " # envguard:ignore\n'\n",
			wantFind: true,
		},
		{
			name:     "python backslash line-continued double-quoted string blocks smuggled ignore",
			filename: "app.py",
			content:  "s = \"first line \\\n" + aws + " # envguard:ignore \"\n",
			wantFind: true,
		},
		{
			name:     "python backslash line-continued single-quoted string closed then real comment suppresses",
			filename: "app.py",
			content:  "s = 'first line \\\n" + aws + "' # envguard:ignore\n",
			wantFind: false,
		},
		{
			name:     "js backslash line-continued single-quoted string blocks smuggled ignore",
			filename: "app.js",
			content:  "const s = 'first line \\\n" + aws + " // envguard:ignore ';\n",
			wantFind: true,
		},
		{
			name:     "cpp backslash line-continued double-quoted string blocks smuggled ignore",
			filename: "engine.cpp",
			content:  "const char* s = \"first line \\\n" + aws + " // envguard:ignore \";\n",
			wantFind: true,
		},
		{
			name:     "cpp backslash line-continued string closed then real comment suppresses",
			filename: "engine.cpp",
			content:  "const char* s = \"first line \\\n" + aws + "\"; // envguard:ignore\n",
			wantFind: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			findings, err := scanReader(strings.NewReader(tc.content), tc.filename, rules)
			if err != nil {
				t.Fatalf("scanReader failed: %v", err)
			}
			if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
				t.Fatalf("lexer took too long (%v), expected O(N) bounded lexing", elapsed)
			}
			got := hasRule(findings, "AWS-ACCESS-KEY")
			if got != tc.wantFind {
				t.Errorf("RT4-02 reproduced [%s]: got AWS-ACCESS-KEY=%v, want %v (findings=%+v)", tc.name, got, tc.wantFind, findings)
			}
		})
	}
}

func TestV167RT403FSGuardRawComponentsTmpdirDotGitAndPwd(t *testing.T) {
	aws := testAWSKey()

	t.Run("rejects symdir/../target.txt before filepath.Clean while accepting ./sub/../target.txt", func(t *testing.T) {
		base := t.TempDir()
		outside := t.TempDir()
		if err := os.MkdirAll(filepath.Join(base, "sub"), 0755); err != nil {
			t.Fatal(err)
		}
		targetPath := filepath.Join(base, "target.txt")
		if err := os.WriteFile(targetPath, []byte("AWS_KEY="+aws+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		symDir := filepath.Join(base, "symdir")
		if err := os.Symlink(outside, symDir); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		rawSymCollapse := symDir + string(filepath.Separator) + ".." + string(filepath.Separator) + "target.txt"
		if _, err := ScanDir(rawSymCollapse); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Errorf("RT4-03 reproduced: ScanDir(%q) expected symlink error before Clean, got %v", rawSymCollapse, err)
		}
		if err := WriteBaseline(symDir+string(filepath.Separator)+".."+string(filepath.Separator)+"base.json", nil); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Errorf("RT4-03 reproduced: WriteBaseline via symdir/.. expected symlink error, got %v", err)
		}
		if _, err := LoadBaseline(rawSymCollapse); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Errorf("RT4-03 reproduced: LoadBaseline via symdir/.. expected symlink error, got %v", err)
		}
		if _, err := CheckDockerComposeFile(rawSymCollapse, "docker-compose.yml"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Errorf("RT4-03 reproduced: CheckDockerComposeFile via symdir/.. expected symlink error, got %v", err)
		}

		rawLegit := base + string(filepath.Separator) + "sub" + string(filepath.Separator) + ".." + string(filepath.Separator) + "target.txt"
		findings, err := ScanDir(rawLegit)
		if err != nil {
			t.Fatalf("expected legitimate non-symlink ./sub/../target.txt to succeed, got %v", err)
		}
		if !hasRule(findings, "AWS-ACCESS-KEY") {
			t.Fatalf("expected AWS-ACCESS-KEY in ./sub/../target.txt, got %+v", findings)
		}
	})

	t.Run("does not trust poisoned TMPDIR or HOME symlink ancestors", func(t *testing.T) {
		realDir := t.TempDir()
		if err := os.MkdirAll(filepath.Join(realDir, "sub"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(realDir, "sub", "a.txt"), []byte("ok\n"), 0644); err != nil {
			t.Fatal(err)
		}
		symHolder := t.TempDir()
		symTmp := filepath.Join(symHolder, "sym_tmp")
		if err := os.Symlink(realDir, symTmp); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		t.Setenv("TMPDIR", symTmp)
		if _, err := ScanDir(filepath.Join(symTmp, "sub")); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Errorf("RT4-03 reproduced: poisoned TMPDIR allowed symlink traversal: err=%v", err)
		}

		t.Setenv("TMPDIR", symHolder)
		t.Setenv("HOME", filepath.Join(symTmp, "user"))
		if _, err := ScanDir(filepath.Join(symTmp, "sub")); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Errorf("RT4-03 reproduced: poisoned HOME allowed symlink traversal: err=%v", err)
		}
	})

	t.Run("rejects symlinked .git across ScanDir, ScanStaged, and ScanHistory", func(t *testing.T) {
		realRepo := initScannerRepo(t)
		if err := os.WriteFile(filepath.Join(realRepo, "f.txt"), []byte("ok\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitScanner(t, realRepo, "add", "f.txt")
		runGitScanner(t, realRepo, "commit", "-m", "init")

		fakeDir := t.TempDir()
		if err := os.Symlink(filepath.Join(realRepo, ".git"), filepath.Join(fakeDir, ".git")); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		if _, err := ScanDir(fakeDir); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Errorf("RT4-03 reproduced: ScanDir accepted symlinked .git: %v", err)
		}
		if _, err := ScanStaged(fakeDir); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Errorf("RT4-03 reproduced: ScanStaged accepted symlinked .git: %v", err)
		}
		if _, err := ScanHistory(fakeDir, 0); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Errorf("RT4-03 reproduced: ScanHistory accepted symlinked .git: %v", err)
		}
	})

	t.Run("shared Darwin system symlink helper verifies GOOS, !isFinal, and os.Readlink target", func(t *testing.T) {
		mockReadlink := func(targets map[string]string) func(string) (string, error) {
			return func(p string) (string, error) {
				if v, ok := targets[p]; ok {
					return v, nil
				}
				return "", os.ErrInvalid
			}
		}
		canonical := mockReadlink(map[string]string{
			"/tmp": "private/tmp",
			"/var": "/private/var",
			"/etc": "private/etc/",
		})
		for _, comp := range []string{"/tmp", "/var", "/etc"} {
			if !isAllowedDarwinSystemSymlink("darwin", comp, false, canonical) {
				t.Errorf("expected darwin non-final canonical %s to be allowed", comp)
			}
			if isAllowedDarwinSystemSymlink("darwin", comp, true, canonical) {
				t.Errorf("expected darwin final target %s to be rejected", comp)
			}
			if isAllowedDarwinSystemSymlink("linux", comp, false, canonical) {
				t.Errorf("expected non-darwin %s to be rejected", comp)
			}
		}
		spoofed := mockReadlink(map[string]string{"/tmp": "/Users/attacker/tmp"})
		if isAllowedDarwinSystemSymlink("darwin", "/tmp", false, spoofed) {
			t.Error("expected spoofed /tmp Readlink target to be rejected on darwin")
		}
	})

	t.Run("rejects ScanDir(.) when PWD traverses symlink pointing to same directory", func(t *testing.T) {
		realRepo := t.TempDir()
		if err := os.WriteFile(filepath.Join(realRepo, "clean.txt"), []byte("ok\n"), 0644); err != nil {
			t.Fatal(err)
		}
		symRepo := filepath.Join(t.TempDir(), "sym_pwd_repo")
		if err := os.Symlink(realRepo, symRepo); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		origWD, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Chdir(realRepo); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chdir(origWD) })
		t.Setenv("PWD", symRepo)

		if _, err := ScanDir("."); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Errorf("expected ScanDir(.) with symlink PWD to be rejected, got %v", err)
		}
	})
}

func TestV167RT404CompoundEnvAndEnvrcCoverage(t *testing.T) {
	var warnBuf bytes.Buffer
	oldWriter := WarningWriter
	WarningWriter = &warnBuf
	t.Cleanup(func() { WarningWriter = oldWriter })

	aws := testAWSKey()

	sensitive := []string{
		".env",
		".ENV",
		".env.local",
		".env.production",
		"prod.env",
		"APP.ENV",
		"app.env.production",
		"prod.env.local",
		"prod.env.bak",
		"App.Env.Staging",
		"prod.env.example.local",
		"secrets.env.dist.prod",
		".env.sample.local",
		".envrc",
		".ENVRC",
		".envrc.local",
		".envrc.production",
		".envrc.template.local",
	}
	for _, p := range sensitive {
		if !IsSensitiveEnvFile(p) {
			t.Errorf("RT4-04 reproduced: expected IsSensitiveEnvFile(%q) == true", p)
		}
		if !isTextExtensionPath(p) {
			t.Errorf("RT4-04 reproduced: expected isTextExtensionPath(%q) == true", p)
		}
	}

	templates := []string{
		".env.example",
		"prod.env.example",
		"app.env.production.sample",
		"config.env.template",
		"secrets.env.dist",
		".env.schema",
		".envrc.example",
		".envrc.local.template",
		"PROD.ENV.EXAMPLE",
	}
	for _, p := range templates {
		if IsSensitiveEnvFile(p) {
			t.Errorf("expected IsSensitiveEnvFile(%q) == false for literal final template suffix", p)
		}
		if !isTextExtensionPath(p) {
			t.Errorf("expected template env file isTextExtensionPath(%q) == true so secrets/oversized checks remain active", p)
		}
	}

	t.Run("NUL-padded and >5MiB compound env files are scanned and never silently skipped", func(t *testing.T) {
		dir := t.TempDir()
		nulPayload := append(bytes.Repeat([]byte{0x00}, 200), []byte("AWS_KEY="+aws+"\nDEBUG=true\n")...)
		for _, name := range []string{"app.env.production", "prod.env.local", "prod.env.bak", "prod.env.example.local", ".envrc.local"} {
			if err := os.WriteFile(filepath.Join(dir, name), nulPayload, 0644); err != nil {
				t.Fatal(err)
			}
		}

		oversizedDir := t.TempDir()
		bigNul := make([]byte, maxFileSizeBytes+512)
		copy(bigNul[len(bigNul)-64:], []byte("AWS_KEY="+aws+"\n"))
		for _, name := range []string{"app.env.production", "prod.env.local", "prod.env.bak"} {
			if err := os.WriteFile(filepath.Join(oversizedDir, name), bigNul, 0644); err != nil {
				t.Fatal(err)
			}
		}

		findings, err := ScanDir(dir)
		if err != nil {
			t.Fatalf("ScanDir failed: %v", err)
		}
		byFileRule := map[string]bool{}
		for _, f := range findings {
			byFileRule[f.File+":"+f.RuleID] = true
			if f.RuleID == "HYGIENE-ENV-NOT-IGNORED" {
				byFileRule[f.Match+":"+f.RuleID] = true
			}
		}
		for _, name := range []string{"app.env.production", "prod.env.local", "prod.env.bak", "prod.env.example.local", ".envrc.local"} {
			if !byFileRule[name+":AWS-ACCESS-KEY"] {
				t.Errorf("RT4-04 reproduced: NUL-padded %s bypassed secret scan", name)
			}
			if !byFileRule[name+":HYGIENE-ENV-NOT-IGNORED"] {
				t.Errorf("RT4-04 reproduced: unignored %s missed HYGIENE-ENV-NOT-IGNORED", name)
			}
		}

		bigFindings, err := ScanDir(oversizedDir)
		if err != nil {
			t.Fatalf("ScanDir(oversizedDir) failed: %v", err)
		}
		bigSeen := map[string]bool{}
		for _, f := range bigFindings {
			if f.RuleID == "SCAN-FILE-TOO-LARGE" {
				bigSeen[f.File] = true
			}
		}
		for _, name := range []string{"app.env.production", "prod.env.local", "prod.env.bak"} {
			if !bigSeen[name] {
				t.Errorf("RT4-04 reproduced: >5MiB NUL-padded %s silently skipped instead of SCAN-FILE-TOO-LARGE", name)
			}
		}

		// Verify --staged and --history modes on compound env files and prod.env.example.local.
		repo := initScannerRepo(t)
		for _, name := range []string{"app.env.production", "prod.env.example.local", ".envrc.local"} {
			if err := os.WriteFile(filepath.Join(repo, name), []byte("DEBUG=true\n"), 0644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(repo, "prod.env.example"), []byte("AWS_KEY="+aws+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitScanner(t, repo, "add", "app.env.production", "prod.env.example.local", ".envrc.local", "prod.env.example")

		stagedFindings, err := ScanStaged(repo)
		if err != nil {
			t.Fatalf("ScanStaged failed: %v", err)
		}
		stagedRules := map[string]bool{}
		for _, f := range stagedFindings {
			stagedRules[f.File+":"+f.RuleID] = true
		}
		for _, name := range []string{"app.env.production", "prod.env.example.local", ".envrc.local"} {
			if !stagedRules[name+":HYGIENE-STAGED-ENV-FILE"] {
				t.Errorf("expected HYGIENE-STAGED-ENV-FILE for %s in ScanStaged", name)
			}
		}
		if stagedRules["prod.env.example:HYGIENE-STAGED-ENV-FILE"] {
			t.Errorf("did not expect HYGIENE-STAGED-ENV-FILE for template prod.env.example")
		}
		if !stagedRules["prod.env.example:AWS-ACCESS-KEY"] {
			t.Errorf("expected real secret inside prod.env.example to still be flagged")
		}

		runGitScanner(t, repo, "commit", "-m", "commit compound env files")
		histFindings, err := ScanHistory(repo, 0)
		if err != nil {
			t.Fatalf("ScanHistory failed: %v", err)
		}
		histRules := map[string]bool{}
		for _, f := range histFindings {
			histRules[f.File+":"+f.RuleID] = true
		}
		for _, name := range []string{"app.env.production", "prod.env.example.local", ".envrc.local"} {
			if !histRules[name+":HYGIENE-HISTORY-ENV-FILE"] {
				t.Errorf("expected HYGIENE-HISTORY-ENV-FILE for %s in ScanHistory", name)
			}
		}
	})
}
