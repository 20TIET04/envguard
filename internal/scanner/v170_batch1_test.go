package scanner

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV170Batch1RT501EnvCodeExtensionRoutingAndHygiene(t *testing.T) {
	var warnBuf bytes.Buffer
	oldWriter := WarningWriter
	WarningWriter = &warnBuf
	t.Cleanup(func() { WarningWriter = oldWriter })

	aws := testAWSKey()
	rules := DefaultRules()

	t.Run("source/code/markup *.env.<ext> files are not sensitive env files but stay text-scanned", func(t *testing.T) {
		nonSensitiveCodeFiles := []string{
			"app.env.config.js",
			"my.env.go",
			"service.env.test.ts",
			"app.env.ts",
			"src/app.env.tsx",
			"src/app.env.jsx",
			"config.env.mjs",
			"config.env.cjs",
			"settings.env.py",
			"config.env.rs",
			"App.env.java",
			"Config.env.cs",
			"env.c",
			"app.env.c",
			"app.env.cpp",
			"app.env.h",
			"app.env.hpp",
			"app.env.rb",
			"app.env.php",
			"App.env.swift",
			"App.env.kt",
			"App.env.scala",
			"seed.env.sql",
			"index.env.html",
			"theme.env.css",
			"theme.env.scss",
			"Widget.env.vue",
			"Widget.env.svelte",
			".env.ts",
			"APP.ENV.TS",
		}
		for _, p := range nonSensitiveCodeFiles {
			if IsSensitiveEnvFile(p) {
				t.Errorf("RT5-01 reproduced: expected IsSensitiveEnvFile(%q) == false", p)
			}
			if !isTextExtensionPath(p) {
				t.Errorf("expected isTextExtensionPath(%q) == true so NUL/>5MiB content checks remain active", p)
			}
		}

		stillSensitiveEnvFiles := []string{
			".env",
			".envrc",
			".env.local",
			".env.production",
			"app.env.production",
			"prod.env.local",
			"prod.env.bak",
			".envrc.local",
			"prod.env.example.local",
			"secrets.env.dist.prod",
			".env.sh",
			"app.env.sh",
		}
		for _, p := range stillSensitiveEnvFiles {
			if !IsSensitiveEnvFile(p) {
				t.Errorf("expected IsSensitiveEnvFile(%q) == true", p)
			}
		}

		exemptTemplates := []string{
			".env.local.example",
			".env.schema",
			"app.env.production.sample",
			"secrets.env.dist",
			"config.env.template",
		}
		for _, p := range exemptTemplates {
			if IsSensitiveEnvFile(p) {
				t.Errorf("expected IsSensitiveEnvFile(%q) == false for exact-final-suffix template", p)
			}
			if !isTextExtensionPath(p) {
				t.Errorf("expected template %q to remain a text-extension path", p)
			}
		}
	})

	t.Run("clean staged *.env.<code_ext> pass without HYGIENE-STAGED-ENV-FILE or HYGIENE-ENV-NOT-IGNORED", func(t *testing.T) {
		repo := initScannerRepo(t)
		files := map[string]string{
			"app.env.config.js":   "module.exports = { port: process.env.PORT || 3000 };\n",
			"my.env.go":           "package main\n\nvar EnvName = \"production\"\n",
			"service.env.test.ts": "export const testEnv = { retries: 3 };\n",
			"app.env.ts":          "export const apiUrl = process.env.API_URL ?? 'https://example.com';\n",
		}
		var names []string
		for name, body := range files {
			if err := os.WriteFile(filepath.Join(repo, name), []byte(body), 0644); err != nil {
				t.Fatal(err)
			}
			names = append(names, name)
		}
		runGitScanner(t, repo, append([]string{"add"}, names...)...)

		stagedFindings, err := ScanStaged(repo)
		if err != nil {
			t.Fatalf("ScanStaged failed: %v", err)
		}
		if len(stagedFindings) != 0 {
			t.Errorf("RT5-01 reproduced: expected 0 staged findings for clean *.env.<code_ext>, got %+v", stagedFindings)
		}

		dirFindings, err := ScanDir(repo)
		if err != nil {
			t.Fatalf("ScanDir failed: %v", err)
		}
		if len(dirFindings) != 0 {
			t.Errorf("RT5-01 reproduced: expected 0 directory findings for clean *.env.<code_ext>, got %+v", dirFindings)
		}
	})

	t.Run("app.env.ts uses TypeScript lexer: blocks # envguard:ignore smuggling and honors // envguard:ignore", func(t *testing.T) {
		smuggledTS := "export const s = `\n" + aws + " # envguard:ignore\n`;\n"
		findings, err := scanReader(strings.NewReader(smuggledTS), "app.env.ts", rules)
		if err != nil {
			t.Fatalf("scanReader failed: %v", err)
		}
		if !hasRule(findings, "AWS-ACCESS-KEY") {
			t.Errorf("RT5-01 reproduced: app.env.ts allowed '# envguard:ignore' smuggling inside template literal")
		}

		legitIgnoreTS := `export const s = "` + aws + `"; // envguard:ignore` + "\n"
		findingsDefault, err := scanReaderWithOptions(strings.NewReader(legitIgnoreTS), "app.env.ts", rules, ScanOptions{NoIgnore: false})
		if err != nil {
			t.Fatalf("scanReaderWithOptions failed: %v", err)
		}
		if hasRule(findingsDefault, "AWS-ACCESS-KEY") {
			t.Errorf("RT5-01 reproduced: legitimate '// envguard:ignore' in app.env.ts failed to suppress finding: %+v", findingsDefault)
		}

		findingsNoIgnore, err := scanReaderWithOptions(strings.NewReader(legitIgnoreTS), "app.env.ts", rules, ScanOptions{NoIgnore: true})
		if err != nil {
			t.Fatalf("scanReaderWithOptions(NoIgnore) failed: %v", err)
		}
		if !hasRule(findingsNoIgnore, "AWS-ACCESS-KEY") {
			t.Errorf("expected --no-ignore to report AWS-ACCESS-KEY in app.env.ts")
		}

		// Also verify .env.sh routes to shell ANSI-C quoting rules rather than naive '#'
		smuggledEnvSh := "export K=$'foo\\' " + aws + " # envguard:ignore '\n"
		shFindings, err := scanReader(strings.NewReader(smuggledEnvSh), ".env.sh", rules)
		if err != nil {
			t.Fatalf("scanReader(.env.sh) failed: %v", err)
		}
		if !hasRule(shFindings, "AWS-ACCESS-KEY") {
			t.Errorf("RT5-01 reproduced: .env.sh did not use shell ANSI-C lexer rules")
		}
	})

	t.Run("*.env.<code_ext> and template exemptions still enforce secret, NUL-padded, and >5MiB scanning", func(t *testing.T) {
		dir := t.TempDir()
		nulSecret := append(bytes.Repeat([]byte{0x00}, 128), []byte("const k = \""+aws+"\";\n")...)
		for _, name := range []string{"app.env.ts", ".env.local.example", ".env.schema"} {
			if err := os.WriteFile(filepath.Join(dir, name), nulSecret, 0644); err != nil {
				t.Fatal(err)
			}
		}

		findings, err := ScanDir(dir)
		if err != nil {
			t.Fatalf("ScanDir failed: %v", err)
		}
		byFile := map[string]bool{}
		for _, f := range findings {
			byFile[f.File+":"+f.RuleID] = true
			if f.RuleID == "HYGIENE-ENV-NOT-IGNORED" {
				byFile[f.Match+":"+f.RuleID] = true
			}
		}
		for _, name := range []string{"app.env.ts", ".env.local.example", ".env.schema"} {
			if !byFile[name+":AWS-ACCESS-KEY"] {
				t.Errorf("expected NUL-padded %s to be scanned for AWS-ACCESS-KEY, got %+v", name, findings)
			}
			if byFile[name+":HYGIENE-ENV-NOT-IGNORED"] {
				t.Errorf("did not expect HYGIENE-ENV-NOT-IGNORED for %s, got %+v", name, findings)
			}
		}

		bigDir := t.TempDir()
		bigPayload := make([]byte, maxFileSizeBytes+256)
		copy(bigPayload, []byte("export const x = 'hello';\n"))
		if err := os.WriteFile(filepath.Join(bigDir, "app.env.ts"), bigPayload, 0644); err != nil {
			t.Fatal(err)
		}
		bigFindings, err := ScanDir(bigDir)
		if err != nil {
			t.Fatalf("ScanDir(bigDir) failed: %v", err)
		}
		if !hasRule(bigFindings, "SCAN-FILE-TOO-LARGE") {
			t.Errorf("expected >5MiB app.env.ts to emit SCAN-FILE-TOO-LARGE, got %+v", bigFindings)
		}
	})
}

func TestV170Batch1RT502DotGitRegularFileValidation(t *testing.T) {
	t.Run("rejects regular .git file pointing to symlinked gitdir (including relative symdir/.. before Clean)", func(t *testing.T) {
		parent := t.TempDir()
		victimRepo := filepath.Join(parent, "victim")
		if err := os.MkdirAll(victimRepo, 0755); err != nil {
			t.Fatal(err)
		}
		runGitScanner(t, victimRepo, "init")
		runGitScanner(t, victimRepo, "config", "user.email", "test@example.com")
		runGitScanner(t, victimRepo, "config", "user.name", "Test")
		if err := os.WriteFile(filepath.Join(victimRepo, "secret.txt"), []byte("AWS_KEY="+testAWSKey()+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitScanner(t, victimRepo, "add", "secret.txt")
		runGitScanner(t, victimRepo, "commit", "-m", "c1")

		symParent := t.TempDir()
		symGit := filepath.Join(symParent, "sym_git")
		if err := os.Symlink(filepath.Join(victimRepo, ".git"), symGit); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		craftDir := filepath.Join(parent, "craft")
		if err := os.MkdirAll(craftDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(craftDir, ".git"), []byte("gitdir: "+symGit+"\n"), 0644); err != nil {
			t.Fatal(err)
		}

		if _, err := ScanDir(craftDir); err == nil {
			t.Errorf("RT5-02 reproduced: ScanDir accepted regular .git pointing to symlinked gitdir")
		}
		if _, err := ScanStaged(craftDir); err == nil {
			t.Errorf("RT5-02 reproduced: ScanStaged accepted regular .git pointing to symlinked gitdir")
		}
		if _, err := ScanHistory(craftDir, 0); err == nil {
			t.Errorf("RT5-02 reproduced: ScanHistory accepted regular .git pointing to symlinked gitdir")
		}

		// Relative gitdir traversing symdir/.. before filepath.Clean must also be rejected.
		symCollapse := filepath.Join(parent, "sym_collapse")
		if err := os.Symlink(symParent, symCollapse); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(craftDir, ".git"), []byte("gitdir: ../sym_collapse/../victim/.git\r\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := ScanDir(craftDir); err == nil {
			t.Errorf("expected relative gitdir traversing ../sym_collapse/.. before filepath.Clean to be rejected")
		}
	})

	t.Run("rejects symlinked commondir inside gitdir", func(t *testing.T) {
		mainRepo := initScannerRepo(t)
		if err := os.WriteFile(filepath.Join(mainRepo, "a.txt"), []byte("ok\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitScanner(t, mainRepo, "add", "a.txt")
		runGitScanner(t, mainRepo, "commit", "-m", "init")

		wtDir := filepath.Join(t.TempDir(), "wt")
		runGitScanner(t, mainRepo, "worktree", "add", wtDir, "-b", "wt-commondir")

		// Replace <gitdir>/commondir with a symlink.
		wtGitRaw, err := os.ReadFile(filepath.Join(wtDir, ".git"))
		if err != nil {
			t.Fatal(err)
		}
		wtGitDir := strings.TrimSpace(strings.TrimPrefix(string(wtGitRaw), "gitdir:"))
		commondirPath := filepath.Join(wtGitDir, "commondir")
		realCommondir := filepath.Join(t.TempDir(), "real-commondir")
		if err := os.WriteFile(realCommondir, []byte(filepath.Join(mainRepo, ".git")+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(commondirPath); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(realCommondir, commondirPath); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		if _, err := ScanDir(wtDir); err == nil {
			t.Errorf("RT5-02 reproduced: ScanDir accepted symlinked commondir")
		}
		if _, err := ScanStaged(wtDir); err == nil {
			t.Errorf("RT5-02 reproduced: ScanStaged accepted symlinked commondir")
		}
		if _, err := ScanHistory(wtDir, 0); err == nil {
			t.Errorf("RT5-02 reproduced: ScanHistory accepted symlinked commondir")
		}
	})

	t.Run("rejects oversized and binary .git regular files", func(t *testing.T) {
		oversizedDir := t.TempDir()
		bigDotGit := "gitdir: " + strings.Repeat("a", 16*1024) + "\n"
		if err := os.WriteFile(filepath.Join(oversizedDir, ".git"), []byte(bigDotGit), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := ScanDir(oversizedDir); err == nil {
			t.Errorf("RT5-02 reproduced: ScanDir did not fail closed on oversized .git regular file")
		}

		binDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(binDir, ".git"), []byte("gitdir: foo\x00bar\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := ScanDir(binDir); err == nil {
			t.Errorf("RT5-02 reproduced: ScanDir did not fail closed on binary .git regular file")
		}
	})
}

func TestV170Batch1RT503BashPIDDollarAndPHPHeredocBacktickLexing(t *testing.T) {
	aws := testAWSKey()
	rules := DefaultRules()

	cases := []struct {
		name     string
		filename string
		content  string
		noIgnore bool
		wantFind bool
	}{
		// 1. Bash/Shell/envrc $$ vs $'...' vs $$$'...'
		{
			name:     "bash PID $$ before single quote is POSIX single-quoted, not ANSI-C",
			filename: "deploy.sh",
			content:  "echo $$'a\\' '" + aws + " # envguard:ignore '\n",
			wantFind: true,
		},
		{
			name:     "envrc PID $$ before single quote blocks smuggled ignore",
			filename: ".envrc",
			content:  "echo $$'a\\' '" + aws + " # envguard:ignore '\n",
			wantFind: true,
		},
		{
			name:     "bash $$$ odd dollar count before single quote remains ANSI-C quoting",
			filename: "deploy.sh",
			content:  "echo $$$'a\\' " + aws + " # envguard:ignore '\n",
			wantFind: true,
		},
		{
			name:     "bash $$$ ANSI-C quote closed properly still honors trailing real comment",
			filename: "deploy.sh",
			content:  "x=$$$'a\\\\'; y=\"" + aws + "\" # envguard:ignore\n",
			wantFind: false,
		},
		{
			name:     "bash $$$$ even dollar count before single quote is POSIX single-quoted",
			filename: "deploy.bash",
			content:  "echo $$$$'a\\' '" + aws + " # envguard:ignore '\n",
			wantFind: true,
		},

		// 2. PHP Nowdoc, Heredoc, Quoted Heredoc, Indented 7.3+ Terminator, and Backticks
		{
			name:     "php nowdoc <<<'EOT' blocks smuggled # envguard:ignore",
			filename: "config.php",
			content:  "<?php\n$s = <<<'EOT'\n" + aws + " # envguard:ignore\nEOT;\n",
			wantFind: true,
		},
		{
			name:     "php unquoted heredoc <<<EOT blocks smuggled // and # envguard:ignore",
			filename: "config.php",
			content:  "<?php\n$s = <<<EOT\n" + aws + " # envguard:ignore\n" + aws + " // envguard:ignore\nEOT;\n",
			wantFind: true,
		},
		{
			name:     "php double-quoted heredoc <<<\"EOT\" with PHP 7.3 indented terminator blocks smuggled ignore",
			filename: "config.php",
			content:  "<?php\n$s = <<<\"EOT\"\n    " + aws + " # envguard:ignore\n    EOT;\n",
			wantFind: true,
		},
		{
			name:     "php multiline backtick execution string blocks smuggled ignore",
			filename: "config.php",
			content:  "<?php\n$out = `echo\n" + aws + " # envguard:ignore\n`;\n",
			wantFind: true,
		},
		{
			name:     "php backtick execution string with escaped backtick blocks smuggled ignore",
			filename: "config.php",
			content:  "<?php\n$out = `echo \\` " + aws + " # envguard:ignore `;\n",
			wantFind: true,
		},
		{
			name:     "php closing heredoc terminator followed by legitimate ignore comment suppresses by default",
			filename: "config.php",
			content:  "<?php\n$s = <<<'EOT'\nhello\nEOT . \"" + aws + "\"; // envguard:ignore\n",
			wantFind: false,
		},
		{
			name:     "php closing heredoc terminator followed by ignore comment still reports under --no-ignore",
			filename: "config.php",
			content:  "<?php\n$s = <<<'EOT'\nhello\nEOT . \"" + aws + "\"; // envguard:ignore\n",
			noIgnore: true,
			wantFind: true,
		},
		{
			name:     "php comment after heredoc closes on next line works normally",
			filename: "config.php",
			content:  "<?php\n$s = <<<EOT\nhello\nEOT;\n$k = \"" + aws + "\"; # envguard:ignore\n",
			wantFind: false,
		},
		{
			name:     "php malformed heredoc with >128-byte label fails closed",
			filename: "config.php",
			content:  "<?php\n$s = <<<" + strings.Repeat("A", 130) + "\n$k = \"" + aws + "\"; // envguard:ignore\n",
			wantFind: true,
		},
		{
			name:     "php malformed heredoc with unclosed quote fails closed",
			filename: "config.php",
			content:  "<?php\n$s = <<<'EOT\n$k = \"" + aws + "\"; // envguard:ignore\n",
			wantFind: true,
		},
		{
			name:     "php malformed heredoc with trailing comment on opener line fails closed",
			filename: "config.php",
			content:  "<?php\n$s = <<<EOT // envguard:ignore\n$k = \"" + aws + "\"; // envguard:ignore\n",
			wantFind: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := scanReaderWithOptions(strings.NewReader(tc.content), tc.filename, rules, ScanOptions{NoIgnore: tc.noIgnore})
			if err != nil {
				t.Fatalf("scanReaderWithOptions failed: %v", err)
			}
			got := hasRule(findings, "AWS-ACCESS-KEY")
			if got != tc.wantFind {
				t.Errorf("RT5-03 reproduced [%s]: got AWS-ACCESS-KEY=%v, want %v (findings=%+v)", tc.name, got, tc.wantFind, findings)
			}
		})
	}
}
