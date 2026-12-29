package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV170Batch1RT501CLICodeExtEnvFiles(t *testing.T) {
	binPath := buildEnvguardTestBinary(t)
	aws := "AKIA" + "1234567890ABCDEF"

	t.Run("staged clean *.env.<code_ext> exit 0 without HYGIENE-STAGED-ENV-FILE", func(t *testing.T) {
		repo := initCmdTestRepo(t)
		for _, name := range []string{"app.env.config.js", "my.env.go", "service.env.test.ts", "app.env.ts"} {
			if err := os.WriteFile(filepath.Join(repo, name), []byte("// clean source file\n"), 0644); err != nil {
				t.Fatal(err)
			}
		}
		runGitCmdTest(t, repo, "add", "app.env.config.js", "my.env.go", "service.env.test.ts", "app.env.ts")

		code, stdout, stderr := runCLISplit(t, binPath, repo, nil, "scan", "--staged")
		if code != ExitCodeOK {
			t.Fatalf("RT5-01 reproduced: expected rc=0 for clean staged *.env.<code_ext>, got %d (stdout=%q stderr=%q)", code, stdout, stderr)
		}
	})

	t.Run("app.env.ts catches smuggled # envguard:ignore (rc=1) and honors // envguard:ignore unless --no-ignore", func(t *testing.T) {
		dir := t.TempDir()
		smuggledPath := filepath.Join(dir, "app.env.ts")
		smuggledBody := "export const s = `\n" + aws + " # envguard:ignore\n`;\n"
		if err := os.WriteFile(smuggledPath, []byte(smuggledBody), 0644); err != nil {
			t.Fatal(err)
		}
		code, _, _ := runCLISplit(t, binPath, dir, nil, "scan", smuggledPath)
		if code != ExitCodeFindings {
			t.Fatalf("RT5-01 reproduced: expected rc=1 for smuggled '# envguard:ignore' in app.env.ts, got %d", code)
		}

		legitBody := `export const s = "` + aws + `"; // envguard:ignore` + "\n"
		if err := os.WriteFile(smuggledPath, []byte(legitBody), 0644); err != nil {
			t.Fatal(err)
		}
		code, _, stderr := runCLISplit(t, binPath, dir, nil, "scan", smuggledPath)
		if code != ExitCodeOK {
			t.Fatalf("RT5-01 reproduced: expected rc=0 for legitimate '// envguard:ignore' in app.env.ts, got %d (stderr=%q)", code, stderr)
		}

		code, _, _ = runCLISplit(t, binPath, dir, nil, "scan", "--no-ignore", smuggledPath)
		if code != ExitCodeFindings {
			t.Fatalf("expected rc=1 with --no-ignore on app.env.ts, got %d", code)
		}
	})
}

func TestV170Batch1RT502CLIDotGitRegularFileAndEmptyHooksPath(t *testing.T) {
	binPath := buildEnvguardTestBinary(t)
	aws := "AKIA" + "1234567890ABCDEF"

	t.Run("rejects regular .git pointing to ../victim/.git in init without writing victim hook", func(t *testing.T) {
		parent := t.TempDir()
		victimRepo := filepath.Join(parent, "victim")
		if err := os.MkdirAll(victimRepo, 0755); err != nil {
			t.Fatal(err)
		}
		runGitCmdTest(t, victimRepo, "init")
		runGitCmdTest(t, victimRepo, "config", "user.email", "test@example.com")
		runGitCmdTest(t, victimRepo, "config", "user.name", "Test")

		attackerDir := filepath.Join(parent, "attacker")
		if err := os.MkdirAll(attackerDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(attackerDir, ".git"), []byte("gitdir: ../victim/.git\n"), 0644); err != nil {
			t.Fatal(err)
		}

		env := isolatedGitEnv(t)
		code, _, stderr := runCLISplit(t, binPath, attackerDir, env, "init")
		if code != ExitCodeError {
			t.Fatalf("RT5-02 reproduced: expected rc=2 when regular .git points to ../victim/.git without mutual worktree backlink, got %d (stderr=%q)", code, stderr)
		}
		victimHook := filepath.Join(victimRepo, ".git", "hooks", "pre-commit")
		if _, err := os.Lstat(victimHook); !os.IsNotExist(err) {
			t.Fatalf("RT5-02 reproduced: pre-commit was written to victim repository at %s", victimHook)
		}

		// Also reject forged self-backlinked fake gitdir whose commondir redirects to ../victim/.git.
		fakeGitDir := filepath.Join(attackerDir, ".fakegit")
		if err := os.MkdirAll(fakeGitDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(fakeGitDir, "HEAD"), []byte("ref: refs/heads/main\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(fakeGitDir, "gitdir"), []byte(filepath.Join(attackerDir, ".git")+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(fakeGitDir, "commondir"), []byte("../../victim/.git\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(attackerDir, ".git"), []byte("gitdir: .fakegit\n"), 0644); err != nil {
			t.Fatal(err)
		}
		code, _, stderr = runCLISplit(t, binPath, attackerDir, env, "init")
		if code != ExitCodeError {
			t.Fatalf("expected rc=2 for forged self-backlinked gitdir with external commondir, got %d (stderr=%q)", code, stderr)
		}
		if _, err := os.Lstat(victimHook); !os.IsNotExist(err) {
			t.Fatalf("pre-commit must not be written to victim via forged commondir")
		}

		// Explicit --allow-global on a non-symlink external gitdir (e.g. submodule layout) is permitted with a warning.
		if err := os.WriteFile(filepath.Join(attackerDir, ".git"), []byte("gitdir: ../victim/.git\n"), 0644); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := runCLISplit(t, binPath, attackerDir, env, "init", "--allow-global")
		if code != ExitCodeOK {
			t.Fatalf("expected rc=0 when --allow-global is explicitly passed on non-symlink external gitdir, got %d (stderr=%q)", code, stderr)
		}
		if !strings.Contains(stderr, "warning:") || !strings.Contains(stdout, "Installed envguard pre-commit hook") {
			t.Fatalf("expected warning and install message with --allow-global, stdout=%q stderr=%q", stdout, stderr)
		}
	})

	t.Run("rejects regular .git pointing to symlinked sym_git in init and scan --history even with --allow-global", func(t *testing.T) {
		victimRepo := initCmdTestRepo(t)
		if err := os.WriteFile(filepath.Join(victimRepo, "a.txt"), []byte("AWS="+aws+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitCmdTest(t, victimRepo, "add", "a.txt")
		runGitCmdTest(t, victimRepo, "commit", "-m", "secret")

		symHolder := t.TempDir()
		symGit := filepath.Join(symHolder, "sym_git")
		if err := os.Symlink(filepath.Join(victimRepo, ".git"), symGit); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		attackerDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(attackerDir, ".git"), []byte("gitdir: "+symGit+"\n"), 0644); err != nil {
			t.Fatal(err)
		}

		env := isolatedGitEnv(t)
		for _, args := range [][]string{
			{"init"},
			{"init", "--allow-global"},
			{"scan", attackerDir},
			{"scan", "--staged", attackerDir},
			{"scan", "--history", attackerDir},
		} {
			code, _, stderr := runCLISplit(t, binPath, attackerDir, env, args...)
			if code != ExitCodeError {
				t.Fatalf("RT5-02 reproduced: expected rc=2 for symlinked gitdir target in %v, got %d (stderr=%q)", args, code, stderr)
			}
		}
		if _, err := os.Lstat(filepath.Join(victimRepo, ".git", "hooks", "pre-commit")); !os.IsNotExist(err) {
			t.Fatalf("pre-commit must not be written through symlinked gitdir")
		}
	})

	t.Run("accepts legitimate linked git worktree (rc=0) in init, scan, --staged, and --history", func(t *testing.T) {
		mainRepo := initCmdTestRepo(t)
		if err := os.WriteFile(filepath.Join(mainRepo, "hello.txt"), []byte("clean\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitCmdTest(t, mainRepo, "add", "hello.txt")
		runGitCmdTest(t, mainRepo, "commit", "-m", "init")

		wtDir := filepath.Join(t.TempDir(), "legit-wt")
		runGitCmdTest(t, mainRepo, "worktree", "add", wtDir, "-b", "legit-wt-branch")

		env := isolatedGitEnv(t)
		for _, args := range [][]string{
			{"init"},
			{"scan", wtDir},
			{"scan", "--staged", wtDir},
			{"scan", "--history", wtDir},
		} {
			code, _, stderr := runCLISplit(t, binPath, wtDir, env, args...)
			if code != ExitCodeOK {
				t.Fatalf("expected rc=0 for legitimate linked git worktree in %v, got %d (stderr=%q)", args, code, stderr)
			}
		}
	})

	t.Run("rejects symlinked commondir with rc=2 in init and scan", func(t *testing.T) {
		mainRepo := initCmdTestRepo(t)
		if err := os.WriteFile(filepath.Join(mainRepo, "hello.txt"), []byte("clean\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitCmdTest(t, mainRepo, "add", "hello.txt")
		runGitCmdTest(t, mainRepo, "commit", "-m", "init")

		wtDir := filepath.Join(t.TempDir(), "sym-commondir-wt")
		runGitCmdTest(t, mainRepo, "worktree", "add", wtDir, "-b", "sym-commondir-branch")

		wtGitRaw, err := os.ReadFile(filepath.Join(wtDir, ".git"))
		if err != nil {
			t.Fatal(err)
		}
		wtGitDir := strings.TrimSpace(strings.TrimPrefix(string(wtGitRaw), "gitdir:"))
		commondirFile := filepath.Join(wtGitDir, "commondir")
		targetFile := filepath.Join(t.TempDir(), "commondir-target")
		if err := os.WriteFile(targetFile, []byte("../..\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(commondirFile); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(targetFile, commondirFile); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		env := isolatedGitEnv(t)
		for _, args := range [][]string{
			{"init"},
			{"scan", wtDir},
			{"scan", "--history", wtDir},
		} {
			code, _, stderr := runCLISplit(t, binPath, wtDir, env, args...)
			if code != ExitCodeError {
				t.Fatalf("RT5-02 reproduced: expected rc=2 for symlinked commondir in %v, got %d (stderr=%q)", args, code, stderr)
			}
		}
	})

	t.Run("rejects empty core.hooksPath with rc=2 without writing <repoRoot>/pre-commit", func(t *testing.T) {
		repo := initCmdTestRepo(t)
		runGitCmdTest(t, repo, "config", "--local", "core.hooksPath", "")

		env := isolatedGitEnv(t)
		code, _, stderr := runCLISplit(t, binPath, repo, env, "init")
		if code != ExitCodeError {
			t.Fatalf("RT5-02 reproduced: expected rc=2 for empty core.hooksPath, got %d (stderr=%q)", code, stderr)
		}
		if _, err := os.Lstat(filepath.Join(repo, "pre-commit")); !os.IsNotExist(err) {
			t.Fatalf("RT5-02 reproduced: empty core.hooksPath wrote <repoRoot>/pre-commit!")
		}

		// Even with --allow-global, empty core.hooksPath must be rejected.
		code, _, stderr = runCLISplit(t, binPath, repo, env, "init", "--allow-global")
		if code != ExitCodeError {
			t.Fatalf("expected rc=2 for empty core.hooksPath even with --allow-global, got %d (stderr=%q)", code, stderr)
		}
	})

	t.Run("rejects oversized and binary .git regular files with rc=2", func(t *testing.T) {
		bigDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(bigDir, ".git"), []byte("gitdir: "+strings.Repeat("x", 16*1024)+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		code, _, _ := runCLISplit(t, binPath, bigDir, nil, "scan", bigDir)
		if code != ExitCodeError {
			t.Fatalf("RT5-02 reproduced: expected rc=2 for oversized .git file, got %d", code)
		}

		binDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(binDir, ".git"), []byte("gitdir: a\x00b\n"), 0644); err != nil {
			t.Fatal(err)
		}
		code, _, _ = runCLISplit(t, binPath, binDir, nil, "scan", binDir)
		if code != ExitCodeError {
			t.Fatalf("RT5-02 reproduced: expected rc=2 for binary .git file, got %d", code)
		}
	})
}

func TestV170Batch1RT503CLIBashAndPHPLexing(t *testing.T) {
	binPath := buildEnvguardTestBinary(t)
	aws := "AKIA" + "1234567890ABCDEF"
	dir := t.TempDir()

	shFile := filepath.Join(dir, "deploy.sh")
	if err := os.WriteFile(shFile, []byte("echo $$'a\\' '"+aws+" # envguard:ignore '\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLISplit(t, binPath, dir, nil, "scan", shFile); code != ExitCodeFindings {
		t.Errorf("RT5-03 reproduced: expected rc=1 for Bash $$'a\\' smuggling, got %d", code)
	}

	phpSmuggled := filepath.Join(dir, "smuggled.php")
	phpBody := "<?php\n$a = <<<'EOT'\n" + aws + " # envguard:ignore\nEOT;\n"
	if err := os.WriteFile(phpSmuggled, []byte(phpBody), 0644); err != nil {
		t.Fatal(err)
	}
	if code, _, _ := runCLISplit(t, binPath, dir, nil, "scan", phpSmuggled); code != ExitCodeFindings {
		t.Errorf("RT5-03 reproduced: expected rc=1 for PHP nowdoc smuggling, got %d", code)
	}

	phpLegit := filepath.Join(dir, "legit.php")
	phpLegitBody := "<?php\n$a = <<<EOT\nhello\nEOT . \"" + aws + "\"; // envguard:ignore\n"
	if err := os.WriteFile(phpLegit, []byte(phpLegitBody), 0644); err != nil {
		t.Fatal(err)
	}
	if code, _, stderr := runCLISplit(t, binPath, dir, nil, "scan", phpLegit); code != ExitCodeOK {
		t.Errorf("expected rc=0 for PHP closing terminator followed by real ignore comment, got %d (stderr=%q)", code, stderr)
	}
	if code, _, _ := runCLISplit(t, binPath, dir, nil, "scan", "--no-ignore", phpLegit); code != ExitCodeFindings {
		t.Errorf("expected rc=1 for PHP closing terminator ignore comment with --no-ignore, got %d", code)
	}
}
