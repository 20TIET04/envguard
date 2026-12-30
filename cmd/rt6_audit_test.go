package cmd

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestUntrustedGitConfigWorktreeAndReplaceRefs(t *testing.T) {
	binPath := buildEnvguardTestBinary(t)
	env := isolatedGitEnv(t)

	t.Run("core.worktree = ../.. blocked by init without --allow-global and fails closed in scan/staged/history", func(t *testing.T) {
		outer := t.TempDir()
		mid := filepath.Join(outer, "mid")
		repo := filepath.Join(mid, "repo")
		if err := os.MkdirAll(repo, 0755); err != nil {
			t.Fatal(err)
		}
		runGitCmdTest(t, repo, "init")
		runGitCmdTest(t, repo, "config", "user.email", "test@example.com")
		runGitCmdTest(t, repo, "config", "user.name", "Test")
		if err := os.WriteFile(filepath.Join(repo, "app.txt"), []byte("hello\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitCmdTest(t, repo, "add", "app.txt")
		runGitCmdTest(t, repo, "commit", "-m", "initial")

		// Place an attacker-controlled .envguardignore in outer (../..) to verify ScanHistory does not read it.
		if err := os.WriteFile(filepath.Join(outer, ".envguardignore"), []byte("*\n"), 0644); err != nil {
			t.Fatal(err)
		}
		escapeHooks := filepath.Join(outer, "escaped-hooks")
		runGitCmdTest(t, repo, "config", "--local", "core.worktree", "../..")
		runGitCmdTest(t, repo, "config", "--local", "core.hooksPath", "escaped-hooks")

		code, _, stderr := runCLISplit(t, binPath, repo, env, "init")
		if code != ExitCodeError {
			t.Fatalf("EG-RT6-01: expected rc=%d for init with core.worktree=../.., got %d (stderr=%q)", ExitCodeError, code, stderr)
		}
		if _, err := os.Lstat(filepath.Join(escapeHooks, "pre-commit")); !os.IsNotExist(err) {
			t.Fatalf("EG-RT6-01: hook must not be written to escaped hooks dir when core.worktree=../..")
		}

		// With --allow-global, init is permitted and emits a warning.
		code, _, stderr = runCLISplit(t, binPath, repo, env, "init", "--allow-global")
		if code != ExitCodeOK {
			t.Fatalf("expected init --allow-global to succeed, got rc=%d (stderr=%q)", code, stderr)
		}
		if !strings.Contains(stderr, "core.worktree") {
			t.Fatalf("expected warning mentioning core.worktree on --allow-global, got stderr=%q", stderr)
		}

		for _, args := range [][]string{
			{"scan", "."},
			{"scan", "--staged"},
			{"scan", "--history"},
		} {
			code, _, stderr := runCLISplit(t, binPath, repo, env, args...)
			if code != ExitCodeError {
				t.Fatalf("EG-RT6-01: expected rc=%d for %v with core.worktree=../.., got %d (stderr=%q)", ExitCodeError, args, code, stderr)
			}
		}
	})

	t.Run("core.worktree = ./empty fails closed instead of downgrading to non-repo", func(t *testing.T) {
		repo := initCmdTestRepo(t)
		emptyDir := filepath.Join(repo, "empty")
		if err := os.MkdirAll(emptyDir, 0755); err != nil {
			t.Fatal(err)
		}
		runGitCmdTest(t, repo, "config", "--local", "core.worktree", "./empty")

		for _, args := range [][]string{
			{"init"},
			{"scan", "."},
			{"scan", "--staged"},
			{"scan", "--history"},
		} {
			code, _, stderr := runCLISplit(t, binPath, repo, env, args...)
			if code != ExitCodeError {
				t.Fatalf("EG-RT6-01: expected rc=%d for %v with core.worktree=./empty, got %d (stderr=%q)", ExitCodeError, args, code, stderr)
			}
		}

		// Running inside ./empty itself must also fail closed because repoRoot != dotGitParent.
		code, _, stderr := runCLISplit(t, binPath, emptyDir, env, "init")
		if code != ExitCodeError {
			t.Fatalf("EG-RT6-01: expected rc=%d for init inside redirected ./empty without --allow-global, got %d (stderr=%q)", ExitCodeError, code, stderr)
		}
		code, _, stderr = runCLISplit(t, binPath, emptyDir, env, "scan", ".")
		if code != ExitCodeError {
			t.Fatalf("EG-RT6-01: expected rc=%d for scan inside redirected ./empty, got %d (stderr=%q)", ExitCodeError, code, stderr)
		}
	})

	t.Run("refs/replace and .git/info/grafts cannot hide secrets in scan --history", func(t *testing.T) {
		repo := initCmdTestRepo(t)
		aws := "AKIA" + "1234567890ABCDEF"

		// Commit 1: leak
		if err := os.WriteFile(filepath.Join(repo, "leak.txt"), []byte("AWS_ACCESS_KEY_ID="+aws+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitCmdTest(t, repo, "add", "leak.txt")
		runGitCmdTest(t, repo, "commit", "-m", "add leak")
		leakCommit := strings.TrimSpace(runGitOutput(t, repo, "rev-parse", "HEAD"))

		// Commit 2: remove leak
		if err := os.WriteFile(filepath.Join(repo, "leak.txt"), []byte("clean\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitCmdTest(t, repo, "add", "leak.txt")
		runGitCmdTest(t, repo, "commit", "-m", "clean up")
		cleanCommit := strings.TrimSpace(runGitOutput(t, repo, "rev-parse", "HEAD"))

		// Replace leakCommit with cleanCommit via refs/replace/<leakCommit>.
		runGitCmdTest(t, repo, "replace", leakCommit, cleanCommit)
		// Also sever parent via .git/info/grafts.
		if err := os.WriteFile(filepath.Join(repo, ".git", "info", "grafts"), []byte(cleanCommit+"\n"), 0644); err != nil {
			t.Fatal(err)
		}

		code, stdout, stderr := runCLISplit(t, binPath, repo, env, "scan", "--history")
		if code != ExitCodeFindings {
			t.Fatalf("EG-RT6-05: expected rc=%d for secret hidden behind refs/replace and grafts, got %d (stdout=%q stderr=%q)", ExitCodeFindings, code, stdout, stderr)
		}
	})

	t.Run("[include] pointing to external file or FIFO fails closed before git runs", func(t *testing.T) {
		repo := initCmdTestRepo(t)
		extFile := filepath.Join(t.TempDir(), "external.gitconfig")
		if err := os.WriteFile(extFile, []byte("[user]\n\tname = External\n"), 0644); err != nil {
			t.Fatal(err)
		}

		cfgPath := filepath.Join(repo, ".git", "config")
		origCfg, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, append(origCfg, []byte("\n[include]\n\tpath = "+filepath.ToSlash(extFile)+"\n")...), 0644); err != nil {
			t.Fatal(err)
		}

		for _, args := range [][]string{
			{"scan", "."},
			{"scan", "--staged"},
			{"scan", "--history"},
		} {
			code, _, stderr := runCLISplit(t, binPath, repo, env, args...)
			if code != ExitCodeError {
				t.Fatalf("EG-RT6-05: expected rc=%d for %v with out-of-repo [include], got %d (stderr=%q)", ExitCodeError, args, code, stderr)
			}
		}

		if runtime.GOOS != "windows" {
			fifoPath := filepath.Join(repo, "evil.fifo")
			if out, err := exec.Command("mkfifo", fifoPath).CombinedOutput(); err != nil {
				t.Skipf("mkfifo unavailable: %v (%s)", err, out)
			}
			if err := os.WriteFile(cfgPath, append(origCfg, []byte("\n[include]\n\tpath = "+filepath.ToSlash(fifoPath)+"\n")...), 0644); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{
				{"init"},
				{"scan", "."},
				{"scan", "--staged"},
				{"scan", "--history"},
			} {
				code, _, stderr := runCLISplit(t, binPath, repo, env, args...)
				if code != ExitCodeError {
					t.Fatalf("EG-RT6-05: expected rc=%d for %v with FIFO [include], got %d (stderr=%q)", ExitCodeError, args, code, stderr)
				}
			}
		}
	})
}

func runGitOutput(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return string(out)
}

func TestInitHookBoundedReadAndRootConfinement(t *testing.T) {
	binPath := buildEnvguardTestBinary(t)
	env := isolatedGitEnv(t)

	t.Run("rejects oversized pre-commit hook before reading into memory", func(t *testing.T) {
		repo := initCmdTestRepo(t)
		hookPath := filepath.Join(repo, ".git", "hooks", "pre-commit")
		oversized := make([]byte, maxExistingHookBytes+1)
		for i := range oversized {
			oversized[i] = 'a'
		}
		if err := os.WriteFile(hookPath, oversized, 0755); err != nil {
			t.Fatal(err)
		}

		code, _, stderr := runCLISplit(t, binPath, repo, env, "init", "--force")
		if code != ExitCodeError {
			t.Fatalf("EG-RT6-10: expected rc=%d for oversized pre-commit hook, got %d (stderr=%q)", ExitCodeError, code, stderr)
		}
		if !strings.Contains(stderr, "exceeds") {
			t.Fatalf("EG-RT6-10: expected size limit error, got stderr=%q", stderr)
		}
	})

	t.Run("does not follow symlinked pre-commit.bak on --force backup", func(t *testing.T) {
		repo := initCmdTestRepo(t)
		hooksDir := filepath.Join(repo, ".git", "hooks")
		hookPath := filepath.Join(hooksDir, "pre-commit")
		if err := os.WriteFile(hookPath, []byte("#!/bin/sh\necho old\n"), 0755); err != nil {
			t.Fatal(err)
		}

		victimFile := filepath.Join(t.TempDir(), "victim.txt")
		if err := os.WriteFile(victimFile, []byte("DO NOT OVERWRITE"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(victimFile, filepath.Join(hooksDir, "pre-commit.bak")); err != nil {
			t.Skipf("symlinks unavailable: %v", err)
		}

		code, stdout, stderr := runCLISplit(t, binPath, repo, env, "init", "--force")
		if code != ExitCodeOK {
			t.Fatalf("expected init --force to succeed by choosing timestamped backup, got rc=%d (stdout=%q stderr=%q)", code, stdout, stderr)
		}
		gotVictim, err := os.ReadFile(victimFile)
		if err != nil {
			t.Fatal(err)
		}
		if string(gotVictim) != "DO NOT OVERWRITE" {
			t.Fatalf("EG-RT6-10: symlinked pre-commit.bak target was clobbered: %q", string(gotVictim))
		}
	})
}

func TestScanSARIFFileRejectsSymlinksAndWritesAtomically(t *testing.T) {
	binPath := buildEnvguardTestBinary(t)
	env := isolatedGitEnv(t)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "clean.txt"), []byte("hello\n"), 0644); err != nil {
		t.Fatal(err)
	}

	outDir := t.TempDir()
	sarifPath := filepath.Join(outDir, "report.sarif")
	code, _, stderr := runCLISplit(t, binPath, dir, env, "scan", "--sarif-file", sarifPath, ".")
	if code != ExitCodeOK {
		t.Fatalf("expected --sarif-file to succeed with rc=0, got %d (stderr=%q)", code, stderr)
	}
	data, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatalf("failed to read SARIF output: %v", err)
	}
	if !strings.Contains(string(data), `"version": "2.1.0"`) {
		t.Fatalf("expected SARIF 2.1.0 JSON content, got %q", string(data))
	}

	// Symlink target must be rejected with exit code 2 without clobbering the victim file.
	victim := filepath.Join(t.TempDir(), "victim.txt")
	if err := os.WriteFile(victim, []byte("SENSITIVE"), 0644); err != nil {
		t.Fatal(err)
	}
	symSarif := filepath.Join(outDir, "evil.sarif")
	if err := os.Symlink(victim, symSarif); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	code, _, stderr = runCLISplit(t, binPath, dir, env, "scan", "--sarif-file", symSarif, ".")
	if code != ExitCodeError {
		t.Fatalf("EG-RT6-11: expected rc=%d when --sarif-file targets symlink, got %d (stderr=%q)", ExitCodeError, code, stderr)
	}
	gotVictim, err := os.ReadFile(victim)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotVictim) != "SENSITIVE" {
		t.Fatalf("EG-RT6-11: --sarif-file clobbered symlink target: %q", string(gotVictim))
	}
}

func TestManagedHookPrefersAbsoluteBinaryBeforePATH(t *testing.T) {
	quoted := shellSingleQuote("/usr/local/bin/envguard")
	body := buildManagedHookBodyFromQuoted(quoted)
	idxAbs := strings.Index(body, "if [ -x "+quoted+" ]; then")
	idxPath := strings.Index(body, "elif command -v envguard")
	if idxAbs == -1 || idxPath == -1 || idxAbs >= idxPath {
		t.Fatalf("EG-RT6-12: expected [ -x quotedBin ] before command -v envguard, got:\n%s", body)
	}
	if !isEnvguardHookInstalled("#!/bin/sh\n" + body + "\n") {
		t.Fatalf("expected new managed hook body to be recognized by isEnvguardHookInstalled")
	}
	legacy := buildLegacyManagedHookBodyFromQuoted(quoted)
	if !isEnvguardHookInstalled("#!/bin/sh\n" + legacy + "\n") {
		t.Fatalf("expected legacy managed hook body to remain recognized by isEnvguardHookInstalled")
	}
}
