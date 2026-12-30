package cmd

import (
	"os"
	"path/filepath"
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
}
