package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitRejectsEscapingHooksPathViaSymlinkedIncludeIf(t *testing.T) {
	binPath := buildEnvguardTestBinary(t)

	// Simulate macOS's /var -> /private/var symlink layout inside t.TempDir().
	base := t.TempDir()
	realVar := filepath.Join(base, "private", "var")
	realFolders := filepath.Join(realVar, "folders")
	if err := os.MkdirAll(realFolders, 0755); err != nil {
		t.Fatal(err)
	}
	symVar := filepath.Join(base, "var")
	if err := os.Symlink(realVar, symVar); err != nil {
		t.Skipf("symlinks not supported on this OS: %v", err)
	}

	realRepo := filepath.Join(realFolders, "repo")
	symRepo := filepath.Join(symVar, "folders", "repo")
	if err := os.MkdirAll(realRepo, 0755); err != nil {
		t.Fatal(err)
	}
	runGitCmdTest(t, realRepo, "init")
	runGitCmdTest(t, realRepo, "config", "user.name", "Test User")
	runGitCmdTest(t, realRepo, "config", "user.email", "test@example.com")

	incFile := filepath.Join(symVar, "folders", "evil-if.gitconfig")
	if err := os.WriteFile(incFile, []byte("[core]\n\thooksPath = ../evil-rel-includeif\n"), 0644); err != nil {
		t.Fatal(err)
	}

	f, err := os.OpenFile(filepath.Join(realRepo, ".git", "config"), os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	_, wErr := f.WriteString("\n[includeIf \"gitdir:" + filepath.ToSlash(symRepo) + "/\"]\n\tpath = " + filepath.ToSlash(incFile) + "\n")
	_ = f.Close()
	if wErr != nil {
		t.Fatal(wErr)
	}

	env := isolatedGitEnv(t)
	code, _, stderr := runCLISplit(t, binPath, realRepo, env, "init")
	if code != ExitCodeError {
		t.Fatalf("expected rc=2 for symlinked [includeIf] escaping relative core.hooksPath, got %d (stderr=%q)", code, stderr)
	}
	if !strings.Contains(stderr, "relative core.hooksPath") {
		t.Fatalf("expected relative core.hooksPath rejection error, got stderr=%q", stderr)
	}
	if _, err := os.Lstat(filepath.Join(realFolders, "evil-rel-includeif", "pre-commit")); !os.IsNotExist(err) {
		t.Fatalf("pre-commit must not be written outside repo via symlinked [includeIf]")
	}
}

func TestInitFailsClosedOnUnhonoredSymlinkedIncludeIfInRepoHooksPath(t *testing.T) {
	binPath := buildEnvguardTestBinary(t)

	// Simulate macOS's /var -> /private/var symlink layout inside t.TempDir().
	base := t.TempDir()
	realVar := filepath.Join(base, "private", "var")
	realFolders := filepath.Join(realVar, "folders")
	if err := os.MkdirAll(realFolders, 0755); err != nil {
		t.Fatal(err)
	}
	symVar := filepath.Join(base, "var")
	if err := os.Symlink(realVar, symVar); err != nil {
		t.Skipf("symlinks not supported on this OS: %v", err)
	}

	setupRepo := func(t *testing.T, name, hooksPath string) string {
		t.Helper()
		realRepo := filepath.Join(realFolders, name)
		symRepo := filepath.Join(symVar, "folders", name)
		if err := os.MkdirAll(realRepo, 0755); err != nil {
			t.Fatal(err)
		}
		runGitCmdTest(t, realRepo, "init")
		runGitCmdTest(t, realRepo, "config", "user.name", "Test User")
		runGitCmdTest(t, realRepo, "config", "user.email", "test@example.com")

		incFile := filepath.Join(symVar, "folders", name+"-if.gitconfig")
		if err := os.WriteFile(incFile, []byte("[core]\n\thooksPath = "+hooksPath+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(filepath.Join(realRepo, ".git", "config"), os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			t.Fatal(err)
		}
		_, wErr := f.WriteString("\n[includeIf \"gitdir:" + filepath.ToSlash(symRepo) + "/\"]\n\tpath = " + filepath.ToSlash(incFile) + "\n")
		_ = f.Close()
		if wErr != nil {
			t.Fatal(wErr)
		}
		return realRepo
	}

	t.Run("in-repo core.hooksPath=.githooks via unhonored symlinked includeIf fails closed", func(t *testing.T) {
		realRepo := setupRepo(t, "repo-githooks", ".githooks")
		env := isolatedGitEnv(t)

		code, _, stderr := runCLISplit(t, binPath, realRepo, env, "init")
		if code != ExitCodeError {
			t.Fatalf("H-01 reproduced: expected rc=2 for unhonored symlinked [includeIf] core.hooksPath=.githooks, got %d (stderr=%q)", code, stderr)
		}
		if !strings.Contains(stderr, "[includeIf]") || !strings.Contains(stderr, "core.hooksPath") {
			t.Fatalf("expected actionable error explaining Git does not honor [includeIf] core.hooksPath, got stderr=%q", stderr)
		}
		if _, err := os.Lstat(filepath.Join(realRepo, ".githooks", "pre-commit")); !os.IsNotExist(err) {
			t.Fatalf("H-01 reproduced: dead pre-commit hook must not be created at .githooks/pre-commit")
		}
		if _, err := os.Lstat(filepath.Join(realRepo, ".githooks")); !os.IsNotExist(err) {
			t.Fatalf(".githooks directory should not be created when init fails closed")
		}
		if _, err := os.Lstat(filepath.Join(realRepo, ".git", "hooks", "pre-commit")); !os.IsNotExist(err) {
			t.Fatalf("pre-commit hook must not be silently installed in .git/hooks when init fails closed")
		}

		// Even with --allow-global, installing a dead hook that Git will ignore must fail closed.
		code, _, stderr = runCLISplit(t, binPath, realRepo, env, "init", "--allow-global")
		if code != ExitCodeError {
			t.Fatalf("expected rc=2 even with --allow-global for unhonored [includeIf], got %d (stderr=%q)", code, stderr)
		}
		if _, err := os.Lstat(filepath.Join(realRepo, ".githooks", "pre-commit")); !os.IsNotExist(err) {
			t.Fatalf("dead pre-commit hook must not be created even with --allow-global")
		}
	})

	t.Run("same physical hooks dir (.git/hooks) does not falsely fail", func(t *testing.T) {
		realRepo := setupRepo(t, "repo-same-hooks", ".git/hooks")
		env := isolatedGitEnv(t)

		code, stdout, stderr := runCLISplit(t, binPath, realRepo, env, "init")
		if code != ExitCodeOK {
			t.Fatalf("expected rc=0 when symlinked [includeIf] resolves to the same physical .git/hooks dir, got %d (stderr=%q)", code, stderr)
		}
		if !strings.Contains(stdout, "Installed envguard pre-commit hook") {
			t.Fatalf("expected install confirmation, got stdout=%q", stdout)
		}
		if _, err := os.Stat(filepath.Join(realRepo, ".git", "hooks", "pre-commit")); err != nil {
			t.Fatalf("expected pre-commit hook installed at .git/hooks/pre-commit: %v", err)
		}
	})
}
