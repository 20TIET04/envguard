package cmd

import (
	"os/exec"
	"strings"
	"testing"
)

func runGitCmd(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func initTestRepoInCmd(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runGitCmd(t, dir, "init")
	runGitCmd(t, dir, "config", "user.name", "Test User")
	runGitCmd(t, dir, "config", "user.email", "test@example.com")
	return dir
}

func TestV165InitRelativeEscapingHooksPath(t *testing.T) {
	binPath := buildEnvguardTestBinary(t)

	t.Run("rejects relative core.hooksPath escaping repo root with rc=2", func(t *testing.T) {
		repo := initTestRepoInCmd(t)
		runGitCmd(t, repo, "config", "--local", "core.hooksPath", "../outside-hooks")

		code, _, stderr := runCLISplit(t, binPath, repo, nil, "init")
		if code != 2 {
			t.Fatalf("expected exit code 2 for escaping relative hooksPath, got %d (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stderr, "refusing to install hook into relative core.hooksPath") {
			t.Fatalf("expected error message about relative core.hooksPath escaping root, got: %s", stderr)
		}

		// When --allow-global is passed, it should succeed
		code, stdout, stderr := runCLISplit(t, binPath, repo, nil, "init", "--allow-global")
		if code != 0 {
			t.Fatalf("expected exit code 0 with --allow-global, got %d (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stdout, "Installed envguard pre-commit hook") {
			t.Fatalf("expected success message, got: %s", stdout)
		}
	})

	t.Run("allows relative core.hooksPath inside repo root", func(t *testing.T) {
		repo := initTestRepoInCmd(t)
		runGitCmd(t, repo, "config", "--local", "core.hooksPath", ".custom/hooks")

		code, stdout, stderr := runCLISplit(t, binPath, repo, nil, "init")
		if code != 0 {
			t.Fatalf("expected exit code 0 for in-repo relative hooksPath, got %d (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stdout, "Installed envguard pre-commit hook") {
			t.Fatalf("expected success message, got: %s", stdout)
		}
	})
}

func TestV165CLITerminalSanitization(t *testing.T) {
	binPath := buildEnvguardTestBinary(t)
	repo := initTestRepoInCmd(t)

	// Set a malicious path containing ANSI escape sequences
	maliciousPath := "../hooks\x1b[31;1mINJECTED\x1b[0m"
	runGitCmd(t, repo, "config", "--local", "core.hooksPath", maliciousPath)

	code, _, stderr := runCLISplit(t, binPath, repo, nil, "init")
	if code != 2 {
		t.Fatalf("expected exit code 2, got %d", code)
	}
	if strings.Contains(stderr, "\x1b[") {
		t.Fatalf("stderr contains unsanitized ANSI escape sequence: %q", stderr)
	}
}

func TestV165RejectSymlinkHooksDirDarwin(t *testing.T) {
	cleanDir := t.TempDir()
	if err := rejectSymlinkHooksDir(cleanDir); err != nil {
		t.Fatalf("expected clean dir to pass, got: %v", err)
	}
}
