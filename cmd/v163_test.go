package cmd

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestInitRejectsSymlinkHookAndHooksDirEvenWithForce(t *testing.T) {
	t.Run("live symlinked pre-commit hook rejected with and without force", func(t *testing.T) {
		repo := initCmdTestRepo(t)
		outsideDir := t.TempDir()
		target := filepath.Join(outsideDir, "sensitive_target.sh")
		original := "#!/bin/sh\necho keep-me-intact\n"
		if err := os.WriteFile(target, []byte(original), 0600); err != nil {
			t.Fatal(err)
		}

		hooksDir := filepath.Join(repo, ".git", "hooks")
		if err := os.MkdirAll(hooksDir, 0755); err != nil {
			t.Fatal(err)
		}
		hookPath := filepath.Join(hooksDir, "pre-commit")
		if err := os.Symlink(target, hookPath); err != nil {
			t.Skipf("symlinks not supported in this environment: %v", err)
		}

		for _, force := range []bool{false, true} {
			var out, errOut bytes.Buffer
			err := installPreCommitHook(repo, force, &out, &errOut)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
				t.Fatalf("force=%v: expected symlink security error, got %v", force, err)
			}
			got, readErr := os.ReadFile(target)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if string(got) != original {
				t.Fatalf("force=%v: target file was modified through symlink: %q", force, string(got))
			}
			info, statErr := os.Stat(target)
			if statErr != nil {
				t.Fatal(statErr)
			}
			if runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
				t.Fatalf("force=%v: target permissions changed through symlink: got %v, want 0600", force, info.Mode().Perm())
			}
		}
	})

	t.Run("dangling symlink pre-commit hook rejected with force", func(t *testing.T) {
		repo := initCmdTestRepo(t)
		outsideTarget := filepath.Join(t.TempDir(), "should_not_be_created")
		hooksDir := filepath.Join(repo, ".git", "hooks")
		if err := os.MkdirAll(hooksDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideTarget, filepath.Join(hooksDir, "pre-commit")); err != nil {
			t.Skipf("symlinks not supported in this environment: %v", err)
		}

		var out, errOut bytes.Buffer
		err := installPreCommitHook(repo, true, &out, &errOut)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("expected symlink security error for dangling hook, got %v", err)
		}
		if _, statErr := os.Lstat(outsideTarget); !os.IsNotExist(statErr) {
			t.Fatalf("dangling symlink target should not have been created (statErr=%v)", statErr)
		}
	})

	t.Run("symlinked .git/hooks directory rejected with force", func(t *testing.T) {
		repo := initCmdTestRepo(t)
		outsideHooks := t.TempDir()
		hooksDir := filepath.Join(repo, ".git", "hooks")
		if err := os.RemoveAll(hooksDir); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outsideHooks, hooksDir); err != nil {
			t.Skipf("symlinks not supported in this environment: %v", err)
		}

		var out, errOut bytes.Buffer
		err := installPreCommitHook(repo, true, &out, &errOut)
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("expected symlink security error for symlinked hooks dir, got %v", err)
		}
		if _, statErr := os.Lstat(filepath.Join(outsideHooks, "pre-commit")); !os.IsNotExist(statErr) {
			t.Fatalf("pre-commit hook should not have been written into symlinked hooks dir")
		}
	})
}

func TestCLIExitCodes(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "envguard-test")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}

	build := exec.Command("go", "build", "-o", binPath, "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("failed to build envguard binary for exit-code test: %v\n%s", err, string(out))
	}

	runCLI := func(cwd string, args ...string) (int, string) {
		t.Helper()
		c := exec.Command(binPath, args...)
		c.Dir = cwd
		out, err := c.CombinedOutput()
		if err == nil {
			return 0, string(out)
		}
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode(), string(out)
		}
		t.Fatalf("unexpected error executing %v: %v", args, err)
		return -1, ""
	}

	cleanDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(cleanDir, "main.go"), []byte("package main\nfunc main() {}\n"), 0644); err != nil {
		t.Fatal(err)
	}

	dirtyDir := t.TempDir()
	aws := "AKIA" + "1234567890ABCDEF"
	if err := os.WriteFile(filepath.Join(dirtyDir, "leak.go"), []byte("package main\nvar k = \""+aws+"\"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	inlineDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(inlineDir, "ignored.go"), []byte("package main\nvar k = \""+aws+"\" // envguard:ignore\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// Exit code 0: clean scan
	if code, out := runCLI(cleanDir, "scan", cleanDir); code != ExitCodeOK {
		t.Errorf("clean scan exit code = %d, want %d\noutput:\n%s", code, ExitCodeOK, out)
	}

	// Exit code 1: findings detected
	if code, out := runCLI(dirtyDir, "scan", dirtyDir); code != ExitCodeFindings {
		t.Errorf("dirty scan exit code = %d, want %d\noutput:\n%s", code, ExitCodeFindings, out)
	}

	// Exit code 0 with default inline ignore, exit code 1 with --no-ignore
	if code, out := runCLI(inlineDir, "scan", inlineDir); code != ExitCodeOK {
		t.Errorf("inline-ignored scan exit code = %d, want %d\noutput:\n%s", code, ExitCodeOK, out)
	}
	if code, out := runCLI(inlineDir, "scan", "--no-ignore", inlineDir); code != ExitCodeFindings {
		t.Errorf("--no-ignore scan exit code = %d, want %d\noutput:\n%s", code, ExitCodeFindings, out)
	}

	// Exit code 2: operational, input, and git errors
	errorCases := []struct {
		name string
		cwd  string
		args []string
	}{
		{"nonexistent target", cleanDir, []string{"scan", filepath.Join(cleanDir, "does-not-exist")}},
		{"conflicting output flags", cleanDir, []string{"scan", "--json", "--sarif", cleanDir}},
		{"invalid fail-on severity", cleanDir, []string{"scan", "--fail-on", "bogus", cleanDir}},
		{"staged outside git repo", cleanDir, []string{"scan", "--staged", cleanDir}},
		{"history outside git repo", cleanDir, []string{"scan", "--history", cleanDir}},
		{"init outside git repo", cleanDir, []string{"init"}},
		{"unknown flag", cleanDir, []string{"scan", "--unknown-flag"}},
	}
	for _, tc := range errorCases {
		t.Run(tc.name, func(t *testing.T) {
			if code, out := runCLI(tc.cwd, tc.args...); code != ExitCodeError {
				t.Errorf("%s: exit code = %d, want %d\noutput:\n%s", tc.name, code, ExitCodeError, out)
			}
		})
	}

	// Exit code 2: init --force on symlinked pre-commit hook
	symlinkRepo := initCmdTestRepo(t)
	outsideTarget := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outsideTarget, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	hooksDir := filepath.Join(symlinkRepo, ".git", "hooks")
	if err := os.MkdirAll(hooksDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideTarget, filepath.Join(hooksDir, "pre-commit")); err == nil {
		if code, out := runCLI(symlinkRepo, "init", "--force"); code != ExitCodeError {
			t.Errorf("init --force on symlink exit code = %d, want %d\noutput:\n%s", code, ExitCodeError, out)
		}
	}
}
