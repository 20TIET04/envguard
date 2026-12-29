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

func runGitCmdTest(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func initCmdTestRepo(t *testing.T) string {
	t.Helper()
	emptyGlobal := filepath.Join(t.TempDir(), "empty.gitconfig")
	if err := os.WriteFile(emptyGlobal, nil, 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", emptyGlobal)

	dir := t.TempDir()
	runGitCmdTest(t, dir, "init")
	runGitCmdTest(t, dir, "config", "user.name", "Test User")
	runGitCmdTest(t, dir, "config", "user.email", "test@example.com")
	return dir
}

func TestInitForceEnsuresChmodAndCreatesBackup(t *testing.T) {
	repo := initCmdTestRepo(t)
	hooksDir := filepath.Join(repo, ".git", "hooks")
	if err := os.MkdirAll(hooksDir, 0755); err != nil {
		t.Fatal(err)
	}

	hookPath := filepath.Join(hooksDir, "pre-commit")
	oldContent := "#!/bin/sh\necho custom-hook\n"
	if err := os.WriteFile(hookPath, []byte(oldContent), 0644); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	if err := installPreCommitHook(repo, true, &out, &errOut); err != nil {
		t.Fatalf("installPreCommitHook --force failed: %v", err)
	}

	info, err := os.Stat(hookPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0111 == 0 {
		t.Fatalf("expected hook to be executable, got mode %v", info.Mode().Perm())
	}

	bakData, err := os.ReadFile(hookPath + ".bak")
	if err != nil {
		t.Fatalf("expected backup file pre-commit.bak: %v", err)
	}
	if string(bakData) != oldContent {
		t.Fatalf("backup content mismatch: got %q, want %q", string(bakData), oldContent)
	}
}

func TestInitHookDetectionMatchesManagedScriptOnly(t *testing.T) {
	managedLinux := "#!/bin/sh\n" + managedHookBody + "\n"
	managedTermux := "#!/data/data/com.termux/files/usr/bin/sh\n" + managedHookBody + "\n"

	cases := []struct {
		name    string
		content string
		want    bool
	}{
		{"managed linux hook", managedLinux, true},
		{"managed termux hook", managedTermux, true},
		{"managed hook with CRLF", strings.ReplaceAll(managedLinux, "\n", "\r\n"), true},
		{"commented line", "#!/bin/sh\n# envguard scan --staged\n", false},
		{"or true bypass", "#!/bin/sh\nenvguard scan --staged || true\n", false},
		{"custom wrapper hook", "#!/bin/sh\nenvguard scan --staged || exit 1\n", false},
		{"missing shebang", managedHookBody + "\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isEnvguardHookInstalled(tc.content); got != tc.want {
				t.Errorf("isEnvguardHookInstalled(%q) = %v, want %v", tc.content, got, tc.want)
			}
		})
	}

	repo := initCmdTestRepo(t)
	hookPath := filepath.Join(repo, ".git", "hooks", "pre-commit")
	if err := os.MkdirAll(filepath.Dir(hookPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hookPath, []byte("#!/bin/sh\nenvguard scan --staged || true\n"), 0755); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	err := installPreCommitHook(repo, false, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "custom pre-commit hook") {
		t.Fatalf("expected custom hook warning error, got %v", err)
	}

	// Re-running init on a managed hook succeeds cleanly as already installed.
	out.Reset()
	errOut.Reset()
	if err := installPreCommitHook(repo, true, &out, &errOut); err != nil {
		t.Fatalf("force install failed: %v", err)
	}
	out.Reset()
	if err := installPreCommitHook(repo, false, &out, &errOut); err != nil {
		t.Fatalf("second init on managed hook failed: %v", err)
	}
	if !strings.Contains(out.String(), "already installed") {
		t.Fatalf("expected already installed message, got %q", out.String())
	}
}

func TestInitWarnsWhenCoreHooksPathIsGlobal(t *testing.T) {
	repo := initCmdTestRepo(t)

	globalHooks := filepath.Join(t.TempDir(), "global-hooks")
	globalCfg := filepath.Join(t.TempDir(), "global.gitconfig")
	cfgContent := "[core]\n    hooksPath = " + filepath.ToSlash(globalHooks) + "\n"
	if err := os.WriteFile(globalCfg, []byte(cfgContent), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)

	var out, errOut bytes.Buffer
	err := installPreCommitHook(repo, false, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "--allow-global") {
		t.Fatalf("expected default refusal mentioning --allow-global, got %v", err)
	}

	out.Reset()
	errOut.Reset()
	if err := installPreCommitHookWithOptions(repo, initOptions{allowGlobal: true}, &out, &errOut); err != nil {
		t.Fatalf("installPreCommitHookWithOptions(--allow-global) failed: %v", err)
	}
	if !strings.Contains(errOut.String(), "global core.hooksPath") {
		t.Fatalf("expected warning about global core.hooksPath, got %q", errOut.String())
	}

	localHooks := filepath.Join(repo, ".git", "hooks")
	runGitCmdTest(t, repo, "config", "--local", "core.hooksPath", localHooks)

	out.Reset()
	errOut.Reset()
	if err := installPreCommitHook(repo, false, &out, &errOut); err != nil {
		t.Fatalf("installPreCommitHook with local hooksPath failed: %v", err)
	}
	if strings.Contains(errOut.String(), "global core.hooksPath") {
		t.Fatalf("did not expect global warning when core.hooksPath is overridden locally, got %q", errOut.String())
	}
}
