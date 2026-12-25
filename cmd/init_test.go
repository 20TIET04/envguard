package cmd

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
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
	if info.Mode().Perm()&0111 == 0 {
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

func TestInitHookDetectionIgnoresComments(t *testing.T) {
	cases := []struct {
		name    string
		content string
		want    bool
	}{
		{"commented line", "#!/bin/sh\n# envguard scan --staged\n", false},
		{"inline comment", "#!/bin/sh\necho hi # envguard scan --staged\n", false},
		{"echo string", "#!/bin/sh\necho \"envguard scan --staged\"\n", false},
		{"real invocation", "#!/bin/sh\nenvguard scan --staged || exit 1\n", true},
		{"full path invocation", "#!/bin/sh\n/usr/local/bin/envguard scan --staged\n", true},
		{"env prefixed", "#!/bin/sh\nFOO=1 envguard scan --staged\n", true},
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
	if err := os.WriteFile(hookPath, []byte("#!/bin/sh\n# envguard scan --staged\n"), 0755); err != nil {
		t.Fatal(err)
	}

	var out, errOut bytes.Buffer
	if err := installPreCommitHook(repo, false, &out, &errOut); err == nil {
		t.Fatal("expected error when hook only has commented envguard line and --force is false")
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
	if err := installPreCommitHook(repo, false, &out, &errOut); err != nil {
		t.Fatalf("installPreCommitHook failed: %v", err)
	}
	if !strings.Contains(errOut.String(), "global core.hooksPath") {
		t.Fatalf("expected warning about global core.hooksPath, got %q", errOut.String())
	}

	// Overriding locally should suppress the global warning.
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
