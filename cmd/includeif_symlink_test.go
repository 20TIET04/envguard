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
