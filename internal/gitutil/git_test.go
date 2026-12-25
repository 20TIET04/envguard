package gitutil

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func initTestRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runGit(t, dir, "init")
	runGit(t, dir, "config", "user.name", "Test User")
	runGit(t, dir, "config", "user.email", "test@example.com")
	return dir
}

func TestStagedFilesIncludesTypechangeAndSkipsSubmodule(t *testing.T) {
	repo := initTestRepo(t)

	linkPath := filepath.Join(repo, "target.txt")
	if err := os.Symlink("/dev/null", linkPath); err != nil {
		t.Skipf("symlinks not supported in this environment: %v", err)
	}
	runGit(t, repo, "add", "target.txt")
	runGit(t, repo, "commit", "-m", "initial symlink")

	if err := os.Remove(linkPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(linkPath, []byte("now a regular file\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "target.txt")

	// Stage a git submodule entry (mode 160000) directly in the index.
	runGit(t, repo, "update-index", "--add", "--cacheinfo", "160000,1111111111111111111111111111111111111111,submod")

	files, err := StagedFiles(repo)
	if err != nil {
		t.Fatalf("StagedFiles returned error: %v", err)
	}

	foundTarget := false
	for _, f := range files {
		if f == "target.txt" {
			foundTarget = true
		}
		if f == "submod" {
			t.Fatalf("expected submodule 'submod' to be skipped, got %v", files)
		}
	}
	if !foundTarget {
		t.Fatalf("expected typechanged file 'target.txt' in staged files, got %v", files)
	}
}

func TestIgnoredFilesPropagatesErrorOutsideRepo(t *testing.T) {
	nonRepo := t.TempDir()
	if _, err := IgnoredFiles(nonRepo, []string{"file.txt"}); err == nil {
		t.Fatal("expected IgnoredFiles to return an error outside a git repository")
	}
}

func TestIgnoredFilesNoMatchesReturnsNoError(t *testing.T) {
	repo := initTestRepo(t)
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package main\n"), 0644); err != nil {
		t.Fatal(err)
	}
	ignored, err := IgnoredFiles(repo, []string{"app.go"})
	if err != nil {
		t.Fatalf("unexpected error when no files are ignored: %v", err)
	}
	if len(ignored) != 0 {
		t.Fatalf("expected empty ignored map, got %v", ignored)
	}
}
