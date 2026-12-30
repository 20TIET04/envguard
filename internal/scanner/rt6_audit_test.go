package scanner

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUntrustedGitConfigWorktreeAndReplaceRefs(t *testing.T) {
	t.Run("core.worktree = ../.. fails closed across ScanDir, CheckConfigHygiene, ScanStaged, ScanHistory", func(t *testing.T) {
		outer := t.TempDir()
		mid := filepath.Join(outer, "mid")
		repo := filepath.Join(mid, "repo")
		if err := os.MkdirAll(repo, 0755); err != nil {
			t.Fatal(err)
		}
		runGitScanner(t, repo, "init")
		runGitScanner(t, repo, "config", "user.email", "test@example.com")
		runGitScanner(t, repo, "config", "user.name", "Test")
		if err := os.WriteFile(filepath.Join(repo, "leak.txt"), []byte("AWS_ACCESS_KEY_ID="+testAWSKey()+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitScanner(t, repo, "add", "leak.txt")
		runGitScanner(t, repo, "commit", "-m", "leak")

		// Untrusted .envguardignore in outer directory must never be loaded via core.worktree redirection.
		if err := os.WriteFile(filepath.Join(outer, ".envguardignore"), []byte("*\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitScanner(t, repo, "config", "--local", "core.worktree", "../..")

		if _, err := ScanDir(repo); err == nil {
			t.Errorf("EG-RT6-01: ScanDir must fail closed on core.worktree=../..")
		}
		if _, err := CheckConfigHygiene(repo); err == nil {
			t.Errorf("EG-RT6-01: CheckConfigHygiene must fail closed on core.worktree=../..")
		}
		if _, err := ScanStaged(repo); err == nil {
			t.Errorf("EG-RT6-01: ScanStaged must fail closed on core.worktree=../..")
		}
		if _, err := ScanHistory(repo, 0); err == nil {
			t.Errorf("EG-RT6-01: ScanHistory must fail closed on core.worktree=../..")
		}
	})

	t.Run("core.worktree = ./empty fails closed instead of downgrading to non-repo in ScanDir and CheckConfigHygiene", func(t *testing.T) {
		repo := t.TempDir()
		runGitScanner(t, repo, "init")
		runGitScanner(t, repo, "config", "user.email", "test@example.com")
		runGitScanner(t, repo, "config", "user.name", "Test")
		emptyDir := filepath.Join(repo, "empty")
		if err := os.MkdirAll(emptyDir, 0755); err != nil {
			t.Fatal(err)
		}
		runGitScanner(t, repo, "config", "--local", "core.worktree", "./empty")

		if _, err := ScanDir(repo); err == nil {
			t.Errorf("EG-RT6-01: ScanDir must fail closed when .git exists at root yet IsGitRepo returns false")
		}
		if _, err := CheckConfigHygiene(repo); err == nil {
			t.Errorf("EG-RT6-01: CheckConfigHygiene must fail closed when .git exists at root yet IsGitRepo returns false")
		}
		if _, err := ScanDir(emptyDir); err == nil {
			t.Errorf("EG-RT6-01: ScanDir inside redirected ./empty must fail closed")
		}
		if _, err := ScanHistory(emptyDir, 0); err == nil {
			t.Errorf("EG-RT6-01: ScanHistory inside redirected ./empty must fail closed")
		}
	})
}
