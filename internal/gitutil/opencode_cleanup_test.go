package gitutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIndexFileContentAbsentVsErrors(t *testing.T) {
	t.Run("genuinely absent .envguardignore in valid repo returns (nil, false, nil)", func(t *testing.T) {
		repo := initTestRepo(t)
		if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package main\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGit(t, repo, "add", "app.go")

		data, exists, err := IndexFileContent(repo, ".envguardignore")
		if err != nil || exists || data != nil {
			t.Fatalf("IndexFileContent(.envguardignore) = (%q, %v, %v), want (nil, false, nil)", data, exists, err)
		}
	})

	t.Run("non-git directory returns error instead of (nil, false, nil)", func(t *testing.T) {
		nonRepo := t.TempDir()
		_, _, err := IndexFileContent(nonRepo, ".envguardignore")
		if err == nil {
			t.Fatalf("expected IndexFileContent to return an error outside a git repository")
		}
	})

	t.Run("corrupted or missing staged blob object returns error instead of absent", func(t *testing.T) {
		repo := initTestRepo(t)
		ignorePath := filepath.Join(repo, ".envguardignore")
		if err := os.WriteFile(ignorePath, []byte("ignored.go\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGit(t, repo, "add", ".envguardignore")

		// Locate the staged blob SHA and corrupt/remove its loose object file.
		cmd := gitCommand(repo, "rev-parse", ":0:.envguardignore")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("failed to resolve staged blob SHA: %v", err)
		}
		sha := strings.TrimSpace(string(out))
		if len(sha) < 4 {
			t.Fatalf("unexpected blob SHA: %q", sha)
		}
		objPath := filepath.Join(repo, ".git", "objects", sha[:2], sha[2:])
		if err := os.Chmod(objPath, 0644); err != nil {
			t.Fatalf("failed to chmod loose object %s: %v", objPath, err)
		}
		if err := os.WriteFile(objPath, []byte("corrupted-zlib-payload"), 0644); err != nil {
			t.Fatalf("failed to corrupt loose object %s: %v", objPath, err)
		}

		_, _, err = IndexFileContent(repo, ".envguardignore")
		if err == nil {
			t.Fatalf("expected IndexFileContent to return an error for corrupted staged blob object %s", sha)
		}
	})

	t.Run("missing staged blob object file returns error instead of absent", func(t *testing.T) {
		repo := initTestRepo(t)
		ignorePath := filepath.Join(repo, ".envguardignore")
		if err := os.WriteFile(ignorePath, []byte("ignored.go\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGit(t, repo, "add", ".envguardignore")

		cmd := gitCommand(repo, "rev-parse", ":0:.envguardignore")
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("failed to resolve staged blob SHA: %v", err)
		}
		sha := strings.TrimSpace(string(out))
		objPath := filepath.Join(repo, ".git", "objects", sha[:2], sha[2:])
		if err := os.Remove(objPath); err != nil {
			t.Fatalf("failed to remove loose object %s: %v", objPath, err)
		}

		_, _, err = IndexFileContent(repo, ".envguardignore")
		if err == nil {
			t.Fatalf("expected IndexFileContent to return an error for missing staged blob object %s", sha)
		}
	})
}
