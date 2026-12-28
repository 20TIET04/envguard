package gitutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestV167RT401HooksPathIncludes(t *testing.T) {
	t.Run("LocalHooksPath resolves [include] and [includeIf]", func(t *testing.T) {
		repo := initTestRepo(t)
		t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(t.TempDir(), "empty-global.gitconfig"))
		t.Setenv("GIT_CONFIG_SYSTEM", filepath.Join(t.TempDir(), "empty-system.gitconfig"))

		outsideHooks := filepath.Join(t.TempDir(), "included-hooks")
		incFile := filepath.Join(t.TempDir(), "evil-inc.gitconfig")
		incBody := "[core]\n\thooksPath = " + filepath.ToSlash(outsideHooks) + "\n"
		if err := os.WriteFile(incFile, []byte(incBody), 0644); err != nil {
			t.Fatal(err)
		}

		gitCfg := filepath.Join(repo, ".git", "config")
		f, err := os.OpenFile(gitCfg, os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			t.Fatal(err)
		}
		_, wErr := f.WriteString("\n[include]\n\tpath = " + filepath.ToSlash(incFile) + "\n")
		_ = f.Close()
		if wErr != nil {
			t.Fatal(wErr)
		}

		got, ok := LocalHooksPath(repo)
		if !ok || filepath.FromSlash(got) != outsideHooks {
			t.Fatalf("RT4-01 reproduced: expected LocalHooksPath to resolve [include] %q, got (%q, %v)", outsideHooks, got, ok)
		}

		// Test [includeIf "gitdir:..."] as well.
		repo2 := initTestRepo(t)
		outsideHooks2 := filepath.Join(t.TempDir(), "includeif-hooks")
		incFile2 := filepath.Join(t.TempDir(), "evil-incif.gitconfig")
		if err := os.WriteFile(incFile2, []byte("[core]\n\thooksPath = "+filepath.ToSlash(outsideHooks2)+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		gitDirSlash := filepath.ToSlash(repo2) + "/"
		f2, err := os.OpenFile(filepath.Join(repo2, ".git", "config"), os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			t.Fatal(err)
		}
		_, wErr2 := f2.WriteString("\n[includeIf \"gitdir:" + gitDirSlash + "\"]\n\tpath = " + filepath.ToSlash(incFile2) + "\n")
		_ = f2.Close()
		if wErr2 != nil {
			t.Fatal(wErr2)
		}

		got2, ok2 := LocalHooksPath(repo2)
		if !ok2 || filepath.FromSlash(got2) != outsideHooks2 {
			t.Fatalf("RT4-01 reproduced: expected LocalHooksPath to resolve [includeIf] %q, got (%q, %v)", outsideHooks2, got2, ok2)
		}
	})

	t.Run("GlobalHooksPath resolves [include] in global config", func(t *testing.T) {
		repo := initTestRepo(t)
		outsideGlobalHooks := filepath.Join(t.TempDir(), "global-included-hooks")
		incFile := filepath.Join(t.TempDir(), "global-extra.gitconfig")
		if err := os.WriteFile(incFile, []byte("[core]\n\thooksPath = "+filepath.ToSlash(outsideGlobalHooks)+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		globalCfg := filepath.Join(t.TempDir(), "global.gitconfig")
		if err := os.WriteFile(globalCfg, []byte("[include]\n\tpath = "+filepath.ToSlash(incFile)+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
		t.Setenv("GIT_CONFIG_SYSTEM", filepath.Join(t.TempDir(), "empty-system.gitconfig"))

		got, ok := GlobalHooksPath(repo)
		if !ok || filepath.FromSlash(got) != outsideGlobalHooks {
			t.Fatalf("RT4-01 reproduced: expected GlobalHooksPath to resolve [include] %q, got (%q, %v)", outsideGlobalHooks, got, ok)
		}
	})

	t.Run("CommonDir resolves shared .git directory for linked git worktree", func(t *testing.T) {
		mainRepo := initTestRepo(t)
		if err := os.WriteFile(filepath.Join(mainRepo, "f.txt"), []byte("x\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGit(t, mainRepo, "add", "f.txt")
		runGit(t, mainRepo, "commit", "-m", "init")

		wtDir := filepath.Join(t.TempDir(), "wt")
		runGit(t, mainRepo, "worktree", "add", wtDir, "-b", "wt-test")

		mainCommon, err := CommonDir(mainRepo)
		if err != nil {
			t.Fatalf("CommonDir(mainRepo) failed: %v", err)
		}
		wtCommon, err := CommonDir(wtDir)
		if err != nil {
			t.Fatalf("CommonDir(wtDir) failed: %v", err)
		}
		if mainCommon != wtCommon || !filepath.IsAbs(wtCommon) {
			t.Fatalf("expected identical absolute CommonDir for mainRepo (%q) and worktree (%q)", mainCommon, wtCommon)
		}
	})
}
