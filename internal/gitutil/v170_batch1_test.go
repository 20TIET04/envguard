package gitutil

import (
	"os"
	"path/filepath"
	"testing"
)

func TestV170Batch1RT502EmptyHooksPathDetection(t *testing.T) {
	t.Run("LocalHooksPath detects explicit empty core.hooksPath", func(t *testing.T) {
		repo := initTestRepo(t)
		t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(t.TempDir(), "empty-global.gitconfig"))
		t.Setenv("GIT_CONFIG_SYSTEM", filepath.Join(t.TempDir(), "empty-system.gitconfig"))

		runGit(t, repo, "config", "--local", "core.hooksPath", "")

		got, ok := LocalHooksPath(repo)
		if !ok || got != "" {
			t.Fatalf("RT5-02 reproduced: expected LocalHooksPath to report (\"\", true) for explicit empty core.hooksPath, got (%q, %v)", got, ok)
		}

		if _, err := HooksDir(repo); err == nil {
			t.Fatalf("RT5-02 reproduced: expected HooksDir to reject empty resolved hooks path")
		}
	})

	t.Run("GlobalHooksPath detects explicit empty global core.hooksPath", func(t *testing.T) {
		repo := initTestRepo(t)
		globalCfg := filepath.Join(t.TempDir(), "global.gitconfig")
		if err := os.WriteFile(globalCfg, []byte("[core]\n\thooksPath = \"\"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
		t.Setenv("GIT_CONFIG_SYSTEM", filepath.Join(t.TempDir(), "empty-system.gitconfig"))

		got, ok := GlobalHooksPath(repo)
		if !ok || got != "" {
			t.Fatalf("RT5-02 reproduced: expected GlobalHooksPath to report (\"\", true) for explicit empty core.hooksPath, got (%q, %v)", got, ok)
		}
	})
}
