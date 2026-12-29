package gitutil

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestIncludeIfSymlinkResolution(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(t.TempDir(), "empty-global.gitconfig"))
	t.Setenv("GIT_CONFIG_SYSTEM", filepath.Join(t.TempDir(), "empty-system.gitconfig"))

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

	initAt := func(t *testing.T, dir string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		runGit(t, dir, "init")
		runGit(t, dir, "config", "user.name", "Test User")
		runGit(t, dir, "config", "user.email", "test@example.com")
	}

	appendGitConfig := func(t *testing.T, repoDir, snippet string) {
		t.Helper()
		f, err := os.OpenFile(filepath.Join(repoDir, ".git", "config"), os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			t.Fatal(err)
		}
		_, wErr := f.WriteString(snippet)
		_ = f.Close()
		if wErr != nil {
			t.Fatal(wErr)
		}
	}

	t.Run("gitdir with symlink prefix matches real path and symlink path with literal value", func(t *testing.T) {
		realRepo := filepath.Join(realFolders, "repo-sym-pattern")
		symRepo := filepath.Join(symVar, "folders", "repo-sym-pattern")
		initAt(t, realRepo)

		// Configure a literal hooksPath that itself uses the symlinked prefix so we
		// verify LocalHooksPath returns the exact literal value without rewriting it.
		literalHooks := filepath.ToSlash(filepath.Join(symVar, "folders", "literal-hooks"))
		incFile := filepath.Join(symVar, "folders", "inc-sym.gitconfig")
		if err := os.WriteFile(incFile, []byte("[core]\n\thooksPath = "+literalHooks+"\n"), 0644); err != nil {
			t.Fatal(err)
		}

		appendGitConfig(t, realRepo, "\n[includeIf \"gitdir:"+filepath.ToSlash(symRepo)+"/\"]\n\tpath = "+filepath.ToSlash(incFile)+"\n")

		gotReal, okReal := LocalHooksPath(realRepo)
		if !okReal || gotReal != literalHooks {
			t.Fatalf("LocalHooksPath(realRepo) = (%q, %v), want (%q, true)", gotReal, okReal, literalHooks)
		}

		gotSym, okSym := LocalHooksPath(symRepo)
		if !okSym || gotSym != literalHooks {
			t.Fatalf("LocalHooksPath(symRepo) = (%q, %v), want (%q, true)", gotSym, okSym, literalHooks)
		}
	})

	t.Run("gitdir with real prefix matches repo accessed via symlink", func(t *testing.T) {
		realRepo := filepath.Join(realFolders, "repo-real-pattern")
		symRepo := filepath.Join(symVar, "folders", "repo-real-pattern")
		initAt(t, realRepo)

		literalHooks := filepath.ToSlash(filepath.Join(symVar, "folders", "real-pattern-hooks"))
		incFile := filepath.Join(realFolders, "inc-real.gitconfig")
		if err := os.WriteFile(incFile, []byte("[core]\n\thooksPath = "+literalHooks+"\n"), 0644); err != nil {
			t.Fatal(err)
		}

		appendGitConfig(t, realRepo, "\n[includeIf \"gitdir:"+filepath.ToSlash(realRepo)+"/\"]\n\tpath = "+filepath.ToSlash(incFile)+"\n")

		gotSym, okSym := LocalHooksPath(symRepo)
		if !okSym || gotSym != literalHooks {
			t.Fatalf("LocalHooksPath(symRepo) = (%q, %v), want (%q, true)", gotSym, okSym, literalHooks)
		}

		gotReal, okReal := LocalHooksPath(realRepo)
		if !okReal || gotReal != literalHooks {
			t.Fatalf("LocalHooksPath(realRepo) = (%q, %v), want (%q, true)", gotReal, okReal, literalHooks)
		}
	})

	t.Run("gitdir/i with symlink prefix matches case-insensitively on real and symlink paths", func(t *testing.T) {
		realRepo := filepath.Join(realFolders, "repo-ci-pattern")
		symRepo := filepath.Join(symVar, "folders", "repo-ci-pattern")
		initAt(t, realRepo)

		literalHooks := filepath.ToSlash(filepath.Join(symVar, "folders", "ci-hooks"))
		incFile := filepath.Join(symVar, "folders", "inc-ci.gitconfig")
		if err := os.WriteFile(incFile, []byte("[core]\n\thooksPath = "+literalHooks+"\n"), 0644); err != nil {
			t.Fatal(err)
		}

		// Uppercase the repository segment under the symlinked prefix so the test
		// exercises both symlink canonicalization and gitdir/i case-folding on
		// case-sensitive (Linux) and case-insensitive (macOS/Windows) filesystems.
		ciPattern := filepath.ToSlash(filepath.Join(symVar, "folders", strings.ToUpper("repo-ci-pattern"))) + "/"
		appendGitConfig(t, realRepo, "\n[includeIf \"gitdir/i:"+ciPattern+"\"]\n\tpath = "+filepath.ToSlash(incFile)+"\n")

		gotReal, okReal := LocalHooksPath(realRepo)
		if !okReal || gotReal != literalHooks {
			t.Fatalf("LocalHooksPath(realRepo) with gitdir/i = (%q, %v), want (%q, true)", gotReal, okReal, literalHooks)
		}

		gotSym, okSym := LocalHooksPath(symRepo)
		if !okSym || gotSym != literalHooks {
			t.Fatalf("LocalHooksPath(symRepo) with gitdir/i = (%q, %v), want (%q, true)", gotSym, okSym, literalHooks)
		}
	})

	t.Run("non-matching repo outside symlinked prefix returns empty false", func(t *testing.T) {
		outsideRepo := filepath.Join(base, "outside", "other-repo")
		initAt(t, outsideRepo)

		incFile := filepath.Join(base, "inc-outside.gitconfig")
		if err := os.WriteFile(incFile, []byte("[core]\n\thooksPath = ../should-not-match\n"), 0644); err != nil {
			t.Fatal(err)
		}

		appendGitConfig(t, outsideRepo, "\n[includeIf \"gitdir:"+filepath.ToSlash(filepath.Join(symVar, "folders"))+"/\"]\n\tpath = "+filepath.ToSlash(incFile)+"\n")

		got, ok := LocalHooksPath(outsideRepo)
		if ok || got != "" {
			t.Fatalf("LocalHooksPath(outsideRepo) = (%q, %v), want (\"\", false)", got, ok)
		}
	})

	t.Run("relative include path and home tilde expansion work across symlinks", func(t *testing.T) {
		realRepo := filepath.Join(realFolders, "repo-rel-home")
		symRepo := filepath.Join(symVar, "folders", "repo-rel-home")
		initAt(t, realRepo)

		// Relative include path from .git/config (../rel-inc.gitconfig -> <repo>/rel-inc.gitconfig).
		literalRelHooks := "../rel-sym-hooks"
		if err := os.WriteFile(filepath.Join(realRepo, "rel-inc.gitconfig"), []byte("[core]\n\thooksPath = "+literalRelHooks+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		appendGitConfig(t, realRepo, "\n[includeIf \"gitdir:./\"]\n\tpath = ../rel-inc.gitconfig\n")

		gotRel, okRel := LocalHooksPath(symRepo)
		if !okRel || gotRel != literalRelHooks {
			t.Fatalf("LocalHooksPath(symRepo) with ./ and relative incPath = (%q, %v), want (%q, true)", gotRel, okRel, literalRelHooks)
		}

		// Test ~/ pattern when HOME points through the symlinked prefix.
		realHomeRepo := filepath.Join(realFolders, "home-repo")
		initAt(t, realHomeRepo)
		t.Setenv("HOME", symVar)
		if runtime.GOOS == "windows" {
			t.Setenv("USERPROFILE", symVar)
		}
		literalHomeHooks := filepath.ToSlash(filepath.Join(symVar, "folders", "home-hooks"))
		homeInc := filepath.Join(realVar, "home-inc.gitconfig")
		if err := os.WriteFile(homeInc, []byte("[core]\n\thooksPath = "+literalHomeHooks+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		appendGitConfig(t, realHomeRepo, "\n[includeIf \"gitdir:~/folders/home-repo/\"]\n\tpath = ~/home-inc.gitconfig\n")

		gotHome, okHome := LocalHooksPath(realHomeRepo)
		if !okHome || gotHome != literalHomeHooks {
			t.Fatalf("LocalHooksPath(realHomeRepo) with ~/ symlink HOME = (%q, %v), want (%q, true)", gotHome, okHome, literalHomeHooks)
		}
	})
}

func TestCanonicalizeExistingSymlinksEdgeCases(t *testing.T) {
	if got := canonicalizeExistingSymlinks(""); got != "" {
		t.Fatalf("canonicalizeExistingSymlinks(\"\") = %q, want \"\"", got)
	}
	if got := canonicalizeExistingSymlinks("relative/sub/path"); got != "relative/sub/path" {
		t.Fatalf("canonicalizeExistingSymlinks(relative) = %q, want unchanged", got)
	}

	base := t.TempDir()
	realBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		t.Fatal(err)
	}
	realTarget := filepath.Join(realBase, "real-dir")
	if err := os.MkdirAll(realTarget, 0755); err != nil {
		t.Fatal(err)
	}
	symLink := filepath.Join(realBase, "sym-dir")
	if err := os.Symlink(realTarget, symLink); err != nil {
		t.Skipf("symlinks not supported on this OS: %v", err)
	}

	// Non-existent trailing suffix under a valid symlink resolves the symlink prefix.
	withMissing := filepath.Join(symLink, "nonexistent", "deep")
	wantMissing := filepath.Join(realTarget, "nonexistent", "deep")
	if got := canonicalizeExistingSymlinks(withMissing); got != wantMissing {
		t.Fatalf("canonicalizeExistingSymlinks(missing suffix) = %q, want %q", got, wantMissing)
	}

	// Broken symlink under a valid symlink resolves the valid ancestor and preserves the tail.
	broken := filepath.Join(realTarget, "broken-link")
	if err := os.Symlink(filepath.Join(realBase, "does-not-exist-target"), broken); err != nil {
		t.Fatal(err)
	}
	viaSymBroken := filepath.Join(symLink, "broken-link")
	if got := canonicalizeExistingSymlinks(viaSymBroken); got != broken {
		t.Fatalf("canonicalizeExistingSymlinks(broken symlink) = %q, want %q", got, broken)
	}

	// Symlink loop returns safely without panicking or hanging.
	loopA := filepath.Join(realTarget, "loop-a")
	loopB := filepath.Join(realTarget, "loop-b")
	if err := os.Symlink(loopB, loopA); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(loopA, loopB); err != nil {
		t.Fatal(err)
	}
	if got := canonicalizeExistingSymlinks(filepath.Join(symLink, "loop-a")); got != loopA {
		t.Fatalf("canonicalizeExistingSymlinks(symlink loop) = %q, want %q", got, loopA)
	}

	// Permission-denied directory returns safely without panicking.
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		noAccess := filepath.Join(realTarget, "no-access")
		if err := os.MkdirAll(filepath.Join(noAccess, "inner"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(noAccess, 0000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(noAccess, 0755)
		})
		viaSymNoAccess := filepath.Join(symLink, "no-access", "inner")
		wantNoAccess := filepath.Join(realTarget, "no-access", "inner")
		if got := canonicalizeExistingSymlinks(viaSymNoAccess); got != wantNoAccess {
			t.Fatalf("canonicalizeExistingSymlinks(permission error) = %q, want %q", got, wantNoAccess)
		}
	}
}
