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

	// Broken symlink followed by .. must stop safely without collapsing broken-link/..
	brokenDotDot := broken + string(filepath.Separator) + ".." + string(filepath.Separator) + "other"
	if got := canonicalizeExistingSymlinks(brokenDotDot); got != brokenDotDot {
		t.Fatalf("canonicalizeExistingSymlinks(broken/..) = %q, want %q", got, brokenDotDot)
	}

	// Symlink loop followed by .. must stop safely without panicking or collapsing loop-a/..
	loopDotDot := loopA + string(filepath.Separator) + ".." + string(filepath.Separator) + "other"
	if got := canonicalizeExistingSymlinks(loopDotDot); got != loopDotDot {
		t.Fatalf("canonicalizeExistingSymlinks(loop/..) = %q, want %q", got, loopDotDot)
	}

	// "." segments and ".." at filesystem root behave safely without panicking.
	sep := string(filepath.Separator)
	root := filepath.VolumeName(realBase) + sep
	if got := canonicalizeExistingSymlinks(root + ".."); got != root {
		t.Fatalf("canonicalizeExistingSymlinks(root/..) = %q, want %q", got, root)
	}
	if got := canonicalizeExistingSymlinks(root + ".." + sep + ".." + sep + "."); got != root {
		t.Fatalf("canonicalizeExistingSymlinks(root/../..) = %q, want %q", got, root)
	}
	missingAtRoot := root + ".." + sep + "nonexistent-envguard-root-leaf"
	wantMissingAtRoot := root + "nonexistent-envguard-root-leaf"
	if got := canonicalizeExistingSymlinks(missingAtRoot); got != wantMissingAtRoot {
		t.Fatalf("canonicalizeExistingSymlinks(root/../missing) = %q, want %q", got, wantMissingAtRoot)
	}
	withDots := symLink + sep + "." + sep + "nonexistent" + sep + "." + sep + "deep"
	if got := canonicalizeExistingSymlinks(withDots); got != wantMissing {
		t.Fatalf("canonicalizeExistingSymlinks(dot segments) = %q, want %q", got, wantMissing)
	}
}

func TestCanonicalizeExistingSymlinksDotDotNoPrematureClean(t *testing.T) {
	base := t.TempDir()
	realBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		t.Fatal(err)
	}

	// Layout:
	//   <realBase>/real/a/b          (exists)
	//   <realBase>/real/a/repo       (does NOT exist)
	//   <realBase>/tmp/repo/.git     (EXISTS)
	//   <realBase>/tmp/symLink  -->  <realBase>/real/a/b
	realA := filepath.Join(realBase, "real", "a")
	realB := filepath.Join(realA, "b")
	if err := os.MkdirAll(realB, 0755); err != nil {
		t.Fatal(err)
	}
	tmpDir := filepath.Join(realBase, "tmp")
	tmpRepoGit := filepath.Join(tmpDir, "repo", ".git")
	if err := os.MkdirAll(tmpRepoGit, 0755); err != nil {
		t.Fatal(err)
	}
	symLink := filepath.Join(tmpDir, "symLink")
	if err := os.Symlink(realB, symLink); err != nil {
		t.Skipf("symlinks not supported on this OS: %v", err)
	}

	sep := string(filepath.Separator)
	rawPath := symLink + sep + ".." + sep + "repo"
	wantPath := filepath.Join(realA, "repo")
	tmpRepo := filepath.Join(tmpDir, "repo")

	got := canonicalizeExistingSymlinks(rawPath)
	if got != wantPath {
		t.Fatalf("M-01 reproduced: canonicalizeExistingSymlinks(%q) = %q, want %q (must not lexically collapse to %q)", rawPath, got, wantPath, tmpRepo)
	}

	// With "." segments interleaved around "..".
	rawWithDots := symLink + sep + "." + sep + ".." + sep + "." + sep + "repo"
	if gotDots := canonicalizeExistingSymlinks(rawWithDots); gotDots != wantPath {
		t.Fatalf("canonicalizeExistingSymlinks(%q) = %q, want %q", rawWithDots, gotDots, wantPath)
	}

	// matchIncludeIfGitDir must NOT falsely match <tmpDir>/repo/.git, and MUST match <realA>/repo/.git.
	cond := "gitdir:" + filepath.ToSlash(rawPath) + "/"
	isWin := runtime.GOOS == "windows"
	if matchIncludeIfGitDir(cond, tmpRepoGit, "", "", isWin, canonicalizeIncludeIfPath) {
		t.Fatalf("M-01 reproduced: %q falsely matched existing %q via premature lexical clean", cond, tmpRepoGit)
	}
	realARepoGit := filepath.Join(realA, "repo", ".git")
	if !matchIncludeIfGitDir(cond, realARepoGit, "", "", isWin, canonicalizeIncludeIfPath) {
		t.Fatalf("expected %q to match %q", cond, realARepoGit)
	}

	// Symlink resolving to "/" must not produce "//" in canonicalizeExistingSymlinks or matchIncludeIfGitDir.
	if runtime.GOOS != "windows" {
		symToRoot := filepath.Join(realBase, "sym-root")
		if err := os.Symlink("/", symToRoot); err != nil {
			t.Fatal(err)
		}
		if gotRootLeaf := canonicalizeExistingSymlinks(symToRoot + "/nonexistent-envguard-leaf"); gotRootLeaf != "/nonexistent-envguard-leaf" {
			t.Fatalf("canonicalizeExistingSymlinks(symToRoot/missing) = %q, want /nonexistent-envguard-leaf", gotRootLeaf)
		}
		if !matchIncludeIfGitDir("gitdir:"+filepath.ToSlash(symToRoot)+"/*/", "/etc/.git", "", "", false, canonicalizeIncludeIfPath) {
			t.Fatalf("expected gitdir:%s/*/ to match /etc/.git without double-slash", filepath.ToSlash(symToRoot))
		}
	}
}

func TestCanonicalizeExistingPathWithExpandShortNoPrematureClean(t *testing.T) {
	base := t.TempDir()
	realBase, err := filepath.EvalSymlinks(base)
	if err != nil {
		t.Fatal(err)
	}

	// Layout:
	//   <realBase>/runneradmin/real/a/b       (exists)
	//   <realBase>/runneradmin/real/a/repo    (does NOT exist)
	//   <realBase>/runneradmin/tmp/repo/.git  (EXISTS)
	//   <realBase>/runneradmin/tmp/symLink    --> <realBase>/runneradmin/real/a/b
	//   <realBase>/runneradmin/tmp/brokenLink --> <realBase>/does-not-exist-target
	longUser := filepath.Join(realBase, "runneradmin")
	realA := filepath.Join(longUser, "real", "a")
	realB := filepath.Join(realA, "b")
	if err := os.MkdirAll(realB, 0755); err != nil {
		t.Fatal(err)
	}
	tmpDir := filepath.Join(longUser, "tmp")
	tmpRepoGit := filepath.Join(tmpDir, "repo", ".git")
	if err := os.MkdirAll(tmpRepoGit, 0755); err != nil {
		t.Fatal(err)
	}
	symLink := filepath.Join(tmpDir, "symLink")
	if err := os.Symlink(realB, symLink); err != nil {
		t.Skipf("symlinks not supported on this OS: %v", err)
	}
	brokenLink := filepath.Join(tmpDir, "brokenLink")
	if err := os.Symlink(filepath.Join(realBase, "does-not-exist-target"), brokenLink); err != nil {
		t.Fatal(err)
	}

	// Simulate Windows GetLongPathNameW expanding 8.3 short component RUNNER~1 -> runneradmin
	// (only expanding existing prefixes; never performing lexical filepath.Clean).
	fakeExpandShort := func(s string) string {
		return strings.ReplaceAll(s, "RUNNER~1", "runneradmin")
	}

	sep := string(filepath.Separator)
	shortUser := filepath.Join(realBase, "RUNNER~1")

	t.Run("symLink/../repo expands short prefix and resolves real/a/repo without collapsing to tmp/repo", func(t *testing.T) {
		rawViaShort := shortUser + sep + "tmp" + sep + "symLink" + sep + ".." + sep + "repo"
		want := filepath.Join(realA, "repo")
		tmpRepo := filepath.Join(tmpDir, "repo")

		got := canonicalizeExistingPath(rawViaShort, fakeExpandShort)
		if got != want {
			t.Fatalf("canonicalizeExistingPath(%q, fakeExpandShort) = %q, want %q (must not lexically collapse to %q)", rawViaShort, got, want, tmpRepo)
		}

		// Also verify end-to-end matchIncludeIfGitDir using canonicalizeExistingPath with fakeExpandShort.
		canon := func(p string) string {
			return canonicalizeExistingPath(p, fakeExpandShort)
		}
		cond := "gitdir:" + filepath.ToSlash(rawViaShort) + "/"
		isWin := runtime.GOOS == "windows"
		if matchIncludeIfGitDir(cond, tmpRepoGit, "", "", isWin, canon) {
			t.Fatalf("%q falsely matched existing %q with expandShort enabled", cond, tmpRepoGit)
		}
		realARepoGit := filepath.Join(realA, "repo", ".git")
		if !matchIncludeIfGitDir(cond, realARepoGit, "", "", isWin, canon) {
			t.Fatalf("expected %q to match %q with expandShort enabled", cond, realARepoGit)
		}
	})

	t.Run("brokenSymLink/../repo expands resolved prefix and preserves brokenLink/.. without collapsing", func(t *testing.T) {
		rawBroken := shortUser + sep + "tmp" + sep + "brokenLink" + sep + ".." + sep + "repo"
		wantBroken := brokenLink + sep + ".." + sep + "repo"

		got := canonicalizeExistingPath(rawBroken, fakeExpandShort)
		if got != wantBroken {
			t.Fatalf("canonicalizeExistingPath(%q, fakeExpandShort) = %q, want %q (must not collapse brokenLink/..)", rawBroken, got, wantBroken)
		}
	})

	t.Run("fast path on existing path expands short component", func(t *testing.T) {
		// Create a real directory named SHORT~2 so EvalSymlinks fast path succeeds on POSIX too,
		// and verify applyShort runs on the returned resolved path.
		shortRealDir := filepath.Join(realBase, "SHORT~2", "leaf")
		if err := os.MkdirAll(shortRealDir, 0755); err != nil {
			t.Fatal(err)
		}
		expandFast := func(s string) string {
			return strings.ReplaceAll(s, "SHORT~2", "expanded-short-2")
		}
		wantFast := filepath.Join(realBase, "expanded-short-2", "leaf")
		if got := canonicalizeExistingPath(shortRealDir, expandFast); got != wantFast {
			t.Fatalf("canonicalizeExistingPath(fast path) = %q, want %q", got, wantFast)
		}
	})
}

func TestHooksDirUnhonoredIncludeIfFailClosedAndSamePhysicalDir(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(t.TempDir(), "empty-global.gitconfig"))
	t.Setenv("GIT_CONFIG_SYSTEM", filepath.Join(t.TempDir(), "empty-system.gitconfig"))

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

	initRepo := func(t *testing.T, name, hooksVal string) (string, string) {
		t.Helper()
		realRepo := filepath.Join(realFolders, name)
		symRepo := filepath.Join(symVar, "folders", name)
		if err := os.MkdirAll(realRepo, 0755); err != nil {
			t.Fatal(err)
		}
		runGit(t, realRepo, "init")
		runGit(t, realRepo, "config", "user.name", "Test User")
		runGit(t, realRepo, "config", "user.email", "test@example.com")

		incFile := filepath.Join(symVar, "folders", name+".gitconfig")
		if err := os.WriteFile(incFile, []byte("[core]\n\thooksPath = "+hooksVal+"\n"), 0644); err != nil {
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
		return realRepo, symRepo
	}

	t.Run("fails closed when unhonored symlinked includeIf diverges from git hooks dir", func(t *testing.T) {
		realRepo, _ := initRepo(t, "repo-githooks", ".githooks")
		_, err := HooksDir(realRepo)
		if err == nil {
			t.Fatalf("H-01 reproduced: expected HooksDir to fail closed for unhonored [includeIf] core.hooksPath=.githooks")
		}
		if !strings.Contains(err.Error(), "[includeIf]") {
			t.Fatalf("expected actionable [includeIf] error, got %q", err.Error())
		}
	})

	t.Run("succeeds when fallback resolves to the same physical directory as git hooks dir", func(t *testing.T) {
		realRepo, _ := initRepo(t, "repo-same-rel", ".git/hooks")
		got, err := HooksDir(realRepo)
		if err != nil {
			t.Fatalf("expected HooksDir to succeed when fallback matches git hooks dir, got error: %v", err)
		}
		if !sameCanonicalHooksDir(got, filepath.Join(realRepo, ".git", "hooks")) {
			t.Fatalf("HooksDir = %q, expected same physical directory as %q", got, filepath.Join(realRepo, ".git", "hooks"))
		}

		// Also verify symlink-aliased path pointing to the exact same physical .git/hooks dir.
		realRepo2, symRepo2 := initRepo(t, "repo-same-sym", filepath.ToSlash(filepath.Join(symVar, "folders", "repo-same-sym", ".git", "hooks")))
		_ = symRepo2
		got2, err2 := HooksDir(realRepo2)
		if err2 != nil {
			t.Fatalf("expected HooksDir to succeed when symlink-normalized fallback matches git hooks dir, got error: %v", err2)
		}
		if !sameCanonicalHooksDir(got2, filepath.Join(realRepo2, ".git", "hooks")) {
			t.Fatalf("HooksDir = %q, expected same physical directory as %q", got2, filepath.Join(realRepo2, ".git", "hooks"))
		}
	})
}
