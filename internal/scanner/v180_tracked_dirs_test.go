package scanner

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

func runGitForTrackedTest(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
}

func initGitRepoForTrackedTest(t *testing.T, dir string) {
	t.Helper()
	runGitForTrackedTest(t, dir, "init")
	runGitForTrackedTest(t, dir, "config", "user.name", "Test")
	runGitForTrackedTest(t, dir, "config", "user.email", "test@example.com")
}

func writeTrackedTestFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func makeTestSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", link, err)
	}
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("symlink unavailable: %v", err)
		}
		t.Fatalf("symlink %s -> %s: %v", link, target, err)
	}
}

func hasFinding(findings []Finding, relSlash, ruleID string) bool {
	for _, f := range findings {
		if filepath.ToSlash(f.File) == relSlash && (ruleID == "" || f.RuleID == ruleID) {
			return true
		}
	}
	return false
}

func hasHygieneFinding(findings []Finding, matchSlash, ruleID string) bool {
	for _, f := range findings {
		if f.File == ".gitignore" && f.RuleID == ruleID && filepath.ToSlash(f.Match) == matchSlash {
			return true
		}
	}
	return false
}

func TestScanDirTrackedVendorAndNodeModules(t *testing.T) {
	repo := t.TempDir()
	outside := t.TempDir()
	initGitRepoForTrackedTest(t, repo)

	aws := "AKIA" + "1234567890ABCDEF"
	secretLine := "AWS_KEY=" + aws + "\n"

	writeTrackedTestFile(t, filepath.Join(outside, "ext.txt"), secretLine)
	writeTrackedTestFile(t, filepath.Join(outside, "dir", "inside.go"), secretLine)

	writeTrackedTestFile(t, filepath.Join(repo, ".gitignore"), "vendor/\nnode_modules/\n")
	writeTrackedTestFile(t, filepath.Join(repo, ".envguardignore"), "vendor/ignored_by_envguard.go\n")

	// Tracked files force-added despite .gitignore.
	writeTrackedTestFile(t, filepath.Join(repo, "vendor", "secret.go"), secretLine)
	writeTrackedTestFile(t, filepath.Join(repo, "vendor", "ignored_by_envguard.go"), secretLine)
	writeTrackedTestFile(t, filepath.Join(repo, "vendor", ".env"), "APP_ENV=prod\n")
	writeTrackedTestFile(t, filepath.Join(repo, "vendor", "deleted.go"), secretLine)
	writeTrackedTestFile(t, filepath.Join(repo, "vendor", "subrepo", "secret.go"), secretLine)
	writeTrackedTestFile(t, filepath.Join(repo, "vendor", "linkdir", "inside.go"), secretLine)
	writeTrackedTestFile(t, filepath.Join(repo, "node_modules", "pkg", "index.js"), secretLine)
	writeTrackedTestFile(t, filepath.Join(repo, "packages", "app", "node_modules", "mod", "leak.js"), secretLine)
	writeTrackedTestFile(t, filepath.Join(repo, "packages", "[app]", "vendor", "literal.go"), secretLine)
	makeTestSymlink(t, filepath.Join(outside, "ext.txt"), filepath.Join(repo, "vendor", "sym_secret.go"))

	runGitForTrackedTest(t, repo, "add", ".gitignore", ".envguardignore")
	runGitForTrackedTest(t, repo, "add", "-f",
		"vendor/secret.go",
		"vendor/ignored_by_envguard.go",
		"vendor/.env",
		"vendor/deleted.go",
		"vendor/subrepo/secret.go",
		"vendor/linkdir/inside.go",
		"vendor/sym_secret.go",
		"node_modules/pkg/index.js",
		"packages/app/node_modules/mod/leak.js",
		"packages/[app]/vendor/literal.go",
	)
	runGitForTrackedTest(t, repo, "commit", "-m", "fixture")

	// Mutate working tree after commit to exercise safety checks.
	if err := os.Remove(filepath.Join(repo, "vendor", "deleted.go")); err != nil {
		t.Fatalf("remove deleted.go: %v", err)
	}
	writeTrackedTestFile(t, filepath.Join(repo, "vendor", "subrepo", ".git", "HEAD"), "ref: refs/heads/main\n")
	if err := os.RemoveAll(filepath.Join(repo, "vendor", "linkdir")); err != nil {
		t.Fatalf("remove linkdir: %v", err)
	}
	makeTestSymlink(t, filepath.Join(outside, "dir"), filepath.Join(repo, "vendor", "linkdir"))

	// Untracked files and symlinked node_modules dir must stay skipped.
	writeTrackedTestFile(t, filepath.Join(repo, "vendor", "untracked.go"), secretLine)
	writeTrackedTestFile(t, filepath.Join(repo, "node_modules", "untracked.js"), secretLine)
	writeTrackedTestFile(t, filepath.Join(repo, "packages", "app", "vendor", "untracked.go"), secretLine)
	makeTestSymlink(t, filepath.Join(outside, "dir"), filepath.Join(repo, "packages", "sym", "node_modules"))

	findings, err := ScanDir(repo)
	if err != nil {
		t.Fatalf("ScanDir(repo) failed: %v", err)
	}

	wantPresent := []struct {
		file   string
		ruleID string
	}{
		{"vendor/secret.go", "AWS-ACCESS-KEY"},
		{"vendor/.env", "HYGIENE-ENV-NOT-IGNORED"},
		{"node_modules/pkg/index.js", "AWS-ACCESS-KEY"},
		{"packages/app/node_modules/mod/leak.js", "AWS-ACCESS-KEY"},
		{"packages/[app]/vendor/literal.go", "AWS-ACCESS-KEY"},
	}
	for _, w := range wantPresent {
		ok := hasFinding(findings, w.file, w.ruleID)
		if w.ruleID == "HYGIENE-ENV-NOT-IGNORED" {
			ok = hasHygieneFinding(findings, w.file, w.ruleID)
		}
		if !ok {
			t.Errorf("expected finding (%s, %s), got %+v", w.file, w.ruleID, findings)
		}
	}

	wantAbsent := []string{
		"vendor/ignored_by_envguard.go",
		"vendor/deleted.go",
		"vendor/subrepo/secret.go",
		"vendor/linkdir/inside.go",
		"vendor/sym_secret.go",
		"vendor/untracked.go",
		"node_modules/untracked.js",
		"packages/app/vendor/untracked.go",
		"packages/sym/node_modules/inside.go",
	}
	for _, f := range wantAbsent {
		if hasFinding(findings, f, "") {
			t.Errorf("expected %s to be skipped, got findings %+v", f, findings)
		}
	}

	// Subdirectory scan should report paths relative to the subdirectory.
	subDir := filepath.Join(repo, "packages", "app")
	subFindings, err := ScanDir(subDir)
	if err != nil {
		t.Fatalf("ScanDir(subDir) failed: %v", err)
	}
	if !hasFinding(subFindings, "node_modules/mod/leak.js", "AWS-ACCESS-KEY") {
		t.Errorf("expected subdirectory tracked node_modules finding, got %+v", subFindings)
	}
	if hasFinding(subFindings, "vendor/untracked.go", "") {
		t.Errorf("expected untracked vendor file skipped in subdir scan, got %+v", subFindings)
	}

	// Hygiene path with nil matcher must still catch tracked vendor/.env.
	rootFS, err := os.OpenRoot(repo)
	if err != nil {
		t.Fatalf("os.OpenRoot: %v", err)
	}
	defer rootFS.Close()

	hygieneFindings, err := checkConfigHygieneInRoot(repo, rootFS, nil, ScanOptions{})
	if err != nil {
		t.Fatalf("checkConfigHygieneInRoot failed: %v", err)
	}
	if !hasHygieneFinding(hygieneFindings, "vendor/.env", "HYGIENE-ENV-NOT-IGNORED") {
		t.Errorf("expected hygiene finding for tracked vendor/.env, got %+v", hygieneFindings)
	}
}

func TestNonRepoStillSkipsVendorAndNodeModules(t *testing.T) {
	dir := t.TempDir()
	aws := "AKIA" + "1234567890ABCDEF"
	secretLine := "AWS_KEY=" + aws + "\n"

	writeTrackedTestFile(t, filepath.Join(dir, "vendor", "secret.go"), secretLine)
	writeTrackedTestFile(t, filepath.Join(dir, "node_modules", "secret.js"), secretLine)

	findings, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("ScanDir(non-repo) failed: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("expected no findings in non-repo vendor/node_modules, got %+v", findings)
	}
}
