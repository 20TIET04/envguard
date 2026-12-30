package scanner

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/20TIET04/envguard/internal/gitutil"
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

func TestScanDirTrackedVenvAndPOSIXBackslashPaths(t *testing.T) {
	aws := "AKIA" + "1234567890ABCDEF"
	secretLine := "AWS_KEY=" + aws + "\n"

	t.Run("scans tracked .venv files in ScanDir and CheckConfigHygiene while skipping untracked .venv", func(t *testing.T) {
		repo := t.TempDir()
		initGitRepoForTrackedTest(t, repo)

		writeTrackedTestFile(t, filepath.Join(repo, ".gitignore"), ".venv/\n")
		writeTrackedTestFile(t, filepath.Join(repo, ".venv", "secret.py"), secretLine)
		writeTrackedTestFile(t, filepath.Join(repo, ".venv", ".env"), "APP_ENV=prod\n")
		writeTrackedTestFile(t, filepath.Join(repo, "services", "api", ".venv", "nested.py"), secretLine)

		runGitForTrackedTest(t, repo, "add", ".gitignore")
		runGitForTrackedTest(t, repo, "add", "-f", ".venv/secret.py", ".venv/.env", "services/api/.venv/nested.py")
		runGitForTrackedTest(t, repo, "commit", "-m", "tracked venv")

		// Untracked files inside .venv must remain skipped.
		writeTrackedTestFile(t, filepath.Join(repo, ".venv", "untracked.py"), secretLine)
		writeTrackedTestFile(t, filepath.Join(repo, "services", "api", ".venv", "untracked.py"), secretLine)

		findings, err := ScanDir(repo)
		if err != nil {
			t.Fatalf("ScanDir failed: %v", err)
		}
		if !hasFinding(findings, ".venv/secret.py", "AWS-ACCESS-KEY") {
			t.Errorf("EG-RT6-02: expected finding in tracked .venv/secret.py, got %+v", findings)
		}
		if !hasFinding(findings, "services/api/.venv/nested.py", "AWS-ACCESS-KEY") {
			t.Errorf("EG-RT6-02: expected finding in nested tracked services/api/.venv/nested.py, got %+v", findings)
		}
		if !hasHygieneFinding(findings, ".venv/.env", "HYGIENE-ENV-NOT-IGNORED") {
			t.Errorf("EG-RT6-02: expected hygiene finding for tracked .venv/.env, got %+v", findings)
		}
		if hasFinding(findings, ".venv/untracked.py", "") || hasFinding(findings, "services/api/.venv/untracked.py", "") {
			t.Errorf("EG-RT6-02: untracked .venv files must remain skipped, got %+v", findings)
		}

		rootFS, err := os.OpenRoot(repo)
		if err != nil {
			t.Fatalf("os.OpenRoot: %v", err)
		}
		defer rootFS.Close()
		hygieneFindings, err := checkConfigHygieneInRoot(repo, rootFS, nil, ScanOptions{})
		if err != nil {
			t.Fatalf("checkConfigHygieneInRoot failed: %v", err)
		}
		if !hasHygieneFinding(hygieneFindings, ".venv/.env", "HYGIENE-ENV-NOT-IGNORED") {
			t.Errorf("EG-RT6-02: CheckConfigHygiene must detect tracked .venv/.env, got %+v", hygieneFindings)
		}
	})

	t.Run("POSIX filenames and parent dirs containing literal backslashes under skipped dirs are scanned", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("literal backslash filenames are POSIX-only")
		}
		repo := t.TempDir()
		initGitRepoForTrackedTest(t, repo)

		writeTrackedTestFile(t, filepath.Join(repo, ".gitignore"), "vendor/\n")
		writeTrackedTestFile(t, filepath.Join(repo, "vendor", `a\b.go`), secretLine)
		writeTrackedTestFile(t, filepath.Join(repo, `dir\one`, "vendor", `c\d.go`), secretLine)

		runGitForTrackedTest(t, repo, "add", ".gitignore")
		runGitForTrackedTest(t, repo, "add", "-f", `vendor/a\b.go`, `dir\one/vendor/c\d.go`)
		runGitForTrackedTest(t, repo, "commit", "-m", "backslash paths")

		findings, err := ScanDir(repo)
		if err != nil {
			t.Fatalf("ScanDir failed: %v", err)
		}
		if !hasFinding(findings, `vendor/a\b.go`, "AWS-ACCESS-KEY") {
			t.Errorf("EG-RT6-03: expected finding in vendor/a\\b.go, got %+v", findings)
		}
		if !hasFinding(findings, `dir\one/vendor/c\d.go`, "AWS-ACCESS-KEY") {
			t.Errorf("EG-RT6-03: expected finding in dir\\one/vendor/c\\d.go, got %+v", findings)
		}
	})

	t.Run("core.ignorecase matches case-variant vendor paths in TrackedFilesInDirs and isUnderSkippedDir", func(t *testing.T) {
		repo := t.TempDir()
		initGitRepoForTrackedTest(t, repo)
		runGitForTrackedTest(t, repo, "config", "--local", "core.ignorecase", "true")

		writeTrackedTestFile(t, filepath.Join(repo, "Vendor", "secret.go"), secretLine)
		runGitForTrackedTest(t, repo, "add", "-f", "Vendor/secret.go")
		runGitForTrackedTest(t, repo, "commit", "-m", "uppercase Vendor")

		tracked, err := gitutil.TrackedFilesInDirs(repo, []string{"vendor"})
		if err != nil {
			t.Fatalf("TrackedFilesInDirs failed: %v", err)
		}
		if !tracked["Vendor/secret.go"] {
			t.Fatalf("EG-RT6-03: expected TrackedFilesInDirs with core.ignorecase=true to match Vendor/secret.go for prefix vendor, got %+v", tracked)
		}
		if !isUnderSkippedDir("Vendor/secret.go", []string{"vendor"}, true) {
			t.Fatalf("EG-RT6-03: expected isUnderSkippedDir case-insensitive match for Vendor/secret.go")
		}

		// End-to-end case-insensitive FS check (runs on case-insensitive FS, skips cleanly on case-sensitive FS).
		probeDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(probeDir, "caseprobe"), []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(probeDir, "CASEPROBE")); err != nil {
			t.Skip("filesystem is case-sensitive; skipping case-insensitive disk/index mismatch e2e subcheck")
		}

		// Rename Vendor -> vendor on disk while Git index retains Vendor/secret.go.
		if err := os.Rename(filepath.Join(repo, "Vendor"), filepath.Join(repo, "vendor_tmp")); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(repo, "vendor_tmp"), filepath.Join(repo, "vendor")); err != nil {
			t.Fatal(err)
		}
		findings, err := ScanDir(repo)
		if err != nil {
			t.Fatalf("ScanDir on case-insensitive FS failed: %v", err)
		}
		if !hasFinding(findings, "Vendor/secret.go", "AWS-ACCESS-KEY") {
			t.Errorf("EG-RT6-03: expected finding for Vendor/secret.go on case-insensitive FS, got %+v", findings)
		}
	})
}
