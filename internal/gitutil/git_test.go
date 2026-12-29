package gitutil

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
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

func TestStagedFileSizeAndBoundedSample(t *testing.T) {
	repo := initTestRepo(t)

	smallData := []byte("small staged file\n")
	exactData := bytes.Repeat([]byte("E"), 4096)
	largePrefix := bytes.Repeat([]byte("L"), 4096)
	largeData := append(append([]byte{}, largePrefix...), bytes.Repeat([]byte("Z"), 6<<20)...)

	if err := os.WriteFile(filepath.Join(repo, "small.txt"), smallData, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "exact.txt"), exactData, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "large.txt"), largeData, 0644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "small.txt", "exact.txt", "large.txt")

	szSmall, err := StagedFileSize(repo, "small.txt")
	if err != nil || szSmall != int64(len(smallData)) {
		t.Fatalf("StagedFileSize(small.txt) = (%d, %v), want (%d, nil)", szSmall, err, len(smallData))
	}
	sampleSmall, err := StagedFileSample(repo, "small.txt", 4096)
	if err != nil || !bytes.Equal(sampleSmall, smallData) {
		t.Fatalf("StagedFileSample(small.txt) mismatch: err=%v len=%d", err, len(sampleSmall))
	}

	szExact, err := StagedFileSize(repo, "exact.txt")
	if err != nil || szExact != 4096 {
		t.Fatalf("StagedFileSize(exact.txt) = (%d, %v), want (4096, nil)", szExact, err)
	}
	sampleExact, err := StagedFileSample(repo, "exact.txt", 4096)
	if err != nil || !bytes.Equal(sampleExact, exactData) {
		t.Fatalf("StagedFileSample(exact.txt) mismatch: err=%v len=%d", err, len(sampleExact))
	}

	szLarge, err := StagedFileSize(repo, "large.txt")
	if err != nil || szLarge != int64(len(largeData)) {
		t.Fatalf("StagedFileSize(large.txt) = (%d, %v), want (%d, nil)", szLarge, err, len(largeData))
	}
	sampleLarge, err := StagedFileSample(repo, "large.txt", 4096)
	if err != nil {
		t.Fatalf("StagedFileSample(large.txt) returned error: %v", err)
	}
	if len(sampleLarge) != 4096 || !bytes.Equal(sampleLarge, largePrefix) {
		t.Fatalf("StagedFileSample(large.txt) returned %d bytes; prefix match=%v", len(sampleLarge), bytes.Equal(sampleLarge, largePrefix))
	}

	if _, err := StagedFileSize(repo, "missing.txt"); err == nil {
		t.Error("expected error from StagedFileSize for missing path")
	}
	if _, err := StagedFileSample(repo, "missing.txt", 4096); err == nil {
		t.Error("expected error from StagedFileSample for missing path")
	}
}

func TestStagedColonPrefixedFilenameAndIndexLimit(t *testing.T) {
	repo := initTestRepo(t)

	if runtime.GOOS != "windows" {
		content := []byte("colon-prefixed staged secret content\n")
		for _, name := range []string{"0:secret.txt", "1:secret.txt", "2:secret.txt", "3:secret.txt"} {
			if err := os.WriteFile(filepath.Join(repo, name), content, 0644); err != nil {
				t.Fatal(err)
			}
			runGit(t, repo, "add", "--", name)

			sz, err := StagedFileSize(repo, name)
			if err != nil || sz != int64(len(content)) {
				t.Fatalf("StagedFileSize(%q) = (%d, %v), want (%d, nil)", name, sz, err, len(content))
			}
			sample, err := StagedFileSample(repo, name, 16)
			if err != nil || !bytes.Equal(sample, content[:16]) {
				t.Fatalf("StagedFileSample(%q) = (%q, %v)", name, string(sample), err)
			}
			got, err := StagedFileContent(repo, name)
			if err != nil || !bytes.Equal(got, content) {
				t.Fatalf("StagedFileContent(%q) = (%q, %v)", name, string(got), err)
			}
			idxData, exists, err := IndexFileContent(repo, name)
			if err != nil || !exists || !bytes.Equal(idxData, content) {
				t.Fatalf("IndexFileContent(%q) = (len=%d, exists=%v, err=%v)", name, len(idxData), exists, err)
			}
		}
	}

	// Oversized index entry must be rejected by IndexFileContent before buffering content.
	huge := bytes.Repeat([]byte("a"), maxIndexFileSizeBytes+1024)
	if err := os.WriteFile(filepath.Join(repo, ".envguardignore"), huge, 0644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", ".envguardignore")
	if _, _, err := IndexFileContent(repo, ".envguardignore"); err == nil {
		t.Fatalf("expected IndexFileContent to reject >5MB staged file")
	}
}

func TestHistoryBlobsNULDelimitedSpecialPaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows NTFS does not permit tab characters in filenames")
	}
	repo := initTestRepo(t)

	tabDir := filepath.Join(repo, "svc\t1")
	if err := os.MkdirAll(tabDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tabDir, ".env"), []byte("A=1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tabDir, "docker-compose.yml"), []byte("services: {}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "commit tabbed paths")

	blobs, err := HistoryBlobs(repo, 0)
	if err != nil {
		t.Fatalf("HistoryBlobs failed: %v", err)
	}
	seen := make(map[string]bool)
	for _, b := range blobs {
		for _, p := range b.Paths {
			seen[p.Path] = true
		}
	}
	for _, want := range []string{"svc\t1/.env", "svc\t1/docker-compose.yml"} {
		if !seen[want] {
			t.Fatalf("expected unquoted history path %q in %v", want, seen)
		}
	}
}

func TestTrackedFilesAndIgnoredFilesNoIndex(t *testing.T) {
	repo := initTestRepo(t)
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte(".env\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte("SECRET=1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", ".gitignore")
	runGit(t, repo, "add", "-f", ".env")
	runGit(t, repo, "commit", "-m", "force track .env")

	ignored, err := IgnoredFiles(repo, []string{".env"})
	if err != nil {
		t.Fatalf("IgnoredFiles failed: %v", err)
	}
	if ignored[".env"] {
		t.Fatalf("expected IgnoredFiles to report false for tracked .env")
	}

	ignoredNoIndex, err := IgnoredFilesNoIndex(repo, []string{".env"})
	if err != nil {
		t.Fatalf("IgnoredFilesNoIndex failed: %v", err)
	}
	if !ignoredNoIndex[".env"] {
		t.Fatalf("expected IgnoredFilesNoIndex to report true for .env listed in .gitignore")
	}

	tracked, err := TrackedFiles(repo, []string{".env", "missing.env"})
	if err != nil {
		t.Fatalf("TrackedFiles failed: %v", err)
	}
	if !tracked[".env"] || tracked["missing.env"] {
		t.Fatalf("unexpected TrackedFiles result: %v", tracked)
	}
}

func TestGlobalHooksPathSystemLevel(t *testing.T) {
	repo := initTestRepo(t)
	sysConfigDir := t.TempDir()
	sysConfigFile := filepath.Join(sysConfigDir, "gitconfig")
	if err := os.WriteFile(sysConfigFile, []byte("[core]\n\thooksPath = /etc/git-hooks\n"), 0644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("GIT_CONFIG_SYSTEM", sysConfigFile)
	t.Setenv("GIT_CONFIG_GLOBAL", filepath.Join(t.TempDir(), "nonexistent"))

	p, ok := GlobalHooksPath(repo)
	if !ok || p != "/etc/git-hooks" {
		t.Fatalf("expected GlobalHooksPath to find system hooks /etc/git-hooks, got %q, ok=%v", p, ok)
	}

	// When local core.hooksPath is set, it overrides system
	runGit(t, repo, "config", "--local", "core.hooksPath", ".git/hooks")
	if _, ok := GlobalHooksPath(repo); ok {
		t.Fatalf("expected GlobalHooksPath to return false when local hooksPath is set")
	}

	// When system config file is missing, it should cleanly return false without error
	t.Setenv("GIT_CONFIG_SYSTEM", filepath.Join(t.TempDir(), "missing-system-config"))
	repo2 := initTestRepo(t)
	if p, ok := GlobalHooksPath(repo2); ok {
		t.Fatalf("expected ok=false for missing system config, got %q", p)
	}
}
