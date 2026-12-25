package scanner

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

func testAWSKey() string {
	return "AKIA" + "1234567890ABCDEF"
}

func runGitScanner(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func initScannerRepo(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	runGitScanner(t, dir, "init")
	runGitScanner(t, dir, "config", "user.name", "Test User")
	runGitScanner(t, dir, "config", "user.email", "test@example.com")
	return dir
}

func hasRule(findings []Finding, ruleID string) bool {
	for _, f := range findings {
		if f.RuleID == ruleID {
			return true
		}
	}
	return false
}

func encodeUTF16Test(s string, order binary.ByteOrder, withBOM bool) []byte {
	u16 := utf16.Encode([]rune(s))
	var buf bytes.Buffer
	if withBOM {
		if order == binary.LittleEndian {
			buf.Write([]byte{0xFF, 0xFE})
		} else {
			buf.Write([]byte{0xFE, 0xFF})
		}
	}
	for _, v := range u16 {
		var b [2]byte
		order.PutUint16(b[:], v)
		buf.Write(b[:])
	}
	return buf.Bytes()
}

func TestScanDirRootNamedBuildNotSkipped(t *testing.T) {
	buildRoot := filepath.Join(t.TempDir(), "build")
	vendorSub := filepath.Join(buildRoot, "vendor")
	if err := os.MkdirAll(vendorSub, 0755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(buildRoot, "app.go"), []byte("k := \""+testAWSKey()+"\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vendorSub, "lib.go"), []byte("k := \""+testAWSKey()+"\"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	findings, err := ScanDir(buildRoot)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}
	if len(findings) != 1 || findings[0].File != "app.go" {
		t.Fatalf("expected exactly 1 finding in app.go (and vendor skipped), got %+v", findings)
	}
}

func TestLongLinePreservesFindingsAndReturnsError(t *testing.T) {
	content := "AWS_KEY=" + testAWSKey() + "\n" + strings.Repeat("a", 600*1024) + "\n"

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "long.txt"), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	findings, err := ScanDir(dir)
	if err == nil {
		t.Fatal("ScanDir: expected error for line exceeding 512KB")
	}
	if !hasRule(findings, "AWS-ACCESS-KEY") {
		t.Fatalf("ScanDir: expected earlier findings to be preserved, got %+v", findings)
	}

	repo := initScannerRepo(t)
	if err := os.WriteFile(filepath.Join(repo, "long.txt"), []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, repo, "add", "long.txt")

	stagedFindings, err := ScanStaged(repo)
	if err == nil {
		t.Fatal("ScanStaged: expected error for line exceeding 512KB")
	}
	if !hasRule(stagedFindings, "AWS-ACCESS-KEY") {
		t.Fatalf("ScanStaged: expected earlier findings to be preserved, got %+v", stagedFindings)
	}
}

func TestOversizedFileEmitsWarning(t *testing.T) {
	var warnBuf bytes.Buffer
	oldWriter := WarningWriter
	WarningWriter = &warnBuf
	t.Cleanup(func() { WarningWriter = oldWriter })

	bigData := bytes.Repeat([]byte("a"), maxFileSizeBytes+1024)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "huge.txt"), bigData, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ScanDir(dir); err != nil {
		t.Fatalf("ScanDir returned unexpected error: %v", err)
	}
	if !strings.Contains(warnBuf.String(), "huge.txt") {
		t.Fatalf("expected warning for huge.txt in ScanDir, got %q", warnBuf.String())
	}

	warnBuf.Reset()
	repo := initScannerRepo(t)
	if err := os.WriteFile(filepath.Join(repo, "huge_staged.txt"), bigData, 0644); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, repo, "add", "huge_staged.txt")

	if _, err := ScanStaged(repo); err != nil {
		t.Fatalf("ScanStaged returned unexpected error: %v", err)
	}
	if !strings.Contains(warnBuf.String(), "huge_staged.txt") {
		t.Fatalf("expected warning for huge_staged.txt in ScanStaged, got %q", warnBuf.String())
	}
}

func TestUTF16FilesDetectedAndBinarySkipped(t *testing.T) {
	dir := t.TempDir()
	secretLine := "AWS_KEY=" + testAWSKey() + "\n"

	files := map[string][]byte{
		"le_bom.txt":   encodeUTF16Test(secretLine, binary.LittleEndian, true),
		"be_bom.txt":   encodeUTF16Test(secretLine, binary.BigEndian, true),
		"le_nobom.txt": encodeUTF16Test(secretLine, binary.LittleEndian, false),
		"real.bin":     append([]byte{0x89, 'P', 'N', 'G', 0x00, 0x00, 0x01, 0x02}, []byte(secretLine)...),
	}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}

	findings, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}

	foundFiles := map[string]bool{}
	for _, f := range findings {
		if f.RuleID == "AWS-ACCESS-KEY" {
			foundFiles[f.File] = true
		}
	}

	for _, expected := range []string{"le_bom.txt", "be_bom.txt", "le_nobom.txt"} {
		if !foundFiles[expected] {
			t.Errorf("expected secret to be detected in UTF-16 file %s", expected)
		}
	}
	if foundFiles["real.bin"] {
		t.Errorf("expected binary file real.bin to be skipped")
	}
}

func TestBroadIgnorePatternDoesNotHideSensitiveEnv(t *testing.T) {
	dir := t.TempDir()
	ignoreContent := "*\n.*\nconfig/\n.env.local\n"
	if err := os.WriteFile(filepath.Join(dir, ".envguardignore"), []byte(ignoreContent), 0644); err != nil {
		t.Fatal(err)
	}

	m := LoadIgnoreMatcher(dir)
	if m.Match(".env") {
		t.Error("broad patterns must not ignore .env")
	}
	if m.Match(".env.production") {
		t.Error("broad patterns must not ignore .env.production")
	}
	if m.Match("config/.env") {
		t.Error("directory ignore pattern must not hide config/.env")
	}
	if !m.Match(".env.local") {
		t.Error("explicit literal .env.local should be ignored")
	}
	if !m.Match("notes.txt") {
		t.Error("normal file notes.txt should still match *")
	}
}

func TestScanDirPropagatesReadError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping permission test when running as root")
	}
	dir := t.TempDir()
	locked := filepath.Join(dir, "locked.txt")
	if err := os.WriteFile(locked, []byte("hello\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0644) })

	if _, err := ScanDir(dir); err == nil {
		t.Fatal("expected ScanDir to return an error on unreadable file")
	}
}

func TestScanStagedRunsHygieneAndSkipsSubmodule(t *testing.T) {
	repo := initScannerRepo(t)

	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte("DEBUG=true\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package main\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, repo, "add", "main.go")
	runGitScanner(t, repo, "update-index", "--add", "--cacheinfo", "160000,1111111111111111111111111111111111111111,submod")

	findings, err := ScanStaged(repo)
	if err != nil {
		t.Fatalf("ScanStaged returned unexpected error: %v", err)
	}
	if !hasRule(findings, "HYGIENE-ENV-NOT-IGNORED") {
		t.Errorf("expected HYGIENE-ENV-NOT-IGNORED from ScanStaged, got %+v", findings)
	}
	if !hasRule(findings, "HYGIENE-DEBUG-ENABLED") {
		t.Errorf("expected HYGIENE-DEBUG-ENABLED from ScanStaged, got %+v", findings)
	}
}

func TestScanStagedDetectsTypechangeSecret(t *testing.T) {
	repo := initScannerRepo(t)

	target := filepath.Join(repo, "config.txt")
	if err := os.Symlink("/dev/null", target); err != nil {
		t.Skipf("symlinks not supported in this environment: %v", err)
	}
	runGitScanner(t, repo, "add", "config.txt")
	runGitScanner(t, repo, "commit", "-m", "commit symlink")

	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("KEY="+testAWSKey()+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, repo, "add", "config.txt")

	findings, err := ScanStaged(repo)
	if err != nil {
		t.Fatalf("ScanStaged failed: %v", err)
	}
	if !hasRule(findings, "AWS-ACCESS-KEY") {
		t.Fatalf("expected secret inside typechanged file to be detected, got %+v", findings)
	}
}
