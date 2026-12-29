package scanner

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"
)

func encodeUTF16LEBatch2(s string, withBOM bool) []byte {
	u16 := utf16.Encode([]rune(s))
	var buf bytes.Buffer
	if withBOM {
		buf.Write([]byte{0xFF, 0xFE})
	}
	for _, v := range u16 {
		_ = binary.Write(&buf, binary.LittleEndian, v)
	}
	return buf.Bytes()
}

func TestV170Batch2StagedBatchedOversizedPolyglotAndEdgeCases(t *testing.T) {
	repo := initScannerRepo(t)
	aws := testAWSKey()
	pngHeader := []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}

	write := func(rel string, data []byte) {
		t.Helper()
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0644); err != nil {
			t.Fatal(err)
		}
	}

	// 1. Oversized (>5 MiB) plain text -> SCAN-FILE-TOO-LARGE.
	write("huge.txt", bytes.Repeat([]byte("A"), maxFileSizeBytes+1024))

	// 2. Oversized (>5 MiB) clean PNG -> skipped cleanly.
	cleanPNG := append(append([]byte{}, pngHeader...), bytes.Repeat([]byte{0x00, 0x01, 0x02, 0xFF}, (maxFileSizeBytes+1024)/4)...)
	write("clean.png", cleanPNG)

	// 3. Oversized (>5 MiB) polyglot shared by BOTH a .png path and a .js path
	// (same blob SHA): .png skipped, .js must emit SCAN-FILE-TOO-LARGE.
	polyglot := append(append([]byte{}, pngHeader...), bytes.Repeat([]byte("X"), maxFileSizeBytes+1024)...)
	write("shared_poly.png", polyglot)
	write("shared_poly.js", polyglot)

	// 4. Staged NUL-split secret.
	write("nul_split.js", []byte("const k = \""+aws[:4]+"\x00"+aws[4:]+"\";\n"))

	// 5. Staged UTF-16LE (BOM and BOM-less) secrets.
	write("utf16_bom.txt", encodeUTF16LEBatch2("SECRET="+aws+"\n", true))
	write("utf16_nobom.txt", encodeUTF16LEBatch2("TOKEN="+aws+"\n", false))

	// 6. Staged .envguardignore: ignores ignored.go, must NOT ignore .env via wildcard.
	write(".envguardignore", []byte("ignored.go\n*.env\n"))
	write("ignored.go", []byte("package main\nvar x = \""+aws+"\"\n"))

	// 7. Empty 0-byte .env (must still emit HYGIENE-STAGED-ENV-FILE).
	write("empty/.env", nil)

	// 8. Non-empty .env with DEBUG=true and space/tab path.
	write("dir with space/prod.env", []byte("DEBUG=true\n"))

	runGitScanner(t, repo, "add", ".")

	var warnBuf bytes.Buffer
	findings, err := ScanStagedWithOptions(repo, ScanOptions{
		WarnWriter: &warnBuf,
		Workers:    4,
	})
	if err != nil {
		t.Fatalf("ScanStagedWithOptions failed: %v", err)
	}

	hasFileRule := func(file, rule string) bool {
		for _, f := range findings {
			if filepath.ToSlash(f.File) == file && f.RuleID == rule {
				return true
			}
		}
		return false
	}

	if !hasFileRule("huge.txt", "SCAN-FILE-TOO-LARGE") {
		t.Errorf("expected SCAN-FILE-TOO-LARGE for huge.txt, got %+v", findings)
	}
	if hasFileRule("clean.png", "SCAN-FILE-TOO-LARGE") {
		t.Errorf("expected clean.png to be skipped, got %+v", findings)
	}
	if hasFileRule("shared_poly.png", "SCAN-FILE-TOO-LARGE") {
		t.Errorf("expected shared_poly.png to be skipped, got %+v", findings)
	}
	if !hasFileRule("shared_poly.js", "SCAN-FILE-TOO-LARGE") {
		t.Errorf("expected SCAN-FILE-TOO-LARGE for shared_poly.js sharing blob SHA with .png, got %+v", findings)
	}
	if !hasFileRule("nul_split.js", "AWS-ACCESS-KEY") {
		t.Errorf("expected AWS-ACCESS-KEY for NUL-split staged secret, got %+v", findings)
	}
	if !hasFileRule("utf16_bom.txt", "AWS-ACCESS-KEY") {
		t.Errorf("expected AWS-ACCESS-KEY for UTF-16 BOM staged file, got %+v", findings)
	}
	if !hasFileRule("utf16_nobom.txt", "AWS-ACCESS-KEY") {
		t.Errorf("expected AWS-ACCESS-KEY for BOM-less UTF-16 staged file, got %+v", findings)
	}
	if hasFileRule("ignored.go", "AWS-ACCESS-KEY") {
		t.Errorf("expected ignored.go to be skipped by staged .envguardignore, got %+v", findings)
	}
	if !hasFileRule("empty/.env", "HYGIENE-STAGED-ENV-FILE") {
		t.Errorf("expected HYGIENE-STAGED-ENV-FILE for 0-byte empty/.env, got %+v", findings)
	}
	if !hasFileRule("dir with space/prod.env", "HYGIENE-STAGED-ENV-FILE") {
		t.Errorf("expected HYGIENE-STAGED-ENV-FILE for wildcard-protected prod.env, got %+v", findings)
	}
	if !hasFileRule("dir with space/prod.env", "HYGIENE-DEBUG-ENABLED") {
		t.Errorf("expected HYGIENE-DEBUG-ENABLED for dir with space/prod.env, got %+v", findings)
	}
	if !strings.Contains(warnBuf.String(), "huge.txt") || !strings.Contains(warnBuf.String(), "shared_poly.js") {
		t.Errorf("expected oversized warnings in WarnWriter, got %q", warnBuf.String())
	}
}

func TestV170Batch2StagedMissingObjectFailsClosedNoDeadlock(t *testing.T) {
	repo := initScannerRepo(t)

	// Stage 1,600 unique files so the SHA list fed to `git cat-file --batch-check`
	// exceeds 64 KiB (~65.6 KiB) and would deadlock if stdin writing weren't concurrent.
	for i := 0; i < 1600; i++ {
		p := filepath.Join(repo, fmt.Sprintf("f_%04d.txt", i))
		if err := os.WriteFile(p, []byte(fmt.Sprintf("unique content %04d\n", i)), 0644); err != nil {
			t.Fatal(err)
		}
	}
	runGitScanner(t, repo, "add", ".")

	// Delete the first staged blob object directly from .git/objects to force a
	// real `missing` response from `git cat-file --batch-check`.
	entries, err := os.ReadDir(filepath.Join(repo, ".git", "objects"))
	if err != nil {
		t.Fatal(err)
	}
	deleted := false
	for _, de := range entries {
		if !de.IsDir() || len(de.Name()) != 2 {
			continue
		}
		sub := filepath.Join(repo, ".git", "objects", de.Name())
		objs, err := os.ReadDir(sub)
		if err != nil || len(objs) == 0 {
			continue
		}
		target := filepath.Join(sub, objs[0].Name())
		_ = os.Chmod(target, 0644)
		if err := os.Remove(target); err == nil {
			deleted = true
			break
		}
	}
	if !deleted {
		t.Fatal("failed to remove a loose git object for missing-object test")
	}

	done := make(chan error, 1)
	go func() {
		_, scanErr := ScanStagedWithOptions(repo, ScanOptions{WarnWriter: io.Discard, Workers: 4})
		done <- scanErr
	}()

	select {
	case scanErr := <-done:
		if scanErr == nil {
			t.Fatal("expected ScanStagedWithOptions to fail closed when a staged blob object is missing")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("ScanStagedWithOptions deadlocked on >64 KiB staged batch with missing object")
	}
}

func TestV170Batch2SinglePassDirWalkEnvFlagsAndGitignoreCache(t *testing.T) {
	dir := t.TempDir()
	aws := testAWSKey()

	write := func(rel string, data []byte) {
		t.Helper()
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0644); err != nil {
			t.Fatal(err)
		}
	}

	// Root .gitignore ignores .env everywhere.
	write(".gitignore", []byte(".env\n"))
	// Root .env is ignored: must NOT trigger HYGIENE-ENV-NOT-IGNORED or HYGIENE-DEBUG-ENABLED,
	// but MUST trigger HYGIENE-ENV-DRIFT.
	write(".env", []byte("DEBUG=true\nROOT_ONLY=1\n"))
	write(".env.example", []byte("DEBUG=false\n"))

	// Subdir negates !.env: unignored! Must trigger HYGIENE-ENV-NOT-IGNORED,
	// HYGIENE-DEBUG-ENABLED (exactly once!), AWS-ACCESS-KEY, and HYGIENE-ENV-DRIFT.
	write("app/.gitignore", []byte("!.env\n"))
	write("app/.env", []byte("DEBUG=true\nAWS_KEY="+aws+"\nAPP_EXTRA=1\n"))
	write("app/.env.example", []byte("DEBUG=false\nAWS_KEY=\n"))

	// Deeper subdir re-ignores .env: must NOT trigger HYGIENE-ENV-NOT-IGNORED or HYGIENE-DEBUG-ENABLED.
	write("app/deep/.gitignore", []byte(".env\n"))
	write("app/deep/.env", []byte("DEBUG=true\n"))

	// Unignored 0-byte .env in negated subdir must still trigger HYGIENE-ENV-NOT-IGNORED.
	write("app/empty/.env", nil)

	// Unignored NUL-padded .env in negated subdir must detect DEBUG and drift in single pass.
	write("app/nul_bytes/.env", []byte("DEBUG\x00=true\nNUL_EXTRA=1\n"))
	write("app/nul_bytes/.env.example", []byte("DEBUG=false\n"))

	var warnBuf bytes.Buffer
	findings, err := ScanDirWithOptions(dir, ScanOptions{WarnWriter: &warnBuf, Workers: 4})
	if err != nil {
		t.Fatalf("ScanDirWithOptions failed: %v", err)
	}

	countRule := func(file, rule, matchSubstr string) int {
		n := 0
		for _, f := range findings {
			if filepath.ToSlash(f.File) == file && f.RuleID == rule && (matchSubstr == "" || strings.Contains(f.Match, matchSubstr)) {
				n++
			}
		}
		return n
	}

	// Root .env (ignored)
	if countRule(".gitignore", "HYGIENE-ENV-NOT-IGNORED", ".env") != 0 {
		// Check exact match == ".env" separately since Match could contain "app/.env".
		for _, f := range findings {
			if f.RuleID == "HYGIENE-ENV-NOT-IGNORED" && f.Match == ".env" {
				t.Errorf("root .env is ignored and must not trigger HYGIENE-ENV-NOT-IGNORED: %+v", f)
			}
		}
	}
	if countRule(".env", "HYGIENE-DEBUG-ENABLED", "") != 0 {
		t.Errorf("ignored root .env must not trigger HYGIENE-DEBUG-ENABLED: %+v", findings)
	}
	if countRule(".env.example", "HYGIENE-ENV-DRIFT", "ROOT_ONLY") != 1 {
		t.Errorf("expected HYGIENE-ENV-DRIFT for root .env.example, got %+v", findings)
	}

	// app/.env (unignored via negation): DEBUG must fire EXACTLY ONCE (not dropped, not duplicated).
	if got := countRule("app/.env", "HYGIENE-DEBUG-ENABLED", ""); got != 1 {
		t.Errorf("expected exactly 1 HYGIENE-DEBUG-ENABLED for app/.env, got %d: %+v", got, findings)
	}
	if got := countRule("app/.env", "AWS-ACCESS-KEY", ""); got != 1 {
		t.Errorf("expected 1 AWS-ACCESS-KEY for app/.env, got %d: %+v", got, findings)
	}
	if got := countRule("app/.env.example", "HYGIENE-ENV-DRIFT", "APP_EXTRA"); got != 1 {
		t.Errorf("expected 1 HYGIENE-ENV-DRIFT for app/.env.example, got %d: %+v", got, findings)
	}

	// app/deep/.env (re-ignored)
	if countRule("app/deep/.env", "HYGIENE-DEBUG-ENABLED", "") != 0 {
		t.Errorf("re-ignored app/deep/.env must not trigger HYGIENE-DEBUG-ENABLED: %+v", findings)
	}

	// app/empty/.env (0-byte unignored)
	foundEmpty := false
	for _, f := range findings {
		if f.RuleID == "HYGIENE-ENV-NOT-IGNORED" && f.Match == "app/empty/.env" {
			foundEmpty = true
		}
	}
	if !foundEmpty {
		t.Errorf("expected HYGIENE-ENV-NOT-IGNORED for 0-byte unignored app/empty/.env, got %+v", findings)
	}

	// app/nul_bytes/.env (NUL-padded unignored)
	if got := countRule("app/nul_bytes/.env", "HYGIENE-DEBUG-ENABLED", ""); got != 1 {
		t.Errorf("expected 1 HYGIENE-DEBUG-ENABLED for NUL-padded app/nul_bytes/.env, got %d: %+v", got, findings)
	}
	if got := countRule("app/nul_bytes/.env.example", "HYGIENE-ENV-DRIFT", "NUL_EXTRA"); got != 1 {
		t.Errorf("expected 1 HYGIENE-ENV-DRIFT for app/nul_bytes/.env.example, got %d: %+v", got, findings)
	}
}

func TestV170Batch2WarnWriterIsolationAndConcurrentSerialization(t *testing.T) {
	// Capture global WarningWriter to verify ScanOptions.WarnWriter never writes to it.
	var globalBuf bytes.Buffer
	oldGlobal := WarningWriter
	WarningWriter = &globalBuf
	t.Cleanup(func() { WarningWriter = oldGlobal })

	makeDir := func(prefix string) string {
		dir := t.TempDir()
		for i := 0; i < 16; i++ {
			// NUL-padded text file triggers a warning per file across parallel workers.
			name := fmt.Sprintf("%s_%02d.txt", prefix, i)
			data := append(bytes.Repeat([]byte{0x00}, 200), []byte("hello world\n")...)
			if err := os.WriteFile(filepath.Join(dir, name), data, 0644); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}

	dirA := makeDir("alpha")
	dirB := makeDir("beta")

	var bufA, bufB bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(2)
	var errA, errB error
	go func() {
		defer wg.Done()
		_, errA = ScanDirWithOptions(dirA, ScanOptions{WarnWriter: &bufA, Workers: 4})
	}()
	go func() {
		defer wg.Done()
		_, errB = ScanDirWithOptions(dirB, ScanOptions{WarnWriter: &bufB, Workers: 4})
	}()
	wg.Wait()

	if errA != nil || errB != nil {
		t.Fatalf("concurrent scans failed: errA=%v errB=%v", errA, errB)
	}
	if globalBuf.Len() != 0 {
		t.Fatalf("expected global WarningWriter to remain untouched when WarnWriter is set, got %q", globalBuf.String())
	}

	validateLines := func(label, prefix, out string) {
		t.Helper()
		lines := strings.Split(strings.TrimSpace(out), "\n")
		if len(lines) != 16 {
			t.Fatalf("%s: expected 16 warning lines, got %d:\n%s", label, len(lines), out)
		}
		for _, line := range lines {
			if !strings.HasPrefix(line, "warning: ") || !strings.Contains(line, prefix) {
				t.Errorf("%s: malformed or cross-talked warning line: %q", label, line)
			}
		}
	}
	validateLines("scanA", "alpha_", bufA.String())
	validateLines("scanB", "beta_", bufB.String())
}

func TestV170Batch2WorkersValidationAndDeterministicParity(t *testing.T) {
	repo := initScannerRepo(t)
	aws := testAWSKey()
	gh := "ghp_" + strings.Repeat("a1B2c3D4e5", 4)
	pngHeader := []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}

	write := func(rel string, data []byte) {
		t.Helper()
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0644); err != nil {
			t.Fatal(err)
		}
	}

	// Reject negative Workers across all three scan modes.
	if _, err := ScanDirWithOptions(repo, ScanOptions{Workers: -1, WarnWriter: io.Discard}); err == nil {
		t.Error("expected ScanDirWithOptions to reject Workers=-1")
	}
	if _, err := ScanStagedWithOptions(repo, ScanOptions{Workers: -1, WarnWriter: io.Discard}); err == nil {
		t.Error("expected ScanStagedWithOptions to reject Workers=-1")
	}
	if _, err := ScanHistoryWithOptions(repo, HistoryOptions{Workers: -1, WarnWriter: io.Discard}); err == nil {
		t.Error("expected ScanHistoryWithOptions to reject Workers=-1")
	}

	// Build a multi-commit repo with rich findings across many files.
	write(".gitignore", []byte("ignored_dir/\n"))
	for i := 0; i < 20; i++ {
		content := fmt.Sprintf("package p%d\nconst aws%d = %q\nconst gh%d = %q\n", i, i, aws, i, gh)
		write(fmt.Sprintf("pkg/m%02d/secret_%02d.go", i%5, i), []byte(content))
	}
	write("docker-compose.yml", []byte("services:\n  web:\n    privileged: true\n    environment:\n      DB_PASSWORD: admin\n"))
	write("services/a/.env", []byte("DEBUG=true\nAPI_TOKEN="+gh+"\nEXTRA_VAR=1\n"))
	write("services/a/.env.example", []byte("DEBUG=false\nAPI_TOKEN=\n"))
	write("nul_bytes.txt", []byte("KEY="+aws[:4]+"\x00"+aws[4:]+"\n"))
	write("big.txt", bytes.Repeat([]byte("T"), maxFileSizeBytes+256))
	write("big.png", append(append([]byte{}, pngHeader...), bytes.Repeat([]byte{0x00, 0x01}, (maxFileSizeBytes+256)/2)...))

	runGitScanner(t, repo, "add", ".")
	runGitScanner(t, repo, "commit", "-m", "commit 1")

	// Commit 2: add another file and duplicate an existing secret file so history has multi-path blobs.
	write("pkg/m00/secret_copy.go", []byte(fmt.Sprintf("package p0\nconst aws0 = %q\nconst gh0 = %q\n", aws, gh)))
	write("services/b/.env", []byte("APP_DEBUG=1\n"))
	runGitScanner(t, repo, "add", ".")
	runGitScanner(t, repo, "commit", "-m", "commit 2")

	// Stage additional changes for --staged parity testing.
	for i := 0; i < 12; i++ {
		write(fmt.Sprintf("staged/s_%02d.go", i), []byte(fmt.Sprintf("package s\nconst k%d = %q\n", i, aws)))
	}
	write("staged/huge.txt", bytes.Repeat([]byte("S"), maxFileSizeBytes+128))
	write("staged/clean.png", append(append([]byte{}, pngHeader...), bytes.Repeat([]byte{0x00, 0x02}, (maxFileSizeBytes+128)/2)...))
	write("staged/.env", []byte("DEBUG=true\n"))
	runGitScanner(t, repo, "add", "staged")

	assertEqualFindings := func(mode string, a, b []Finding) {
		t.Helper()
		if !reflect.DeepEqual(a, b) {
			t.Fatalf("%s: findings differ between worker counts:\nlen(a)=%d len(b)=%d\na=%+v\nb=%+v", mode, len(a), len(b), a, b)
		}
		if !reflect.DeepEqual(BuildBaseline(a), BuildBaseline(b)) {
			t.Fatalf("%s: baselines differ between worker counts", mode)
		}
		for i := range a {
			if FindingFingerprint(a[i]) != FindingFingerprint(b[i]) {
				t.Fatalf("%s: fingerprint mismatch at index %d", mode, i)
			}
		}
	}

	// Dir mode parity: Workers=1 vs Workers=4 vs Workers=0 (auto) vs Workers=100 (clamped)
	dir1, err := ScanDirWithOptions(repo, ScanOptions{Workers: 1, WarnWriter: io.Discard})
	if err != nil {
		t.Fatalf("ScanDir(Workers=1) failed: %v", err)
	}
	if len(dir1) < 40 {
		t.Fatalf("expected rich findings in dir mode, got %d", len(dir1))
	}
	for _, w := range []int{0, 4, 100} {
		got, err := ScanDirWithOptions(repo, ScanOptions{Workers: w, WarnWriter: io.Discard})
		if err != nil {
			t.Fatalf("ScanDir(Workers=%d) failed: %v", w, err)
		}
		assertEqualFindings(fmt.Sprintf("dir(Workers=%d)", w), dir1, got)
	}

	// Staged mode parity: Workers=1 vs Workers=4 vs Workers=0
	staged1, err := ScanStagedWithOptions(repo, ScanOptions{Workers: 1, WarnWriter: io.Discard})
	if err != nil {
		t.Fatalf("ScanStaged(Workers=1) failed: %v", err)
	}
	if len(staged1) < 14 {
		t.Fatalf("expected rich findings in staged mode, got %d", len(staged1))
	}
	for _, w := range []int{0, 4, 100} {
		got, err := ScanStagedWithOptions(repo, ScanOptions{Workers: w, WarnWriter: io.Discard})
		if err != nil {
			t.Fatalf("ScanStaged(Workers=%d) failed: %v", w, err)
		}
		assertEqualFindings(fmt.Sprintf("staged(Workers=%d)", w), staged1, got)
	}

	// History mode parity: Workers=1 vs Workers=4 vs Workers=0
	hist1, err := ScanHistoryWithOptions(repo, HistoryOptions{Workers: 1, WarnWriter: io.Discard})
	if err != nil {
		t.Fatalf("ScanHistory(Workers=1) failed: %v", err)
	}
	if len(hist1) < 40 {
		t.Fatalf("expected rich findings in history mode, got %d", len(hist1))
	}
	for _, w := range []int{0, 4, 100} {
		got, err := ScanHistoryWithOptions(repo, HistoryOptions{Workers: w, WarnWriter: io.Discard})
		if err != nil {
			t.Fatalf("ScanHistory(Workers=%d) failed: %v", w, err)
		}
		assertEqualFindings(fmt.Sprintf("history(Workers=%d)", w), hist1, got)
	}
}
