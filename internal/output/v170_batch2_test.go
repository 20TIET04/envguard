package output

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/20TIET04/envguard/internal/scanner"
)

func runGitOutputTest(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func TestV170Batch2DeterministicSARIFAndJSONAcrossWorkerCounts(t *testing.T) {
	repo := t.TempDir()
	runGitOutputTest(t, repo, "init")
	runGitOutputTest(t, repo, "config", "user.email", "test@example.com")
	runGitOutputTest(t, repo, "config", "user.name", "Test User")

	aws := "AKIA" + "IOSFODNN7EXAMPLE"
	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}

	for i := 0; i < 15; i++ {
		write(fmt.Sprintf("src/pkg%d/file_%02d.go", i%4, i), fmt.Sprintf("package p\nconst k%d = %q\n", i, aws))
	}
	write("docker-compose.yml", "services:\n  api:\n    privileged: true\n")
	write(".env", "DEBUG=true\nEXTRA=1\n")
	write(".env.example", "DEBUG=false\n")
	runGitOutputTest(t, repo, "add", ".")
	runGitOutputTest(t, repo, "commit", "-m", "initial")

	for i := 0; i < 10; i++ {
		write(fmt.Sprintf("staged/f_%02d.js", i), fmt.Sprintf("const k = %q;\n", aws))
	}
	write("staged/.env", "DEBUG=true\n")
	runGitOutputTest(t, repo, "add", "staged")

	renderBoth := func(findings []scanner.Finding) (sarifStr, jsonStr string) {
		t.Helper()
		var sBuf, jBuf bytes.Buffer
		if err := WriteSARIF(&sBuf, findings, "1.6.7"); err != nil {
			t.Fatalf("WriteSARIF failed: %v", err)
		}
		if err := WriteJSON(&jBuf, findings); err != nil {
			t.Fatalf("WriteJSON failed: %v", err)
		}
		return sBuf.String(), jBuf.String()
	}

	checkMode := func(name string, run func(workers int) ([]scanner.Finding, error)) {
		t.Helper()
		f1, err := run(1)
		if err != nil {
			t.Fatalf("%s (workers=1) failed: %v", name, err)
		}
		sarif1, json1 := renderBoth(f1)

		for _, w := range []int{0, 4} {
			fw, err := run(w)
			if err != nil {
				t.Fatalf("%s (workers=%d) failed: %v", name, w, err)
			}
			sarifW, jsonW := renderBoth(fw)
			if sarif1 != sarifW {
				t.Fatalf("%s: SARIF output differs between Workers=1 and Workers=%d", name, w)
			}
			if json1 != jsonW {
				t.Fatalf("%s: JSON output differs between Workers=1 and Workers=%d", name, w)
			}
		}
	}

	checkMode("dir", func(w int) ([]scanner.Finding, error) {
		return scanner.ScanDirWithOptions(repo, scanner.ScanOptions{Workers: w, WarnWriter: io.Discard})
	})
	checkMode("staged", func(w int) ([]scanner.Finding, error) {
		return scanner.ScanStagedWithOptions(repo, scanner.ScanOptions{Workers: w, WarnWriter: io.Discard})
	})
	checkMode("history", func(w int) ([]scanner.Finding, error) {
		return scanner.ScanHistoryWithOptions(repo, scanner.HistoryOptions{Workers: w, WarnWriter: io.Discard})
	})
}
