package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestV170Batch2CLIStagedMissingObjectExitCode2NoDeadlock(t *testing.T) {
	binPath := buildEnvguardTestBinary(t)
	repo := initCmdTestRepo(t)

	// Stage 1,600 unique files so the batched `git cat-file --batch-check` stdin
	// payload exceeds 64 KiB.
	for i := 0; i < 1600; i++ {
		p := filepath.Join(repo, fmt.Sprintf("item_%04d.txt", i))
		if err := os.WriteFile(p, []byte(fmt.Sprintf("payload %04d\n", i)), 0644); err != nil {
			t.Fatal(err)
		}
	}
	runGitCmdTest(t, repo, "add", ".")

	// Remove one loose blob object from .git/objects to force a missing-object error.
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
		t.Fatal("failed to delete a loose blob object")
	}

	type cliResult struct {
		code   int
		stdout string
		stderr string
	}
	done := make(chan cliResult, 1)
	go func() {
		code, stdout, stderr := runCLISplit(t, binPath, repo, nil, "scan", "--staged")
		done <- cliResult{code: code, stdout: stdout, stderr: stderr}
	}()

	select {
	case res := <-done:
		if res.code != ExitCodeError {
			t.Fatalf("expected exit code %d on missing staged blob object, got %d (stdout=%q stderr=%q)", ExitCodeError, res.code, res.stdout, res.stderr)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("envguard scan --staged deadlocked on >64 KiB staged batch with missing object")
	}
}

func TestV170Batch2CLIDeterministicSARIFAndExitCodes(t *testing.T) {
	binPath := buildEnvguardTestBinary(t)
	repo := initCmdTestRepo(t)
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

	for i := 0; i < 12; i++ {
		write(fmt.Sprintf("pkg/m%d/file_%02d.go", i%3, i), fmt.Sprintf("package m\nconst k%d = %q\n", i, aws))
	}
	write(".env", "DEBUG=true\nEXTRA=1\n")
	write(".env.example", "DEBUG=false\n")
	runGitCmdTest(t, repo, "add", ".")
	runGitCmdTest(t, repo, "commit", "-m", "initial")

	for i := 0; i < 8; i++ {
		write(fmt.Sprintf("staged/s_%02d.js", i), fmt.Sprintf("const s = %q;\n", aws))
	}
	runGitCmdTest(t, repo, "add", "staged")

	for _, args := range [][]string{
		{"scan", "--sarif", "."},
		{"scan", "--staged", "--sarif"},
		{"scan", "--history", "--sarif", "."},
	} {
		code1, out1, err1 := runCLISplit(t, binPath, repo, nil, args...)
		code2, out2, err2 := runCLISplit(t, binPath, repo, nil, args...)
		if code1 != ExitCodeFindings || code2 != ExitCodeFindings {
			t.Fatalf("args=%v: expected exit code %d, got (%d, %d) stderr=(%q, %q)", args, ExitCodeFindings, code1, code2, err1, err2)
		}
		if out1 != out2 {
			t.Fatalf("args=%v: SARIF output not deterministic across repeated runs", args)
		}
	}
}
