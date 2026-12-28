package gitutil

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestV166EG04ReadBlobsBatchNoDeadlockOnEarlyError(t *testing.T) {
	repo := initTestRepo(t)

	// Create a ~32 KiB blob so queued blobs easily exceed OS stdout pipe buffers.
	payload := bytes.Repeat([]byte("A"), 32*1024)
	blobPath := filepath.Join(repo, "payload.txt")
	if err := os.WriteFile(blobPath, payload, 0644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "payload.txt")
	runGit(t, repo, "commit", "-m", "add payload")

	blobs, err := HistoryBlobs(repo, 0)
	if err != nil || len(blobs) == 0 {
		t.Fatalf("HistoryBlobs failed: blobs=%d err=%v", len(blobs), err)
	}
	validSHA := blobs[0].BlobSHA

	// Queue a multi-word invalid ref ("bad ref" -> "bad ref missing" -> header error)
	// followed by 4,000 valid SHAs (>160 KiB stdin, >128 MiB stdout) to trigger
	// bidirectional pipe deadlock if early reader exit does not close/kill pipes.
	shas := make([]string, 0, 4001)
	shas = append(shas, "bad ref")
	for i := 0; i < 4000; i++ {
		shas = append(shas, validSHA)
	}

	done := make(chan error, 1)
	go func() {
		done <- ReadBlobsBatch(repo, shas, func(sha string, size int64, r io.Reader) error {
			return nil
		})
	}()

	select {
	case batchErr := <-done:
		if batchErr == nil {
			t.Fatal("expected ReadBlobsBatch to fail closed on malformed/missing ref, got nil")
		}
	case <-time.After(4 * time.Second):
		t.Fatal("EG-04 reproduced: ReadBlobsBatch deadlocked on early stream error with full pipes")
	}

	// Single missing SHA must also fail closed rather than returning nil (rc=0).
	missingErr := ReadBlobsBatch(repo, []string{"deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"}, func(sha string, size int64, r io.Reader) error {
		return nil
	})
	if missingErr == nil {
		t.Fatal("expected ReadBlobsBatch to fail closed on missing blob SHA, got nil")
	}
}

func TestV166EG19GitCommandsDisableFsmonitorAndTextconv(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell marker script test runs on Unix")
	}

	repo := initTestRepo(t)
	markerDir := t.TempDir()
	fsmonitorMarker := filepath.Join(markerDir, "fsmonitor_executed")
	textconvMarker := filepath.Join(markerDir, "textconv_executed")

	fsmonitorScript := filepath.Join(markerDir, "fsmonitor.sh")
	if err := os.WriteFile(fsmonitorScript, []byte("#!/bin/sh\ntouch '"+fsmonitorMarker+"'\necho ''\n"), 0755); err != nil {
		t.Fatal(err)
	}
	textconvScript := filepath.Join(markerDir, "textconv.sh")
	if err := os.WriteFile(textconvScript, []byte("#!/bin/sh\ntouch '"+textconvMarker+"'\ncat \"$1\"\n"), 0755); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("*.dat diff=customconv\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "sample.dat"), []byte("hello world\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", ".gitattributes", "sample.dat")
	runGit(t, repo, "commit", "-m", "initial commit")

	if err := os.WriteFile(filepath.Join(repo, "sample.dat"), []byte("staged update\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "sample.dat")

	// Configure untrusted local core.fsmonitor and diff.customconv.textconv AFTER staging.
	runGit(t, repo, "config", "--local", "core.fsmonitor", fsmonitorScript)
	runGit(t, repo, "config", "--local", "diff.customconv.textconv", textconvScript)

	_ = IsGitRepo(repo)
	_, _ = RepoRoot(repo)
	_, _ = IgnoredFiles(repo, []string{"sample.dat"})
	_, _ = TrackedFiles(repo, []string{"sample.dat"})
	_, _ = StagedFiles(repo)
	gotContent, err := StagedFileContent(repo, "sample.dat")
	if err != nil {
		t.Fatalf("StagedFileContent failed: %v", err)
	}
	if !strings.Contains(string(gotContent), "staged update") {
		t.Fatalf("unexpected staged content: %q", string(gotContent))
	}
	_, _ = HistoryBlobs(repo, 0)

	if _, err := os.Stat(fsmonitorMarker); err == nil {
		t.Errorf("EG-19 reproduced: git subprocess executed repository core.fsmonitor hook")
	}
	if _, err := os.Stat(textconvMarker); err == nil {
		t.Errorf("EG-19 reproduced: git subprocess executed repository diff textconv helper")
	}
}
