package gitutil

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHistoryBlobsFailsClosedOnPathRecordOverflow(t *testing.T) {
	repo := t.TempDir()
	runGit(t, repo, "init")
	runGit(t, repo, "config", "user.email", "test@example.com")
	runGit(t, repo, "config", "user.name", "Test")

	for i := 0; i < 6; i++ {
		name := fmt.Sprintf("f%d.txt", i)
		if err := os.WriteFile(filepath.Join(repo, name), []byte(fmt.Sprintf("content-%d\n", i)), 0644); err != nil {
			t.Fatal(err)
		}
	}
	runGit(t, repo, "add", ".")
	runGit(t, repo, "commit", "-m", "six files")

	oldCap := maxHistoryPathRecords
	maxHistoryPathRecords = 5
	t.Cleanup(func() { maxHistoryPathRecords = oldCap })

	blobs, err := HistoryBlobs(repo, 0)
	if err == nil {
		t.Fatalf("EG-RT6-08: expected HistoryBlobs to fail closed when path records exceed limit, got %d blobs", len(blobs))
	}
	if !strings.Contains(err.Error(), "exceeds limit") {
		t.Fatalf("EG-RT6-08: expected overflow error message, got %v", err)
	}

	maxHistoryPathRecords = 6
	blobs, err = HistoryBlobs(repo, 0)
	if err != nil {
		t.Fatalf("expected HistoryBlobs to succeed at exact limit, got %v", err)
	}
	if len(blobs) != 6 {
		t.Fatalf("expected 6 blobs at exact limit, got %d", len(blobs))
	}
}
