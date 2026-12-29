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

func TestV170Batch2CheckObjectsBatchNoDeadlockOver64KiB(t *testing.T) {
	repo := initTestRepo(t)

	if err := os.WriteFile(filepath.Join(repo, "ok.txt"), []byte("hello batch world\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "ok.txt")
	runGit(t, repo, "commit", "-m", "initial")

	entries, err := StagedEntries(repo)
	if err != nil {
		t.Fatalf("StagedEntries failed: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected 0 staged entries after commit, got %d", len(entries))
	}

	if err := os.WriteFile(filepath.Join(repo, "ok.txt"), []byte("staged change\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "ok.txt")

	entries, err = StagedEntries(repo)
	if err != nil || len(entries) != 1 {
		t.Fatalf("StagedEntries = (%v, %v), want 1 entry", entries, err)
	}
	validSHA := entries[0].BlobSHA

	t.Run("missing object followed by >160 KiB of valid SHAs completes promptly with error", func(t *testing.T) {
		specs := make([]string, 0, 4001)
		specs = append(specs, "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
		for i := 0; i < 4000; i++ {
			specs = append(specs, validSHA)
		}

		type res struct {
			infos []BatchObjectInfo
			err   error
		}
		done := make(chan res, 1)
		go func() {
			infos, err := CheckObjectsBatch(repo, specs)
			done <- res{infos: infos, err: err}
		}()

		select {
		case r := <-done:
			if r.err == nil {
				t.Fatal("expected error for missing object in CheckObjectsBatch, got nil")
			}
			if len(r.infos) != len(specs) || !r.infos[0].Missing {
				t.Fatalf("expected index 0 marked Missing, got len=%d first=%+v", len(r.infos), r.infos[0])
			}
			if r.infos[1].Type != "blob" || r.infos[1].Size != int64(len("staged change\n")) {
				t.Fatalf("expected valid metadata for index 1, got %+v", r.infos[1])
			}
		case <-time.After(5 * time.Second):
			t.Fatal("CheckObjectsBatch deadlocked on >64 KiB specs with missing object")
		}
	})

	t.Run("multi-word invalid spec with >160 KiB queued staged paths completes promptly with error", func(t *testing.T) {
		specs := make([]string, 0, 4001)
		specs = append(specs, ":0:nonexistent path with spaces.txt")
		for i := 0; i < 4000; i++ {
			specs = append(specs, ":0:ok.txt")
		}

		done := make(chan error, 1)
		go func() {
			_, err := CheckObjectsBatch(repo, specs)
			done <- err
		}()

		select {
		case err := <-done:
			if err == nil {
				t.Fatal("expected error for missing staged path spec, got nil")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("CheckObjectsBatch deadlocked on >64 KiB staged path specs")
		}
	})
}

func TestV170Batch2CheckObjectsBatchValidSpacesAndValidation(t *testing.T) {
	repo := initTestRepo(t)

	spacedDir := filepath.Join(repo, "dir with space")
	if err := os.MkdirAll(spacedDir, 0755); err != nil {
		t.Fatal(err)
	}
	payload := []byte("spaced file content\n")
	if err := os.WriteFile(filepath.Join(spacedDir, "file name.txt"), payload, 0644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", ".")

	infos, err := CheckObjectsBatch(repo, []string{":0:dir with space/file name.txt"})
	if err != nil {
		t.Fatalf("CheckObjectsBatch failed for spaced path: %v", err)
	}
	if len(infos) != 1 || infos[0].Type != "blob" || infos[0].Size != int64(len(payload)) || infos[0].Missing {
		t.Fatalf("unexpected BatchObjectInfo: %+v", infos)
	}

	// Reject specs with control characters (newline / CR / NUL).
	for _, bad := range []string{"", "abc\ndef", "abc\rdef", "abc\x00def"} {
		if _, err := CheckObjectsBatch(repo, []string{bad}); err == nil {
			t.Errorf("expected CheckObjectsBatch to reject invalid spec %q", bad)
		}
		if err := ReadBlobsBatch(repo, []string{bad}, func(sha string, size int64, r io.Reader) error { return nil }); err == nil {
			t.Errorf("expected ReadBlobsBatch to reject invalid spec %q", bad)
		}
	}
}

func TestV170Batch2ReadBlobsBatchRejectsNonBlobObject(t *testing.T) {
	repo := initTestRepo(t)

	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("hello\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repo, "add", "a.txt")
	runGit(t, repo, "commit", "-m", "commit for HEAD check")

	cmd := gitCommand(repo, "rev-parse", "HEAD")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("rev-parse HEAD failed: %v", err)
	}
	commitSHA := strings.TrimSpace(string(out))

	// CheckObjectsBatch reports type "commit" accurately.
	infos, err := CheckObjectsBatch(repo, []string{commitSHA})
	if err != nil {
		t.Fatalf("CheckObjectsBatch(HEAD) failed: %v", err)
	}
	if len(infos) != 1 || infos[0].Type != "commit" {
		t.Fatalf("expected type commit, got %+v", infos)
	}

	// ReadBlobsBatch must fail closed when handed a non-blob SHA.
	err = ReadBlobsBatch(repo, []string{commitSHA}, func(sha string, size int64, r io.Reader) error {
		_, _ = io.Copy(io.Discard, r)
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "unexpected git object type") {
		t.Fatalf("expected ReadBlobsBatch to reject non-blob object, got: %v", err)
	}
}

func TestV170Batch2StagedEntriesFullSHAsAndSpecialPaths(t *testing.T) {
	repo := initTestRepo(t)

	specials := map[string][]byte{
		"dir with space/regular.txt": []byte("alpha\n"),
		"empty.txt":                  {},
	}
	if runtime.GOOS != "windows" {
		specials["dir with space/0:colon.txt"] = []byte("beta\n")
		specials["svc\t1/.env"] = []byte("DEBUG=true\n")
	} else {
		specials["sub dir/.env"] = []byte("DEBUG=true\n")
	}
	for rel, data := range specials {
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	runGit(t, repo, "add", ".")
	// Also stage a submodule entry (mode 160000) which must be skipped.
	runGit(t, repo, "update-index", "--add", "--cacheinfo", "160000,1111111111111111111111111111111111111111,submod")

	entries, err := StagedEntries(repo)
	if err != nil {
		t.Fatalf("StagedEntries failed: %v", err)
	}
	if len(entries) != len(specials) {
		t.Fatalf("expected %d staged entries, got %d: %+v", len(specials), len(entries), entries)
	}

	shas := make([]string, 0, len(entries))
	bySHA := make(map[string]string, len(entries))
	for _, e := range entries {
		if len(e.BlobSHA) < 40 {
			t.Errorf("expected full non-abbreviated blob SHA for %q, got %q", e.Path, e.BlobSHA)
		}
		if _, ok := specials[e.Path]; !ok {
			t.Errorf("unexpected staged entry %q", e.Path)
		}
		shas = append(shas, e.BlobSHA)
		bySHA[e.BlobSHA] = e.Path
	}

	got := make(map[string][]byte)
	err = ReadBlobsBatch(repo, shas, func(sha string, size int64, r io.Reader) error {
		b, rErr := io.ReadAll(r)
		if rErr != nil {
			return rErr
		}
		got[bySHA[sha]] = b
		return nil
	})
	if err != nil {
		t.Fatalf("ReadBlobsBatch failed: %v", err)
	}
	for rel, want := range specials {
		if !bytes.Equal(got[rel], want) {
			t.Errorf("content mismatch for %q: got %q want %q", rel, got[rel], want)
		}
	}
}
