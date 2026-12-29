package cmd

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestInitRestoresExecutableBitOnManagedHook(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX executable mode bits are not enforced on Windows")
	}
	repo := initCmdTestRepo(t)
	var out, errOut bytes.Buffer

	if err := installPreCommitHook(repo, false, &out, &errOut); err != nil {
		t.Fatalf("initial installPreCommitHook failed: %v", err)
	}
	hookPath := filepath.Join(repo, ".git", "hooks", "pre-commit")
	if err := os.Chmod(hookPath, 0644); err != nil {
		t.Fatal(err)
	}

	out.Reset()
	errOut.Reset()
	if err := installPreCommitHook(repo, false, &out, &errOut); err != nil {
		t.Fatalf("second installPreCommitHook on 0644 hook failed: %v", err)
	}

	info, err := os.Stat(hookPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0111 == 0 {
		t.Fatalf("expected init to restore executable bit on managed hook, got mode %v", info.Mode().Perm())
	}
	if !strings.Contains(out.String(), "restored permissions") {
		t.Fatalf("expected restored permissions message, got %q", out.String())
	}
}
