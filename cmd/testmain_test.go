package cmd

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

var cachedEnvguardTestBinary string

func TestMain(m *testing.M) {
	tmpDir, err := os.MkdirTemp("", "envguard-cmd-test-bin-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to create temp dir for envguard test binary: %v\n", err)
		os.Exit(1)
	}

	binPath := filepath.Join(tmpDir, "envguard")
	if runtime.GOOS == "windows" {
		binPath += ".exe"
	}

	build := exec.Command("go", "build", "-o", binPath, "..")
	if out, err := build.CombinedOutput(); err != nil {
		_ = os.RemoveAll(tmpDir)
		fmt.Fprintf(os.Stderr, "failed to build envguard test binary in TestMain: %v\n%s\n", err, string(out))
		os.Exit(1)
	}
	cachedEnvguardTestBinary = binPath

	code := m.Run()
	_ = os.RemoveAll(tmpDir)
	os.Exit(code)
}
