package cmd

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestInitTermuxPrefixValidation(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shebang and chmod semantics test")
	}

	makeTermuxPrefix := func(t *testing.T, dir string, mode os.FileMode, symlinkTarget string) string {
		t.Helper()
		binDir := filepath.Join(dir, "bin")
		if err := os.MkdirAll(binDir, 0755); err != nil {
			t.Fatalf("failed to create bin dir %q: %v", binDir, err)
		}
		shPath := filepath.Join(binDir, "sh")
		if symlinkTarget != "" {
			if err := os.Symlink(symlinkTarget, shPath); err != nil {
				t.Skipf("symlinks not supported: %v", err)
			}
			return dir
		}
		if err := os.WriteFile(shPath, []byte("#!/bin/sh\n"), mode); err != nil {
			t.Fatalf("failed to write sh %q: %v", shPath, err)
		}
		return dir
	}

	t.Run("valid absolute executable regular bin/sh is accepted", func(t *testing.T) {
		repo := initCmdTestRepo(t)
		prefix := makeTermuxPrefix(t, filepath.Join(t.TempDir(), "termux"), 0755, "")
		t.Setenv("PREFIX", prefix)

		var out, errOut bytes.Buffer
		if err := installPreCommitHook(repo, false, &out, &errOut); err != nil {
			t.Fatalf("installPreCommitHook failed: %v", err)
		}
		got, err := os.ReadFile(filepath.Join(repo, ".git", "hooks", "pre-commit"))
		if err != nil {
			t.Fatal(err)
		}
		wantFirstLine := "#!" + filepath.Join(prefix, "bin", "sh")
		firstLine, _, _ := strings.Cut(string(got), "\n")
		if firstLine != wantFirstLine {
			t.Fatalf("shebang = %q, want %q", firstLine, wantFirstLine)
		}
	})

	invalidCases := []struct {
		name  string
		setup func(t *testing.T) string
	}{
		{
			name: "newline injection in PREFIX",
			setup: func(t *testing.T) string {
				return makeTermuxPrefix(t, filepath.Join(t.TempDir(), "evil\nid"), 0755, "")
			},
		},
		{
			name: "carriage return in PREFIX",
			setup: func(t *testing.T) string {
				return makeTermuxPrefix(t, filepath.Join(t.TempDir(), "evil\rdir"), 0755, "")
			},
		},
		{
			name: "spaces in PREFIX",
			setup: func(t *testing.T) string {
				return makeTermuxPrefix(t, filepath.Join(t.TempDir(), "prefix with space"), 0755, "")
			},
		},
		{
			name: "control character in PREFIX",
			setup: func(t *testing.T) string {
				return makeTermuxPrefix(t, filepath.Join(t.TempDir(), "evil\x1bdir"), 0755, "")
			},
		},
		{
			name: "symlinked bin/sh",
			setup: func(t *testing.T) string {
				target := filepath.Join(t.TempDir(), "real-sh")
				if err := os.WriteFile(target, []byte("#!/bin/sh\n"), 0755); err != nil {
					t.Fatal(err)
				}
				return makeTermuxPrefix(t, filepath.Join(t.TempDir(), "symprefix"), 0755, target)
			},
		},
		{
			name: "non-executable bin/sh",
			setup: func(t *testing.T) string {
				return makeTermuxPrefix(t, filepath.Join(t.TempDir(), "nonexec"), 0644, "")
			},
		},
		{
			name: "relative PREFIX",
			setup: func(t *testing.T) string {
				base := t.TempDir()
				rel := "relprefix"
				makeTermuxPrefix(t, filepath.Join(base, rel), 0755, "")
				origWD, err := os.Getwd()
				if err != nil {
					t.Fatal(err)
				}
				if err := os.Chdir(base); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chdir(origWD) })
				return rel
			},
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			repo := initCmdTestRepo(t)
			prefix := tc.setup(t)
			t.Setenv("PREFIX", prefix)

			var out, errOut bytes.Buffer
			if err := installPreCommitHook(repo, false, &out, &errOut); err != nil {
				t.Fatalf("installPreCommitHook failed: %v", err)
			}
			got, err := os.ReadFile(filepath.Join(repo, ".git", "hooks", "pre-commit"))
			if err != nil {
				t.Fatal(err)
			}
			firstLine, _, _ := strings.Cut(string(got), "\n")
			if firstLine != "#!/bin/sh" {
				t.Fatalf("%s: expected fallback shebang #!/bin/sh, got %q\nfull script:\n%s", tc.name, firstLine, string(got))
			}
		})
	}

	t.Run("NUL byte in PREFIX rejected by resolveHookShebang", func(t *testing.T) {
		if got := resolveHookShebang("/tmp/evil\x00prefix"); got != "#!/bin/sh" {
			t.Fatalf("resolveHookShebang with NUL = %q, want #!/bin/sh", got)
		}
	})
}

func TestScanPartialReadErrorsEmitValidJSONAndSARIF(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("skipping POSIX chmod permission test on Windows or root")
	}

	binPath := filepath.Join(t.TempDir(), "envguard-oc-test")
	build := exec.Command("go", "build", "-o", binPath, "..")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("failed to build envguard binary: %v\n%s", err, string(out))
	}

	dir := t.TempDir()
	aws := "AKIA" + "1234567890ABCDEF"
	if err := os.WriteFile(filepath.Join(dir, "leak.go"), []byte("package main\nvar k = \""+aws+"\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	locked := filepath.Join(dir, "locked.txt")
	if err := os.WriteFile(locked, []byte("unreadable content\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(locked, 0000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0644) })

	runSplit := func(args ...string) (int, []byte, []byte) {
		t.Helper()
		c := exec.Command(binPath, args...)
		var stdout, stderr bytes.Buffer
		c.Stdout = &stdout
		c.Stderr = &stderr
		err := c.Run()
		if err == nil {
			return 0, stdout.Bytes(), stderr.Bytes()
		}
		if exitErr, ok := err.(*exec.ExitError); ok {
			return exitErr.ExitCode(), stdout.Bytes(), stderr.Bytes()
		}
		t.Fatalf("unexpected error executing %v: %v", args, err)
		return -1, nil, nil
	}

	t.Run("--json partial read error exits 2 with valid JSON on stdout", func(t *testing.T) {
		code, stdout, stderr := runSplit("scan", "--json", dir)
		if code != ExitCodeError {
			t.Fatalf("exit code = %d, want %d\nstdout:\n%s\nstderr:\n%s", code, ExitCodeError, stdout, stderr)
		}
		if len(stderr) == 0 {
			t.Fatalf("expected error message on stderr")
		}
		var parsed struct {
			Total    int `json:"total"`
			Findings []struct {
				File   string `json:"file"`
				RuleID string `json:"rule_id"`
			} `json:"findings"`
		}
		if err := json.Unmarshal(stdout, &parsed); err != nil {
			t.Fatalf("stdout is not valid JSON: %v\nstdout:\n%s", err, stdout)
		}
		if parsed.Total != 1 || len(parsed.Findings) != 1 || parsed.Findings[0].RuleID != "AWS-ACCESS-KEY" {
			t.Fatalf("expected 1 AWS-ACCESS-KEY finding in JSON report, got %+v", parsed)
		}
	})

	t.Run("--sarif partial read error exits 2 with valid SARIF on stdout", func(t *testing.T) {
		code, stdout, stderr := runSplit("scan", "--sarif", dir)
		if code != ExitCodeError {
			t.Fatalf("exit code = %d, want %d\nstdout:\n%s\nstderr:\n%s", code, ExitCodeError, stdout, stderr)
		}
		if len(stderr) == 0 {
			t.Fatalf("expected error message on stderr")
		}
		var parsed struct {
			Version string `json:"version"`
			Runs    []struct {
				Results []struct {
					RuleID string `json:"ruleId"`
				} `json:"results"`
			} `json:"runs"`
		}
		if err := json.Unmarshal(stdout, &parsed); err != nil {
			t.Fatalf("stdout is not valid SARIF JSON: %v\nstdout:\n%s", err, stdout)
		}
		if parsed.Version != "2.1.0" || len(parsed.Runs) != 1 || len(parsed.Runs[0].Results) != 1 || parsed.Runs[0].Results[0].RuleID != "AWS-ACCESS-KEY" {
			t.Fatalf("unexpected SARIF payload on partial read error: %+v", parsed)
		}
	})
}
