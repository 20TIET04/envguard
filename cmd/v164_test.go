package cmd

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func buildEnvguardTestBinary(t *testing.T) string {
	t.Helper()
	if cachedEnvguardTestBinary == "" {
		t.Fatal("envguard test binary was not initialized by TestMain")
	}
	return cachedEnvguardTestBinary
}

func runCLISplit(t *testing.T, binPath, cwd string, extraEnv []string, args ...string) (int, string, string) {
	t.Helper()
	c := exec.Command(binPath, args...)
	c.Dir = cwd
	if extraEnv != nil {
		c.Env = extraEnv
	}
	var stdout, stderr bytes.Buffer
	c.Stdout = &stdout
	c.Stderr = &stderr
	err := c.Run()
	if err == nil {
		return 0, stdout.String(), stderr.String()
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		return exitErr.ExitCode(), stdout.String(), stderr.String()
	}
	t.Fatalf("unexpected error executing %v: %v", args, err)
	return -1, "", ""
}

func TestV164CLISymlinkRootAndSingleFileAndPolyglot(t *testing.T) {
	binPath := buildEnvguardTestBinary(t)
	aws := "AKIA" + "1234567890ABCDEF"

	t.Run("N3 symlink root returns exit code 2", func(t *testing.T) {
		realDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(realDir, "a.txt"), []byte("AWS_KEY="+aws+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		symRoot := filepath.Join(t.TempDir(), "sym_root")
		if err := os.Symlink(realDir, symRoot); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}
		code, _, stderr := runCLISplit(t, binPath, realDir, nil, "scan", symRoot)
		if code != ExitCodeError {
			t.Fatalf("scan symlink root exit code = %d, want %d (stderr=%q)", code, ExitCodeError, stderr)
		}
		if !strings.Contains(strings.ToLower(stderr), "symlink") {
			t.Fatalf("expected symlink error on stderr, got %q", stderr)
		}
	})

	t.Run("single file scan prints basename instead of dot and no ANSI on pipe", func(t *testing.T) {
		dir := t.TempDir()
		filePath := filepath.Join(dir, "secret_file.txt")
		if err := os.WriteFile(filePath, []byte("AWS_KEY="+aws+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := runCLISplit(t, binPath, dir, nil, "scan", filePath)
		if code != ExitCodeFindings {
			t.Fatalf("single file scan exit code = %d, want %d (stderr=%q)", code, ExitCodeFindings, stderr)
		}
		if !strings.Contains(stdout, "(secret_file.txt:1)") {
			t.Fatalf("expected (secret_file.txt:1) in output, got:\n%s", stdout)
		}
		if strings.Contains(stdout, "(.:1)") {
			t.Fatalf("must not display (.:1) for single file scan, got:\n%s", stdout)
		}
		if strings.Contains(stdout, "\x1b[") {
			t.Fatalf("expected ANSI colors disabled on non-TTY stdout, got:\n%q", stdout)
		}
	})

	t.Run("nul45.txt and png_polyglot.js exit 1 with stderr warning while real.png exits 0", func(t *testing.T) {
		pngHeader := []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 'I', 'H', 'D', 'R'}

		nulDir := t.TempDir()
		nul45 := append(bytes.Repeat([]byte{0x00}, 60), []byte("AWS_KEY="+aws+"\n")...)
		if err := os.WriteFile(filepath.Join(nulDir, "nul45.txt"), nul45, 0644); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := runCLISplit(t, binPath, nulDir, nil, "scan", nulDir)
		if code != ExitCodeFindings {
			t.Fatalf("nul45.txt exit code = %d, want %d (stdout=%q stderr=%q)", code, ExitCodeFindings, stdout, stderr)
		}
		if !strings.Contains(stderr, "warning:") || !strings.Contains(stderr, "nul45.txt") {
			t.Fatalf("expected stderr warning for nul45.txt, got %q", stderr)
		}

		polyDir := t.TempDir()
		poly := append(append([]byte{}, pngHeader...), []byte("\nconst k = \""+aws+"\";\n")...)
		if err := os.WriteFile(filepath.Join(polyDir, "png_polyglot.js"), poly, 0644); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr = runCLISplit(t, binPath, polyDir, nil, "scan", polyDir)
		if code != ExitCodeFindings {
			t.Fatalf("png_polyglot.js exit code = %d, want %d (stdout=%q stderr=%q)", code, ExitCodeFindings, stdout, stderr)
		}
		if !strings.Contains(stderr, "warning:") || !strings.Contains(stderr, "png_polyglot.js") {
			t.Fatalf("expected stderr warning for png_polyglot.js, got %q", stderr)
		}

		realBinDir := t.TempDir()
		realPNG := append(append([]byte{}, pngHeader...), []byte("AWS_KEY="+aws+"\n")...)
		if err := os.WriteFile(filepath.Join(realBinDir, "photo.png"), realPNG, 0644); err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr = runCLISplit(t, binPath, realBinDir, nil, "scan", realBinDir)
		if code != ExitCodeOK {
			t.Fatalf("real photo.png exit code = %d, want %d (stdout=%q stderr=%q)", code, ExitCodeOK, stdout, stderr)
		}
	})
}

func TestV164InitAncestorSymlinkGlobalAndBinaryFallback(t *testing.T) {
	binPath := buildEnvguardTestBinary(t)

	t.Run("core.hooksPath with symlink ancestor rejected with exit code 2", func(t *testing.T) {
		repo := initCmdTestRepo(t)
		outside := t.TempDir()
		sym := filepath.Join(t.TempDir(), "sym_ancestor")
		if err := os.Symlink(outside, sym); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}
		subhooks := filepath.Join(sym, "subhooks")
		runGitCmdTest(t, repo, "config", "--local", "core.hooksPath", subhooks)

		env := append(os.Environ(), "GIT_CONFIG_GLOBAL="+filepath.Join(t.TempDir(), "empty.gitconfig"))
		code, _, stderr := runCLISplit(t, binPath, repo, env, "init")
		if code != ExitCodeError {
			t.Fatalf("init with symlink ancestor hooksPath exit code = %d, want %d (stderr=%q)", code, ExitCodeError, stderr)
		}
		if !strings.Contains(strings.ToLower(stderr), "symlink") {
			t.Fatalf("expected symlink error on stderr, got %q", stderr)
		}
		if _, err := os.Lstat(filepath.Join(outside, "subhooks")); !os.IsNotExist(err) {
			t.Fatalf("subhooks should not have been created inside symlink target")
		}
	})

	t.Run("global core.hooksPath refused by default (rc=2) and allowed with --allow-global", func(t *testing.T) {
		repo := initCmdTestRepo(t)
		globalHooks := filepath.Join(t.TempDir(), "global-hooks")
		globalCfg := filepath.Join(t.TempDir(), "global.gitconfig")
		if err := os.WriteFile(globalCfg, []byte("[core]\n    hooksPath = "+filepath.ToSlash(globalHooks)+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		env := append(os.Environ(), "GIT_CONFIG_GLOBAL="+globalCfg)

		code, _, stderr := runCLISplit(t, binPath, repo, env, "init")
		if code != ExitCodeError {
			t.Fatalf("init with global hooksPath exit code = %d, want %d (stderr=%q)", code, ExitCodeError, stderr)
		}
		if !strings.Contains(stderr, "--allow-global") {
			t.Fatalf("expected error mentioning --allow-global, got %q", stderr)
		}
		if _, err := os.Lstat(filepath.Join(globalHooks, "pre-commit")); !os.IsNotExist(err) {
			t.Fatalf("hook should not have been created without --allow-global")
		}

		code, _, stderr = runCLISplit(t, binPath, repo, env, "init", "--allow-global")
		if code != ExitCodeOK {
			t.Fatalf("init --allow-global exit code = %d, want %d (stderr=%q)", code, ExitCodeOK, stderr)
		}
		if !strings.Contains(stderr, "global core.hooksPath") {
			t.Fatalf("expected warning about global core.hooksPath, got %q", stderr)
		}
		if _, err := os.Stat(filepath.Join(globalHooks, "pre-commit")); err != nil {
			t.Fatalf("expected pre-commit hook to exist after --allow-global: %v", err)
		}
	})

	t.Run("atomic write leaves no temp files and hook handles envguard absent from PATH", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("POSIX /bin/sh hook execution test is Unix-only")
		}
		repo := initCmdTestRepo(t)
		emptyGlobal := filepath.Join(t.TempDir(), "empty.gitconfig")
		if err := os.WriteFile(emptyGlobal, nil, 0644); err != nil {
			t.Fatal(err)
		}

		// Copy compiled binary to an isolated temp path so we can delete it later.
		isolatedBinDir := t.TempDir()
		isolatedBin := filepath.Join(isolatedBinDir, "envguard")
		binBytes, err := os.ReadFile(binPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(isolatedBin, binBytes, 0755); err != nil {
			t.Fatal(err)
		}

		env := append(os.Environ(), "GIT_CONFIG_GLOBAL="+emptyGlobal)
		code, _, stderr := runCLISplit(t, isolatedBin, repo, env, "init")
		if code != ExitCodeOK {
			t.Fatalf("init failed with code %d: %s", code, stderr)
		}

		hooksDir := filepath.Join(repo, ".git", "hooks")
		entries, err := os.ReadDir(hooksDir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.HasPrefix(e.Name(), ".pre-commit.envguard.") {
				t.Fatalf("leftover temporary hook file found: %s", e.Name())
			}
		}

		hookPath := filepath.Join(hooksDir, "pre-commit")
		hookBytes, err := os.ReadFile(hookPath)
		if err != nil {
			t.Fatal(err)
		}
		if !isEnvguardHookInstalled(string(hookBytes)) {
			t.Fatalf("generated hook not recognized by isEnvguardHookInstalled:\n%s", string(hookBytes))
		}
		if !strings.Contains(string(hookBytes), "command -v envguard") {
			t.Fatalf("expected generated hook to check command -v envguard:\n%s", string(hookBytes))
		}

		// Stage a secret file and run hook with minimal PATH lacking envguard:
		// should fall back to isolatedBin and block commit (exit 1).
		aws := "AKIA" + "1234567890ABCDEF"
		if err := os.WriteFile(filepath.Join(repo, "leak.txt"), []byte("AWS_KEY="+aws+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitCmdTest(t, repo, "add", "leak.txt")

		gitBin, err := exec.LookPath("git")
		if err != nil {
			t.Fatalf("exec.LookPath(git): %v", err)
		}
		if abs, err := filepath.Abs(gitBin); err == nil {
			gitBin = abs
		}
		gitOnlyDir := t.TempDir()
		if err := os.Symlink(gitBin, filepath.Join(gitOnlyDir, "git")); err != nil {
			t.Fatalf("symlink git: %v", err)
		}
		minimalEnv := []string{"PATH=" + gitOnlyDir + ":/usr/bin:/bin", "GIT_CONFIG_GLOBAL=" + emptyGlobal}
		hookCmd := exec.Command("/bin/sh", hookPath)
		hookCmd.Dir = repo
		hookCmd.Env = minimalEnv
		out, runErr := hookCmd.CombinedOutput()
		if runErr == nil {
			t.Fatalf("expected hook fallback binary to fail on staged secret, output:\n%s", string(out))
		}
		if !strings.Contains(string(out), "AWS-ACCESS-KEY") {
			t.Fatalf("expected fallback binary to report AWS-ACCESS-KEY, got:\n%s", string(out))
		}

		// Remove fallback binary and re-run hook with minimal PATH: should print clear helpful error.
		if err := os.Remove(isolatedBin); err != nil {
			t.Fatal(err)
		}
		hookCmd2 := exec.Command("/bin/sh", hookPath)
		hookCmd2.Dir = repo
		hookCmd2.Env = minimalEnv
		var stdout2, stderr2 bytes.Buffer
		hookCmd2.Stdout = &stdout2
		hookCmd2.Stderr = &stderr2
		if err := hookCmd2.Run(); err == nil {
			t.Fatalf("expected hook to fail when envguard binary is unavailable")
		}
		if !strings.Contains(stderr2.String(), "binary not found in PATH") {
			t.Fatalf("expected clear missing-binary error message on stderr, got %q", stderr2.String())
		}
	})
}

func TestV164CLIStagedColonAndDashPath(t *testing.T) {
	binPath := buildEnvguardTestBinary(t)
	aws := "AKIA" + "1234567890ABCDEF"

	t.Run("N8 staged 0:secret.txt exits 1 via CLI", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("Windows NTFS does not permit ':' in filenames")
		}
		repo := initCmdTestRepo(t)
		if err := os.WriteFile(filepath.Join(repo, "0:secret.txt"), []byte("AWS_KEY="+aws+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitCmdTest(t, repo, "add", "--", "0:secret.txt")

		code, stdout, stderr := runCLISplit(t, binPath, repo, nil, "scan", "--staged")
		if code != ExitCodeFindings {
			t.Fatalf("scan --staged on 0:secret.txt exit code = %d, want %d (stdout=%q stderr=%q)", code, ExitCodeFindings, stdout, stderr)
		}
		if !strings.Contains(stdout, "0:secret.txt:1") {
			t.Fatalf("expected 0:secret.txt:1 in output, got:\n%s", stdout)
		}
	})

	t.Run("dash-prefixed path scanned cleanly after -- separator", func(t *testing.T) {
		base := t.TempDir()
		dashDir := filepath.Join(base, "-weird-dir")
		if err := os.MkdirAll(dashDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dashDir, "leak.txt"), []byte("AWS_KEY="+aws+"\n"), 0644); err != nil {
			t.Fatal(err)
		}

		code, stdout, stderr := runCLISplit(t, binPath, base, nil, "scan", "--", "-weird-dir")
		if code != ExitCodeFindings {
			t.Fatalf("scan -- -weird-dir exit code = %d, want %d (stdout=%q stderr=%q)", code, ExitCodeFindings, stdout, stderr)
		}
		if !strings.Contains(stdout, "AWS-ACCESS-KEY") {
			t.Fatalf("expected AWS-ACCESS-KEY in output, got:\n%s", stdout)
		}
	})
}
