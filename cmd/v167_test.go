package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func isolatedGitEnv(t *testing.T, extra ...string) []string {
	t.Helper()
	emptyGlobal := filepath.Join(t.TempDir(), "empty-global.gitconfig")
	if err := os.WriteFile(emptyGlobal, nil, 0644); err != nil {
		t.Fatal(err)
	}
	emptySystem := filepath.Join(t.TempDir(), "empty-system.gitconfig")
	if err := os.WriteFile(emptySystem, nil, 0644); err != nil {
		t.Fatal(err)
	}
	env := append([]string{}, os.Environ()...)
	env = append(env, "GIT_CONFIG_GLOBAL="+emptyGlobal, "GIT_CONFIG_SYSTEM="+emptySystem)
	env = append(env, extra...)
	return env
}

func TestV167RT401InitHooksPathBypassViaIncludeAndEnv(t *testing.T) {
	binPath := buildEnvguardTestBinary(t)

	t.Run("rejects core.hooksPath outside repo injected via local [include]", func(t *testing.T) {
		repo := initCmdTestRepo(t)
		outsideHooks := filepath.Join(t.TempDir(), "evil-include-hooks")
		incFile := filepath.Join(t.TempDir(), "evil.gitconfig")
		if err := os.WriteFile(incFile, []byte("[core]\n\thooksPath = "+filepath.ToSlash(outsideHooks)+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(filepath.Join(repo, ".git", "config"), os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString("\n[include]\n\tpath = " + filepath.ToSlash(incFile) + "\n")
		_ = f.Close()

		env := isolatedGitEnv(t)
		code, _, stderr := runCLISplit(t, binPath, repo, env, "init")
		if code != ExitCodeError {
			t.Fatalf("RT4-01 reproduced: expected rc=2 for [include] core.hooksPath outside repo, got %d (stderr=%q)", code, stderr)
		}
		if _, err := os.Lstat(filepath.Join(outsideHooks, "pre-commit")); !os.IsNotExist(err) {
			t.Fatalf("pre-commit must not be written outside repo via [include] without --allow-global")
		}

		// With --allow-global, installation succeeds with warning.
		code, stdout, stderr := runCLISplit(t, binPath, repo, env, "init", "--allow-global")
		if code != ExitCodeOK {
			t.Fatalf("expected rc=0 with --allow-global, got %d (stderr=%q)", code, stderr)
		}
		if !strings.Contains(stderr, "warning:") || !strings.Contains(stdout, "Installed envguard pre-commit hook") {
			t.Fatalf("expected warning and install confirmation, stdout=%q stderr=%q", stdout, stderr)
		}
	})

	t.Run("rejects core.hooksPath outside repo injected via [includeIf]", func(t *testing.T) {
		repo := initCmdTestRepo(t)
		outsideHooks := filepath.Join(t.TempDir(), "evil-includeif-hooks")
		incFile := filepath.Join(t.TempDir(), "evil-if.gitconfig")
		if err := os.WriteFile(incFile, []byte("[core]\n\thooksPath = ../evil-rel-includeif\n"), 0644); err != nil {
			t.Fatal(err)
		}
		_ = outsideHooks
		gitDirSlash := filepath.ToSlash(repo) + "/"
		f, err := os.OpenFile(filepath.Join(repo, ".git", "config"), os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString("\n[includeIf \"gitdir:" + gitDirSlash + "\"]\n\tpath = " + filepath.ToSlash(incFile) + "\n")
		_ = f.Close()

		env := isolatedGitEnv(t)
		code, _, stderr := runCLISplit(t, binPath, repo, env, "init")
		if code != ExitCodeError {
			t.Fatalf("RT4-01 reproduced: expected rc=2 for [includeIf] escaping relative core.hooksPath, got %d (stderr=%q)", code, stderr)
		}
		if _, err := os.Lstat(filepath.Join(filepath.Dir(repo), "evil-rel-includeif", "pre-commit")); !os.IsNotExist(err) {
			t.Fatalf("pre-commit must not be written outside repo via [includeIf]")
		}
	})

	t.Run("rejects core.hooksPath outside repo injected via GIT_CONFIG_COUNT and GIT_CONFIG_PARAMETERS", func(t *testing.T) {
		repo := initCmdTestRepo(t)
		// Even when local config has an in-repo hooksPath, env override must be caught via resolved HooksDir.
		runGitCmdTest(t, repo, "config", "--local", "core.hooksPath", ".git/hooks")

		outsideEnvHooks := filepath.Join(t.TempDir(), "env-count-hooks")
		envCount := isolatedGitEnv(t,
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=core.hooksPath",
			"GIT_CONFIG_VALUE_0="+outsideEnvHooks,
		)
		code, _, stderr := runCLISplit(t, binPath, repo, envCount, "init")
		if code != ExitCodeError {
			t.Fatalf("RT4-01 reproduced: expected rc=2 for GIT_CONFIG_COUNT core.hooksPath escape, got %d (stderr=%q)", code, stderr)
		}
		if _, err := os.Lstat(filepath.Join(outsideEnvHooks, "pre-commit")); !os.IsNotExist(err) {
			t.Fatalf("pre-commit must not be written via GIT_CONFIG_COUNT without --allow-global")
		}

		outsideParamHooks := filepath.Join(t.TempDir(), "env-param-hooks")
		envParams := isolatedGitEnv(t,
			"GIT_CONFIG_PARAMETERS='core.hooksPath="+filepath.ToSlash(outsideParamHooks)+"'",
		)
		code, _, stderr = runCLISplit(t, binPath, repo, envParams, "init")
		if code != ExitCodeError {
			t.Fatalf("RT4-01 reproduced: expected rc=2 for GIT_CONFIG_PARAMETERS core.hooksPath escape, got %d (stderr=%q)", code, stderr)
		}
		if _, err := os.Lstat(filepath.Join(outsideParamHooks, "pre-commit")); !os.IsNotExist(err) {
			t.Fatalf("pre-commit must not be written via GIT_CONFIG_PARAMETERS without --allow-global")
		}
	})

	t.Run("rejects symlinked hooksDir even when --allow-global is passed", func(t *testing.T) {
		repo := initCmdTestRepo(t)
		realOutside := t.TempDir()
		symHooks := filepath.Join(t.TempDir(), "sym-hooks")
		if err := os.Symlink(realOutside, symHooks); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}
		runGitCmdTest(t, repo, "config", "--local", "core.hooksPath", symHooks)

		env := isolatedGitEnv(t)
		code, _, stderr := runCLISplit(t, binPath, repo, env, "init", "--allow-global")
		if code != ExitCodeError {
			t.Fatalf("expected rc=2 for symlinked hooksDir even with --allow-global, got %d (stderr=%q)", code, stderr)
		}
		if !strings.Contains(strings.ToLower(stderr), "symlink") {
			t.Fatalf("expected symlink error message, got %q", stderr)
		}
	})

	t.Run("supports legitimate git worktree without --allow-global", func(t *testing.T) {
		mainRepo := initCmdTestRepo(t)
		if err := os.WriteFile(filepath.Join(mainRepo, "README.md"), []byte("# test\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitCmdTest(t, mainRepo, "add", "README.md")
		runGitCmdTest(t, mainRepo, "commit", "-m", "init")

		wtDir := filepath.Join(t.TempDir(), "linked-worktree")
		runGitCmdTest(t, mainRepo, "worktree", "add", wtDir, "-b", "wt-branch")

		env := isolatedGitEnv(t)
		code, stdout, stderr := runCLISplit(t, binPath, wtDir, env, "init")
		if code != ExitCodeOK {
			t.Fatalf("expected legitimate git worktree init to succeed with rc=0, got %d (stderr=%q)", code, stderr)
		}
		if !strings.Contains(stdout, "Installed envguard pre-commit hook") {
			t.Fatalf("expected install confirmation in worktree, got %q", stdout)
		}
		if _, err := os.Stat(filepath.Join(mainRepo, ".git", "hooks", "pre-commit")); err != nil {
			t.Fatalf("expected hook installed in common .git/hooks: %v", err)
		}
	})
}

func TestV167RT403CLISymlinkDotDotTmpdirPwdAndDotGit(t *testing.T) {
	binPath := buildEnvguardTestBinary(t)
	aws := "AKIA" + "1234567890ABCDEF"

	t.Run("rejects symdir/../target.txt with rc=2 while accepting real ./sub/../target.txt", func(t *testing.T) {
		base := t.TempDir()
		outside := t.TempDir()
		realSub := filepath.Join(base, "sub")
		if err := os.MkdirAll(realSub, 0755); err != nil {
			t.Fatal(err)
		}
		targetFile := filepath.Join(base, "target.txt")
		if err := os.WriteFile(targetFile, []byte("clean content\n"), 0644); err != nil {
			t.Fatal(err)
		}
		symDir := filepath.Join(base, "symdir")
		if err := os.Symlink(outside, symDir); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		// 1. symdir/../target.txt must be rejected before collapsing ..
		code, _, stderr := runCLISplit(t, binPath, base, nil, "scan", "symdir/../target.txt")
		if code != ExitCodeError {
			t.Fatalf("RT4-03 reproduced: expected rc=2 for symdir/../target.txt, got %d (stderr=%q)", code, stderr)
		}

		// 2. ./sub/../target.txt with real non-symlink directory must remain accepted.
		code, _, stderr = runCLISplit(t, binPath, base, nil, "scan", "./sub/../target.txt")
		if code != ExitCodeOK {
			t.Fatalf("expected rc=0 for legitimate ./sub/../target.txt, got %d (stderr=%q)", code, stderr)
		}
	})

	t.Run("rejects poisoned TMPDIR and HOME symlink ancestors with rc=2", func(t *testing.T) {
		realTargetDir := t.TempDir()
		realSub := filepath.Join(realTargetDir, "sub")
		if err := os.MkdirAll(realSub, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(realSub, "file.txt"), []byte("hello\n"), 0644); err != nil {
			t.Fatal(err)
		}

		symParent := t.TempDir()
		symTmp := filepath.Join(symParent, "sym_tmpdir")
		if err := os.Symlink(realTargetDir, symTmp); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		poisonTmpEnv := append([]string{}, os.Environ()...)
		poisonTmpEnv = append(poisonTmpEnv, "TMPDIR="+symTmp)
		code, _, stderr := runCLISplit(t, binPath, realTargetDir, poisonTmpEnv, "scan", filepath.Join(symTmp, "sub"))
		if code != ExitCodeError {
			t.Fatalf("RT4-03 reproduced: poisoned TMPDIR exempted symlink ancestor (got rc=%d, stderr=%q)", code, stderr)
		}

		poisonHomeEnv := append([]string{}, os.Environ()...)
		poisonHomeEnv = append(poisonHomeEnv, "HOME="+filepath.Join(symTmp, "fakeuser"))
		code, _, stderr = runCLISplit(t, binPath, realTargetDir, poisonHomeEnv, "scan", filepath.Join(symTmp, "sub"))
		if code != ExitCodeError {
			t.Fatalf("RT4-03 reproduced: poisoned HOME exempted symlink ancestor (got rc=%d, stderr=%q)", code, stderr)
		}
	})

	t.Run("rejects cd symrepo && envguard scan . via PWD check with rc=2", func(t *testing.T) {
		realRepo := t.TempDir()
		if err := os.WriteFile(filepath.Join(realRepo, "clean.txt"), []byte("ok\n"), 0644); err != nil {
			t.Fatal(err)
		}
		symRepo := filepath.Join(t.TempDir(), "symrepo")
		if err := os.Symlink(realRepo, symRepo); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		envWithPWD := append([]string{}, os.Environ()...)
		envWithPWD = append(envWithPWD, "PWD="+symRepo)

		code, _, stderr := runCLISplit(t, binPath, symRepo, envWithPWD, "scan", ".")
		if code != ExitCodeError {
			t.Fatalf("RT4-03 reproduced: expected rc=2 for cd symrepo && envguard scan ., got %d (stderr=%q)", code, stderr)
		}
	})

	t.Run("rejects symlinked .git in scan, --staged, and --history with rc=2 while supporting worktree .git file", func(t *testing.T) {
		victimRepo := initCmdTestRepo(t)
		if err := os.WriteFile(filepath.Join(victimRepo, "a.txt"), []byte("AWS="+aws+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitCmdTest(t, victimRepo, "add", "a.txt")
		runGitCmdTest(t, victimRepo, "commit", "-m", "c1")

		dirWithSymGit := t.TempDir()
		if err := os.Symlink(filepath.Join(victimRepo, ".git"), filepath.Join(dirWithSymGit, ".git")); err != nil {
			t.Skipf("symlinks not supported: %v", err)
		}

		for _, modeArgs := range [][]string{
			{"scan", dirWithSymGit},
			{"scan", "--staged", dirWithSymGit},
			{"scan", "--history", dirWithSymGit},
		} {
			code, _, stderr := runCLISplit(t, binPath, dirWithSymGit, nil, modeArgs...)
			if code != ExitCodeError {
				t.Fatalf("RT4-03 reproduced: expected rc=2 for symlinked .git in %v, got %d (stderr=%q)", modeArgs, code, stderr)
			}
		}

		// Regular .git file in a linked git worktree must continue to work.
		cleanRepo := initCmdTestRepo(t)
		if err := os.WriteFile(filepath.Join(cleanRepo, "ok.txt"), []byte("hello\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitCmdTest(t, cleanRepo, "add", "ok.txt")
		runGitCmdTest(t, cleanRepo, "commit", "-m", "clean")
		wtDir := filepath.Join(t.TempDir(), "wt")
		runGitCmdTest(t, cleanRepo, "worktree", "add", wtDir, "-b", "wt-scan")

		for _, modeArgs := range [][]string{
			{"scan", wtDir},
			{"scan", "--staged", wtDir},
			{"scan", "--history", wtDir},
		} {
			code, _, stderr := runCLISplit(t, binPath, wtDir, nil, modeArgs...)
			if code != ExitCodeOK {
				t.Fatalf("expected rc=0 for legitimate worktree .git regular file in %v, got %d (stderr=%q)", modeArgs, code, stderr)
			}
		}
	})
}

func TestV167BuildTrimpathConsistency(t *testing.T) {
	ciRaw, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ciRaw), "go build -trimpath") {
		t.Errorf("expected ci.yml to build with -trimpath, got:\n%s", string(ciRaw))
	}

	actionRaw, err := os.ReadFile(filepath.Join("..", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(actionRaw), "go build -trimpath") {
		t.Errorf("expected action.yml to build with -trimpath, got:\n%s", string(actionRaw))
	}
	if !strings.Contains(string(actionRaw), `default: "false"`) {
		t.Errorf("action.yml must preserve default no-ignore: \"false\" for backward compatibility")
	}
}
