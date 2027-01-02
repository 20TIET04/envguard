package scanner_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/20TIET04/envguard/internal/output"
	"github.com/20TIET04/envguard/internal/scanner"
)

func runGitRT7(t *testing.T, dir string, args ...string) {
	t.Helper()
	full := append([]string{"--no-pager"}, args...)
	cmd := exec.Command("git", full...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
}

func initRepoRT7(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	runGitRT7(t, repo, "init")
	runGitRT7(t, repo, "config", "user.email", "test@example.com")
	runGitRT7(t, repo, "config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(repo, "README.txt"), []byte("seed\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGitRT7(t, repo, "add", "README.txt")
	runGitRT7(t, repo, "commit", "-m", "seed")
	return repo
}

func hasFindingRT7(findings []scanner.Finding, file, ruleID string) bool {
	for _, f := range findings {
		if (file == "" || f.File == file) && (ruleID == "" || f.RuleID == ruleID) {
			return true
		}
	}
	return false
}

// unblockFIFOIfOpened writes an empty EOF to fifoPath if an unpatched git
// subprocess blocks opening fifoPath for reading, ensuring fail-before-fix
// runs fail deterministically in milliseconds rather than hanging until timeout.
func unblockFIFOIfOpened(t *testing.T, fifoPath string) {
	t.Helper()
	done := make(chan struct{})
	exited := make(chan struct{})
	t.Cleanup(func() {
		close(done)
		if r, err := os.OpenFile(fifoPath, os.O_RDONLY, 0); err == nil {
			_ = r.Close()
		}
		<-exited
	})
	go func() {
		defer close(exited)
		for {
			select {
			case <-done:
				return
			default:
			}
			f, err := os.OpenFile(fifoPath, os.O_WRONLY, 0)
			if err != nil {
				return
			}
			_ = f.Close()
		}
	}()
}

// EG-RT7-01
func TestEnvDriftMultilinePEMDoesNotLeakSecretAsKey(t *testing.T) {
	repo := initRepoRT7(t)

	pemBegin := "-----BEGIN " + "RSA PRIVATE KEY-----"
	pemEnd := "-----END " + "RSA PRIVATE KEY-----"
	tailBlockA := "FAKE_SYNTHETIC_PRIVATE_" + "KEY_FINAL_BLOCK_" + "SECRET_778899AABB=="
	tailBlockB := "SECOND_SINGLE_QUOTED_" + "BLOCK_SECRET_112233CCDD=="
	tailBlockC := "THIRD_UNQUOTED_PEM_" + "BLOCK_SECRET_445566EEFF=="
	b64PlusSlash := "AbCdEfGhIj" + "KlMnOpQrSt" + "UvWxYz0123" + "45+/9876=="

	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte(".env\n"), 0644); err != nil {
		t.Fatal(err)
	}

	envBody := strings.Join([]string{
		"APP_NAME=envguard",
		`QUOTED_PEM="` + pemBegin,
		`escaped_quote_line=\"still_inside_value==`,
		b64PlusSlash,
		tailBlockA,
		pemEnd + `"`,
		`SINGLE_QUOTED_B64='first_chunk_payload`,
		tailBlockB,
		`'`,
		"UNQUOTED_PEM=" + pemBegin,
		"MIIEpAIBAA" + "KCAQEA0123" + "456789abcd" + "ef+/==",
		tailBlockC,
		pemEnd,
		"STANDALONE_EMPTY_THEN_PEM=",
		pemBegin,
		tailBlockA,
		pemEnd,
		"123_INVALID_LEADING_DIGIT=should_not_be_key",
		"BAD+PLUS/KEY=should_not_be_key",
		"BAD SPACE KEY=should_not_be_key",
		`"QUOTED_BAD_KEY"=should_not_be_key`,
		"AFTER_BLOCKS_KEY=ok",
	}, "\n") + "\n"

	exampleBody := strings.Join([]string{
		"APP_NAME=",
		"QUOTED_PEM=",
		"SINGLE_QUOTED_B64=",
		"UNQUOTED_PEM=",
		"STANDALONE_EMPTY_THEN_PEM=",
		"AFTER_BLOCKS_KEY=",
	}, "\n") + "\n"

	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte(envBody), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".env.example"), []byte(exampleBody), 0644); err != nil {
		t.Fatal(err)
	}
	runGitRT7(t, repo, "add", ".gitignore", ".env.example")
	runGitRT7(t, repo, "commit", "-m", "add gitignore and env.example")

	assertNoSecretLeak := func(label, rendered string) {
		t.Helper()
		for _, canary := range []string{
			"FAKE_SYNTHETIC_PRIVATE_KEY_FINAL_BLOCK",
			"778899AABB",
			"SECOND_SINGLE_QUOTED_BLOCK",
			"112233CCDD",
			"THIRD_UNQUOTED_PEM_BLOCK",
			"445566EEFF",
			"still_inside_value",
			"+/9876",
			"123_INVALID_LEADING_DIGIT",
			"BAD+PLUS/KEY",
			"BAD SPACE KEY",
			"QUOTED_BAD_KEY",
		} {
			if strings.Contains(rendered, canary) {
				t.Fatalf("EG-RT7-01: %s leaked secret/invalid material %q:\n%s", label, canary, rendered)
			}
		}
	}

	findings, err := scanner.ScanDir(repo)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}
	if hasFindingRT7(findings, "", "HYGIENE-ENV-DRIFT") {
		t.Fatalf("EG-RT7-01: unexpected HYGIENE-ENV-DRIFT on synced keys: %+v", findings)
	}

	hygieneFindings, err := scanner.CheckConfigHygiene(repo)
	if err != nil {
		t.Fatalf("CheckConfigHygiene failed: %v", err)
	}
	if hasFindingRT7(hygieneFindings, "", "HYGIENE-ENV-DRIFT") {
		t.Fatalf("EG-RT7-01: CheckConfigHygiene emitted unexpected HYGIENE-ENV-DRIFT: %+v", hygieneFindings)
	}

	// Now add one real undocumented key so HYGIENE-ENV-DRIFT fires, and verify
	// stdout, JSON, SARIF, and SARIF-file contain ONLY REAL_UNDOCUMENTED_VAR.
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte(envBody+"REAL_UNDOCUMENTED_VAR=present\n"), 0600); err != nil {
		t.Fatal(err)
	}
	driftFindings, err := scanner.ScanDir(repo)
	if err != nil {
		t.Fatalf("ScanDir (with drift) failed: %v", err)
	}
	foundExpectedDrift := false
	for _, f := range driftFindings {
		if f.RuleID == "HYGIENE-ENV-DRIFT" {
			foundExpectedDrift = true
			if f.Match != "REAL_UNDOCUMENTED_VAR" {
				t.Fatalf("EG-RT7-01: expected HYGIENE-ENV-DRIFT Match=%q, got %q", "REAL_UNDOCUMENTED_VAR", f.Match)
			}
		}
	}
	if !foundExpectedDrift {
		t.Fatalf("expected HYGIENE-ENV-DRIFT for REAL_UNDOCUMENTED_VAR, got %+v", driftFindings)
	}

	var textBuf, jsonBuf, sarifBuf bytes.Buffer
	output.WriteFindings(&textBuf, driftFindings)
	if err := output.WriteJSON(&jsonBuf, driftFindings); err != nil {
		t.Fatalf("WriteJSON failed: %v", err)
	}
	if err := output.WriteSARIF(&sarifBuf, driftFindings, "test"); err != nil {
		t.Fatalf("WriteSARIF failed: %v", err)
	}
	sarifPath := filepath.Join(t.TempDir(), "drift.sarif")
	if err := output.WriteSARIFFile(sarifPath, driftFindings, "test"); err != nil {
		t.Fatalf("WriteSARIFFile failed: %v", err)
	}
	sarifFileBytes, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}

	assertNoSecretLeak("stdout", textBuf.String())
	assertNoSecretLeak("json", jsonBuf.String())
	assertNoSecretLeak("sarif", sarifBuf.String())
	assertNoSecretLeak("sarif-file", string(sarifFileBytes))
}

// EG-RT7-02
func TestGitConfigGuardRejectsUTF8BOMOutOfRepoAndSymlinkInclude(t *testing.T) {
	headers := []struct {
		name string
		hdr  string
	}{
		{name: "BOM include", hdr: "[include]"},
		{name: "BOM includeIf", hdr: `[includeIf "gitdir:./"]`},
	}

	for _, h := range headers {
		t.Run(h.name+"/out-of-repo file", func(t *testing.T) {
			repo := initRepoRT7(t)
			extCfg := filepath.Join(t.TempDir(), "ext.gitconfig")
			if err := os.WriteFile(extCfg, []byte("[user]\n\tname = Outside\n"), 0644); err != nil {
				t.Fatal(err)
			}
			cfgPath := filepath.Join(repo, ".git", "config")
			bomCfg := append([]byte{0xEF, 0xBB, 0xBF}, []byte(h.hdr+"\n\tpath = "+filepath.ToSlash(extCfg)+"\n")...)
			if err := os.WriteFile(cfgPath, bomCfg, 0644); err != nil {
				t.Fatal(err)
			}

			if _, err := scanner.ScanDir(repo); err == nil {
				t.Errorf("EG-RT7-02: ScanDir must reject UTF-8 BOM out-of-repo %s", h.name)
			}
			if _, err := scanner.ScanStaged(repo); err == nil {
				t.Errorf("EG-RT7-02: ScanStaged must reject UTF-8 BOM out-of-repo %s", h.name)
			}
			if _, err := scanner.ScanHistory(repo, 0); err == nil {
				t.Errorf("EG-RT7-02: ScanHistory must reject UTF-8 BOM out-of-repo %s", h.name)
			}
			if _, err := scanner.CheckConfigHygiene(repo); err == nil {
				t.Errorf("EG-RT7-02: CheckConfigHygiene must reject UTF-8 BOM out-of-repo %s", h.name)
			}
		})

		t.Run(h.name+"/symlink", func(t *testing.T) {
			repo := initRepoRT7(t)
			realCfg := filepath.Join(repo, "real.gitconfig")
			if err := os.WriteFile(realCfg, []byte("[user]\n\tname = Real\n"), 0644); err != nil {
				t.Fatal(err)
			}
			linkCfg := filepath.Join(repo, "link.gitconfig")
			if err := os.Symlink(realCfg, linkCfg); err != nil {
				t.Skipf("symlink unavailable: %v", err)
			}
			cfgPath := filepath.Join(repo, ".git", "config")
			bomCfg := append([]byte{0xEF, 0xBB, 0xBF}, []byte(h.hdr+"\n\tpath = ../link.gitconfig\n")...)
			if err := os.WriteFile(cfgPath, bomCfg, 0644); err != nil {
				t.Fatal(err)
			}

			if _, err := scanner.ScanDir(repo); err == nil {
				t.Errorf("EG-RT7-02: ScanDir must reject UTF-8 BOM symlink %s", h.name)
			}
			if _, err := scanner.ScanStaged(repo); err == nil {
				t.Errorf("EG-RT7-02: ScanStaged must reject UTF-8 BOM symlink %s", h.name)
			}
			if _, err := scanner.ScanHistory(repo, 0); err == nil {
				t.Errorf("EG-RT7-02: ScanHistory must reject UTF-8 BOM symlink %s", h.name)
			}
			if _, err := scanner.CheckConfigHygiene(repo); err == nil {
				t.Errorf("EG-RT7-02: CheckConfigHygiene must reject UTF-8 BOM symlink %s", h.name)
			}
			if err := scanner.ValidateGitConfigForInit(repo); err == nil {
				t.Errorf("EG-RT7-02: ValidateGitConfigForInit must reject UTF-8 BOM symlink %s", h.name)
			}
		})

		t.Run(h.name+"/FIFO", func(t *testing.T) {
			if runtime.GOOS == "windows" {
				t.Skip("FIFO not supported on Windows")
			}
			repo := initRepoRT7(t)
			fifoCfg := filepath.Join(repo, "trap.fifo")
			if out, err := exec.Command("mkfifo", fifoCfg).CombinedOutput(); err != nil {
				t.Skipf("mkfifo unavailable: %v (%s)", err, out)
			}
			unblockFIFOIfOpened(t, fifoCfg)
			cfgPath := filepath.Join(repo, ".git", "config")
			bomCfg := append([]byte{0xEF, 0xBB, 0xBF}, []byte(h.hdr+"\n\tpath = ../trap.fifo\n")...)
			if err := os.WriteFile(cfgPath, bomCfg, 0644); err != nil {
				t.Fatal(err)
			}

			if _, err := scanner.ScanDir(repo); err == nil {
				t.Errorf("EG-RT7-02: ScanDir must reject UTF-8 BOM FIFO %s", h.name)
			}
			if _, err := scanner.ScanStaged(repo); err == nil {
				t.Errorf("EG-RT7-02: ScanStaged must reject UTF-8 BOM FIFO %s", h.name)
			}
			if _, err := scanner.ScanHistory(repo, 0); err == nil {
				t.Errorf("EG-RT7-02: ScanHistory must reject UTF-8 BOM FIFO %s", h.name)
			}
			if _, err := scanner.CheckConfigHygiene(repo); err == nil {
				t.Errorf("EG-RT7-02: CheckConfigHygiene must reject UTF-8 BOM FIFO %s", h.name)
			}
			if err := scanner.ValidateGitConfigForInit(repo); err == nil {
				t.Errorf("EG-RT7-02: ValidateGitConfigForInit must reject UTF-8 BOM FIFO %s", h.name)
			}
		})
	}

	t.Run("GHA credentials config with UTF-8 BOM", func(t *testing.T) {
		repo := initRepoRT7(t)
		runnerTemp := t.TempDir()
		credFile := filepath.Join(runnerTemp, "git-credentials-5a9bdea9-3db7-4c1f-9d48-d19355a8abad.config")
		t.Setenv("GITHUB_ACTIONS", "true")
		t.Setenv("RUNNER_TEMP", runnerTemp)

		validBOM := append([]byte{0xEF, 0xBB, 0xBF}, []byte("[http \"https://github.com/\"]\n\textraheader = AUTHORIZATION: basic "+"dGVzdA=="+"\n")...)
		if err := os.WriteFile(credFile, validBOM, 0600); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(repo, ".git", "config")
		bomInclude := append([]byte{0xEF, 0xBB, 0xBF}, []byte("[include]\n\tpath = "+filepath.ToSlash(credFile)+"\n")...)
		if err := os.WriteFile(cfgPath, bomInclude, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := scanner.ScanDir(repo); err != nil {
			t.Fatalf("expected valid BOM-prefixed GHA credentials config to succeed, got %v", err)
		}

		evilBOM := append([]byte{0xEF, 0xBB, 0xBF}, []byte("[core]\n\thooksPath = /tmp/evil\n")...)
		if err := os.WriteFile(credFile, evilBOM, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := scanner.ScanDir(repo); err == nil {
			t.Fatalf("EG-RT7-02: ScanDir must reject unsafe BOM-prefixed GHA credentials config")
		}
	})
}

// EG-RT7-03
func TestGitConfigGuardPreservesQuotedLeadingAndTrailingSpaces(t *testing.T) {
	t.Run("trailing space symlink ../link ", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("trailing space filenames are normalized by Win32")
		}
		repo := initRepoRT7(t)
		realCfg := filepath.Join(repo, "real.cfg")
		if err := os.WriteFile(realCfg, []byte("[user]\n\tname = Real\n"), 0644); err != nil {
			t.Fatal(err)
		}
		linkWithTrailingSpace := filepath.Join(repo, "link ")
		if err := os.Symlink(realCfg, linkWithTrailingSpace); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}

		cfgPath := filepath.Join(repo, ".git", "config")
		orig, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		payload := append(orig, []byte("\n[include]\n\tpath = \"../link \"\n")...)
		if err := os.WriteFile(cfgPath, payload, 0644); err != nil {
			t.Fatal(err)
		}

		if _, err := scanner.ScanDir(repo); err == nil {
			t.Errorf("EG-RT7-03: ScanDir must reject quoted trailing-space symlink include")
		}
		if _, err := scanner.ScanStaged(repo); err == nil {
			t.Errorf("EG-RT7-03: ScanStaged must reject quoted trailing-space symlink include")
		}
		if _, err := scanner.ScanHistory(repo, 0); err == nil {
			t.Errorf("EG-RT7-03: ScanHistory must reject quoted trailing-space symlink include")
		}
		if _, err := scanner.CheckConfigHygiene(repo); err == nil {
			t.Errorf("EG-RT7-03: CheckConfigHygiene must reject quoted trailing-space symlink include")
		}
		if err := scanner.ValidateGitConfigForInit(repo); err == nil {
			t.Errorf("EG-RT7-03: ValidateGitConfigForInit must reject quoted trailing-space symlink include")
		}
	})

	t.Run("leading space ' ../ext.cfg'", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("directory segment ending in dots (' ..') is normalized by Win32")
		}
		repo := initRepoRT7(t)
		outer := t.TempDir()
		realTarget := filepath.Join(outer, "real_ext.cfg")
		if err := os.WriteFile(realTarget, []byte("[user]\n\tname = Outside\n"), 0644); err != nil {
			t.Fatal(err)
		}

		// In Git, path = " ../ext.cfg" inside .git/config resolves to .git/<space>.. /ext.cfg,
		// whereas unpatched strings.TrimSpace turned it into ../ext.cfg (<repo>/ext.cfg, missing).
		spaceDotDotDir := filepath.Join(repo, ".git", " ..")
		if err := os.MkdirAll(spaceDotDotDir, 0755); err != nil {
			t.Fatalf("mkdir '.git/ ..' failed: %v", err)
		}
		symLeaf := filepath.Join(spaceDotDotDir, "ext.cfg")
		if err := os.Symlink(realTarget, symLeaf); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}

		cfgPath := filepath.Join(repo, ".git", "config")
		orig, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		payload := append(orig, []byte("\n[include]\n\tpath = \" ../ext.cfg\"\n")...)
		if err := os.WriteFile(cfgPath, payload, 0644); err != nil {
			t.Fatal(err)
		}

		if _, err := scanner.ScanDir(repo); err == nil {
			t.Errorf("EG-RT7-03: ScanDir must reject quoted leading-space symlink include")
		}
		if _, err := scanner.ScanStaged(repo); err == nil {
			t.Errorf("EG-RT7-03: ScanStaged must reject quoted leading-space symlink include")
		}
		if _, err := scanner.ScanHistory(repo, 0); err == nil {
			t.Errorf("EG-RT7-03: ScanHistory must reject quoted leading-space symlink include")
		}
		if _, err := scanner.CheckConfigHygiene(repo); err == nil {
			t.Errorf("EG-RT7-03: CheckConfigHygiene must reject quoted leading-space symlink include")
		}
		if err := scanner.ValidateGitConfigForInit(repo); err == nil {
			t.Errorf("EG-RT7-03: ValidateGitConfigForInit must reject quoted leading-space symlink include")
		}
	})

	t.Run("cross-platform leading space ' _lead/ext.cfg'", func(t *testing.T) {
		repo := initRepoRT7(t)
		outer := t.TempDir()
		realTarget := filepath.Join(outer, "real_ext.cfg")
		if err := os.WriteFile(realTarget, []byte("[user]\n\tname = Outside\n"), 0644); err != nil {
			t.Fatal(err)
		}
		leadDir := filepath.Join(repo, ".git", " _lead")
		if err := os.MkdirAll(leadDir, 0755); err != nil {
			t.Skipf("cannot create leading-space directory on this OS: %v", err)
		}
		symLeaf := filepath.Join(leadDir, "ext.cfg")
		if err := os.Symlink(realTarget, symLeaf); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}

		cfgPath := filepath.Join(repo, ".git", "config")
		orig, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		payload := append(orig, []byte("\n[include]\n\tpath = \" _lead/ext.cfg\"\n")...)
		if err := os.WriteFile(cfgPath, payload, 0644); err != nil {
			t.Fatal(err)
		}

		if _, err := scanner.ScanDir(repo); err == nil {
			t.Errorf("EG-RT7-03: ScanDir must reject quoted ' _lead/ext.cfg' symlink include")
		}
		if err := scanner.ValidateGitConfigForInit(repo); err == nil {
			t.Errorf("EG-RT7-03: ValidateGitConfigForInit must reject quoted ' _lead/ext.cfg' symlink include")
		}
	})
}

// EG-RT7-07
func TestValidateGitConfigForInitSymlinkDotDotTraversal(t *testing.T) {
	t.Run("symlink leaf via ../sym/../evil_symlink.cfg", func(t *testing.T) {
		repo := initRepoRT7(t)
		outside := t.TempDir()
		deepDir := filepath.Join(outside, "sub")
		if err := os.MkdirAll(deepDir, 0755); err != nil {
			t.Fatal(err)
		}
		realFile := filepath.Join(outside, "real.cfg")
		if err := os.WriteFile(realFile, []byte("[core]\n\thooksPath = .git/hooks\n"), 0644); err != nil {
			t.Fatal(err)
		}
		evilSymlink := filepath.Join(outside, "evil_symlink.cfg")
		if err := os.Symlink(realFile, evilSymlink); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		repoSym := filepath.Join(repo, "sym")
		if err := os.Symlink(deepDir, repoSym); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}

		cfgPath := filepath.Join(repo, ".git", "config")
		orig, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, append(orig, []byte("\n[include]\n\tpath = ../sym/../evil_symlink.cfg\n")...), 0644); err != nil {
			t.Fatal(err)
		}

		if err := scanner.ValidateGitConfigForInit(repo); err == nil {
			t.Errorf("EG-RT7-07: ValidateGitConfigForInit must reject symlink target reached via ../sym/../evil_symlink.cfg")
		}
	})

	t.Run("FIFO target via ../sym/../trap.fifo", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("FIFO not supported on Windows")
		}
		repo := initRepoRT7(t)
		outside := t.TempDir()
		deepDir := filepath.Join(outside, "sub")
		if err := os.MkdirAll(deepDir, 0755); err != nil {
			t.Fatal(err)
		}
		fifoPath := filepath.Join(outside, "trap.fifo")
		if out, err := exec.Command("mkfifo", fifoPath).CombinedOutput(); err != nil {
			t.Skipf("mkfifo unavailable: %v (%s)", err, out)
		}
		unblockFIFOIfOpened(t, fifoPath)
		repoSym := filepath.Join(repo, "sym")
		if err := os.Symlink(deepDir, repoSym); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}

		cfgPath := filepath.Join(repo, ".git", "config")
		orig, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, append(orig, []byte("\n[include]\n\tpath = ../sym/../trap.fifo\n")...), 0644); err != nil {
			t.Fatal(err)
		}

		if err := scanner.ValidateGitConfigForInit(repo); err == nil {
			t.Errorf("EG-RT7-07: ValidateGitConfigForInit must reject FIFO target reached via ../sym/../trap.fifo")
		}
	})

	t.Run("oversized >1 MiB target via ../sym/../oversized.cfg", func(t *testing.T) {
		repo := initRepoRT7(t)
		outside := t.TempDir()
		deepDir := filepath.Join(outside, "sub")
		if err := os.MkdirAll(deepDir, 0755); err != nil {
			t.Fatal(err)
		}
		oversizedFile := filepath.Join(outside, "oversized.cfg")
		if err := os.WriteFile(oversizedFile, bytes.Repeat([]byte("# pad\n"), 200000), 0644); err != nil {
			t.Fatal(err)
		}
		repoSym := filepath.Join(repo, "sym")
		if err := os.Symlink(deepDir, repoSym); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}

		cfgPath := filepath.Join(repo, ".git", "config")
		orig, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, append(orig, []byte("\n[include]\n\tpath = ../sym/../oversized.cfg\n")...), 0644); err != nil {
			t.Fatal(err)
		}

		if err := scanner.ValidateGitConfigForInit(repo); err == nil {
			t.Errorf("EG-RT7-07: ValidateGitConfigForInit must reject >1 MiB target reached via ../sym/../oversized.cfg")
		}
	})

	t.Run("tilde include fails closed when UserHomeDir cannot be resolved", func(t *testing.T) {
		repo := initRepoRT7(t)
		t.Setenv("HOME", "")
		if runtime.GOOS == "windows" {
			t.Setenv("USERPROFILE", "")
		}
		cfgPath := filepath.Join(repo, ".git", "config")
		orig, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, append(orig, []byte("\n[include]\n\tpath = ~/unverified.gitconfig\n")...), 0644); err != nil {
			t.Fatal(err)
		}

		if err := scanner.ValidateGitConfigForInit(repo); err == nil {
			t.Errorf("EG-RT7-07 (Cross-check B): ValidateGitConfigForInit must fail closed when os.UserHomeDir() fails on ~/ include")
		}
	})
}

// EG-RT7-05
func TestScanDirRejectsOutOfRepoOrFIFOCoreExcludesFile(t *testing.T) {
	awsKey := "AKIA" + "1234567890ABCDEF"

	t.Run("out-of-repo core.excludesFile containing * fails closed", func(t *testing.T) {
		repo := initRepoRT7(t)
		extExcludes := filepath.Join(t.TempDir(), "global_star.ignore")
		if err := os.WriteFile(extExcludes, []byte("*\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, ".env"), []byte("AWS_KEY="+awsKey+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		runGitRT7(t, repo, "config", "--local", "core.excludesFile", filepath.ToSlash(extExcludes))

		if _, err := scanner.ScanDir(repo); err == nil {
			t.Errorf("EG-RT7-05: ScanDir must reject out-of-repo core.excludesFile")
		}
		if _, err := scanner.ScanDirWithOptions(repo, scanner.ScanOptions{NoIgnore: true}); err == nil {
			t.Errorf("EG-RT7-05: ScanDir(--no-ignore) must reject out-of-repo core.excludesFile")
		}
		if _, err := scanner.CheckConfigHygiene(repo); err == nil {
			t.Errorf("EG-RT7-05: CheckConfigHygiene must reject out-of-repo core.excludesFile")
		}
	})

	t.Run("symlinked core.excludesFile pointing to external * fails closed", func(t *testing.T) {
		repo := initRepoRT7(t)
		extExcludes := filepath.Join(t.TempDir(), "ext_star.ignore")
		if err := os.WriteFile(extExcludes, []byte("*\n"), 0644); err != nil {
			t.Fatal(err)
		}
		symExcludes := filepath.Join(repo, ".sneaky_excludes")
		if err := os.Symlink(extExcludes, symExcludes); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		runGitRT7(t, repo, "config", "--local", "core.excludesFile", ".sneaky_excludes")

		if _, err := scanner.ScanDir(repo); err == nil {
			t.Errorf("EG-RT7-05: ScanDir must reject symlinked core.excludesFile")
		}
		if err := scanner.ValidateGitConfigForInit(repo); err == nil {
			t.Errorf("EG-RT7-05: ValidateGitConfigForInit must reject symlinked core.excludesFile")
		}
	})

	t.Run("FIFO core.excludesFile and out-of-repo core.attributesFile fail closed without blocking", func(t *testing.T) {
		repoAttr := initRepoRT7(t)
		extAttr := filepath.Join(t.TempDir(), "ext.gitattributes")
		if err := os.WriteFile(extAttr, []byte("* -text\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitRT7(t, repoAttr, "config", "--local", "core.attributesFile", filepath.ToSlash(extAttr))
		if _, err := scanner.ScanDir(repoAttr); err == nil {
			t.Errorf("EG-RT7-05: ScanDir must reject out-of-repo core.attributesFile")
		}

		if runtime.GOOS == "windows" {
			t.Skip("FIFO not supported on Windows")
		}
		repo := initRepoRT7(t)
		fifoPath := filepath.Join(repo, "excludes.fifo")
		if out, err := exec.Command("mkfifo", fifoPath).CombinedOutput(); err != nil {
			t.Skipf("mkfifo unavailable: %v (%s)", err, out)
		}
		unblockFIFOIfOpened(t, fifoPath)
		if err := os.WriteFile(filepath.Join(repo, "untracked.txt"), []byte("hello\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitRT7(t, repo, "config", "--local", "core.excludesFile", "excludes.fifo")

		if _, err := scanner.ScanDir(repo); err == nil {
			t.Errorf("EG-RT7-05: ScanDir must reject FIFO core.excludesFile")
		}
		if err := scanner.ValidateGitConfigForInit(repo); err == nil {
			t.Errorf("EG-RT7-05: ValidateGitConfigForInit must reject FIFO core.excludesFile")
		}
	})

	t.Run("in-repo core.excludesFile containing * cannot hide .env or untracked secrets under ScanDir or --no-ignore", func(t *testing.T) {
		repo := initRepoRT7(t)
		inRepoExcludes := filepath.Join(repo, ".git", "sneaky_excludes")
		if err := os.WriteFile(inRepoExcludes, []byte("*\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, ".env"), []byte("APP_ENV=prod\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "leak.txt"), []byte("K="+awsKey+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitRT7(t, repo, "config", "--local", "core.excludesFile", ".git/sneaky_excludes")

		for _, noIgnore := range []bool{false, true} {
			findings, err := scanner.ScanDirWithOptions(repo, scanner.ScanOptions{NoIgnore: noIgnore})
			if err != nil {
				t.Fatalf("ScanDirWithOptions(NoIgnore=%v) failed: %v", noIgnore, err)
			}
			if !hasFindingRT7(findings, "leak.txt", "AWS-ACCESS-KEY") {
				t.Errorf("EG-RT7-05: repo-local core.excludesFile=* hid leak.txt (NoIgnore=%v): %+v", noIgnore, findings)
			}
			if !hasFindingRT7(findings, ".gitignore", "HYGIENE-ENV-NOT-IGNORED") {
				t.Errorf("EG-RT7-05: repo-local core.excludesFile=* hid unignored .env (NoIgnore=%v): %+v", noIgnore, findings)
			}
		}
	})

	t.Run("legitimate global core.excludesFile continues working in normal scan while --no-ignore scans all", func(t *testing.T) {
		repo := initRepoRT7(t)
		globalDir := t.TempDir()
		globalIgnore := filepath.Join(globalDir, "global_ignore")
		if err := os.WriteFile(globalIgnore, []byte("*.scratch\n"), 0644); err != nil {
			t.Fatal(err)
		}
		globalCfg := filepath.Join(globalDir, "gitconfig")
		if err := os.WriteFile(globalCfg, []byte("[core]\n\texcludesFile = "+filepath.ToSlash(globalIgnore)+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)

		if err := os.WriteFile(filepath.Join(repo, "local.scratch"), []byte("K="+awsKey+"\n"), 0644); err != nil {
			t.Fatal(err)
		}

		normalFindings, err := scanner.ScanDir(repo)
		if err != nil {
			t.Fatalf("ScanDir with global core.excludesFile failed: %v", err)
		}
		if hasFindingRT7(normalFindings, "local.scratch", "AWS-ACCESS-KEY") {
			t.Errorf("expected global core.excludesFile to remain honored in default ScanDir, got %+v", normalFindings)
		}

		strictFindings, err := scanner.ScanDirWithOptions(repo, scanner.ScanOptions{NoIgnore: true})
		if err != nil {
			t.Fatalf("ScanDir(--no-ignore) with global core.excludesFile failed: %v", err)
		}
		if !hasFindingRT7(strictFindings, "local.scratch", "AWS-ACCESS-KEY") {
			t.Errorf("expected ScanDir(--no-ignore) to scan local.scratch regardless of core.excludesFile, got %+v", strictFindings)
		}
	})
}

// EG-RT7-06
func TestBacktickAndTripleQuotedSecretsDetected(t *testing.T) {
	repo := initRepoRT7(t)

	sampleAWSVal := "wJalrXUt" + "nFEMI/K7MD" + "ENG/bPxRfi" + "CYEXAMPLEK" + "EY"
	sampleBearerVal := "Bearer " + "A9fK2mP7qR" + "4vW8zB3nL6" + "sX1yZ5cN8b" + "M3"
	sampleEntropyVal := "A9fK2mP7qR" + "4vW8zB3nL6" + "sX1y!5cN8b" + "M3"

	goCode := "package main\nvar (\n" +
		"\taws_secret_access_key = `" + sampleAWSVal + "`\n" +
		"\tapi_secret = `" + sampleEntropyVal + "`\n" +
		")\n"

	tsCode := "export const headers = {\n" +
		"\t`Authorization`: `" + sampleBearerVal + "`,\n" +
		"\t`client_secret`: `" + sampleEntropyVal + "`,\n" +
		"};\n"

	pyCode := "aws_secret_access_key = \"\"\"" + sampleAWSVal + "\"\"\"\n" +
		"signing_secret = '''" + sampleEntropyVal + "'''\n" +
		"headers = {\"\"\"Authorization\"\"\": \"\"\"" + sampleBearerVal + "\"\"\"}\n"

	tomlCode := "aws_secret_access_key = '''" + sampleAWSVal + "'''\n" +
		"api_token = \"\"\"" + sampleEntropyVal + "\"\"\"\n"

	composeCode := "services:\n  db:\n    image: postgres:16\n" +
		"    command: [\"sh\", \"-c\", \"app --db_" + "password=`root` && py -c 'api_" + "secret = \\\"\\\"\\\"123456\\\"\\\"\\\" '\"]\n" +
		"    environment:\n" +
		"      - POSTGRES_" + "PASSWORD=`admin`\n" +
		"      - MYSQL_" + "PASSWORD=\"\"\"123456\"\"\"\n" +
		"      - REDIS_" + "PASSWORD='''changeme'''\n"

	files := map[string]string{
		"cfg.go":             goCode,
		"client.ts":          tsCode,
		"settings.py":        pyCode,
		"config.toml":        tomlCode,
		"docker-compose.yml": composeCode,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(repo, name), []byte(body), 0644); err != nil {
			t.Fatal(err)
		}
	}

	checkExpected := func(mode string, findings []scanner.Finding) {
		t.Helper()
		want := []struct {
			file string
			rule string
		}{
			{"cfg.go", "AWS-SECRET-KEY"},
			{"cfg.go", "HIGH-ENTROPY-SECRET"},
			{"client.ts", "AUTH-HEADER-SECRET"},
			{"client.ts", "HIGH-ENTROPY-SECRET"},
			{"settings.py", "AWS-SECRET-KEY"},
			{"settings.py", "HIGH-ENTROPY-SECRET"},
			{"settings.py", "AUTH-HEADER-SECRET"},
			{"config.toml", "AWS-SECRET-KEY"},
			{"config.toml", "HIGH-ENTROPY-SECRET"},
			{"docker-compose.yml", "HYGIENE-WEAK-PASSWORD"},
		}
		for _, w := range want {
			if !hasFindingRT7(findings, w.file, w.rule) {
				t.Errorf("EG-RT7-06 (%s): expected %s in %s, got %+v", mode, w.rule, w.file, findings)
			}
		}
		weakCount := 0
		for _, f := range findings {
			if f.File == "docker-compose.yml" && f.RuleID == "HYGIENE-WEAK-PASSWORD" {
				weakCount++
			}
		}
		if weakCount < 5 {
			t.Errorf("EG-RT7-06 (%s): expected 5 HYGIENE-WEAK-PASSWORD findings in docker-compose.yml, got %d (%+v)", mode, weakCount, findings)
		}
	}

	// 1. ScanDir
	dirFindings, err := scanner.ScanDir(repo)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}
	checkExpected("ScanDir", dirFindings)

	// 2. ScanStaged
	runGitRT7(t, repo, "add", "cfg.go", "client.ts", "settings.py", "config.toml", "docker-compose.yml")
	stagedFindings, err := scanner.ScanStaged(repo)
	if err != nil {
		t.Fatalf("ScanStaged failed: %v", err)
	}
	checkExpected("ScanStaged", stagedFindings)

	// 3. ScanHistory
	runGitRT7(t, repo, "commit", "-m", "add backtick and triple-quoted fixtures")
	histFindings, err := scanner.ScanHistory(repo, 0)
	if err != nil {
		t.Fatalf("ScanHistory failed: %v", err)
	}
	checkExpected("ScanHistory", histFindings)
}
