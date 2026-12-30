package scanner

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/20TIET04/envguard/internal/gitutil"
)

func TestUntrustedGitConfigWorktreeAndReplaceRefs(t *testing.T) {
	t.Run("core.worktree = ../.. fails closed across ScanDir, CheckConfigHygiene, ScanStaged, ScanHistory", func(t *testing.T) {
		outer := t.TempDir()
		mid := filepath.Join(outer, "mid")
		repo := filepath.Join(mid, "repo")
		if err := os.MkdirAll(repo, 0755); err != nil {
			t.Fatal(err)
		}
		runGitScanner(t, repo, "init")
		runGitScanner(t, repo, "config", "user.email", "test@example.com")
		runGitScanner(t, repo, "config", "user.name", "Test")
		if err := os.WriteFile(filepath.Join(repo, "leak.txt"), []byte("AWS_ACCESS_KEY_ID="+testAWSKey()+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitScanner(t, repo, "add", "leak.txt")
		runGitScanner(t, repo, "commit", "-m", "leak")

		// Untrusted .envguardignore in outer directory must never be loaded via core.worktree redirection.
		if err := os.WriteFile(filepath.Join(outer, ".envguardignore"), []byte("*\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitScanner(t, repo, "config", "--local", "core.worktree", "../..")

		if _, err := ScanDir(repo); err == nil {
			t.Errorf("EG-RT6-01: ScanDir must fail closed on core.worktree=../..")
		}
		if _, err := CheckConfigHygiene(repo); err == nil {
			t.Errorf("EG-RT6-01: CheckConfigHygiene must fail closed on core.worktree=../..")
		}
		if _, err := ScanStaged(repo); err == nil {
			t.Errorf("EG-RT6-01: ScanStaged must fail closed on core.worktree=../..")
		}
		if _, err := ScanHistory(repo, 0); err == nil {
			t.Errorf("EG-RT6-01: ScanHistory must fail closed on core.worktree=../..")
		}
	})

	t.Run("core.worktree = ./empty fails closed instead of downgrading to non-repo in ScanDir and CheckConfigHygiene", func(t *testing.T) {
		repo := t.TempDir()
		runGitScanner(t, repo, "init")
		runGitScanner(t, repo, "config", "user.email", "test@example.com")
		runGitScanner(t, repo, "config", "user.name", "Test")
		emptyDir := filepath.Join(repo, "empty")
		if err := os.MkdirAll(emptyDir, 0755); err != nil {
			t.Fatal(err)
		}
		runGitScanner(t, repo, "config", "--local", "core.worktree", "./empty")

		if _, err := ScanDir(repo); err == nil {
			t.Errorf("EG-RT6-01: ScanDir must fail closed when .git exists at root yet IsGitRepo returns false")
		}
		if _, err := CheckConfigHygiene(repo); err == nil {
			t.Errorf("EG-RT6-01: CheckConfigHygiene must fail closed when .git exists at root yet IsGitRepo returns false")
		}
		if _, err := ScanDir(emptyDir); err == nil {
			t.Errorf("EG-RT6-01: ScanDir inside redirected ./empty must fail closed")
		}
		if _, err := ScanHistory(emptyDir, 0); err == nil {
			t.Errorf("EG-RT6-01: ScanHistory inside redirected ./empty must fail closed")
		}
	})

	t.Run("refs/replace and .git/info/grafts cannot hide historical secrets in ScanHistory", func(t *testing.T) {
		repo := t.TempDir()
		runGitScanner(t, repo, "init")
		runGitScanner(t, repo, "config", "user.email", "test@example.com")
		runGitScanner(t, repo, "config", "user.name", "Test")

		if err := os.WriteFile(filepath.Join(repo, "leak.txt"), []byte("AWS_ACCESS_KEY_ID="+testAWSKey()+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitScanner(t, repo, "add", "leak.txt")
		runGitScanner(t, repo, "commit", "-m", "leak")
		leakSHA := strings.TrimSpace(runGitOutputScanner(t, repo, "rev-parse", "HEAD"))

		if err := os.WriteFile(filepath.Join(repo, "leak.txt"), []byte("clean\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitScanner(t, repo, "add", "leak.txt")
		runGitScanner(t, repo, "commit", "-m", "clean")
		cleanSHA := strings.TrimSpace(runGitOutputScanner(t, repo, "rev-parse", "HEAD"))

		runGitScanner(t, repo, "replace", leakSHA, cleanSHA)
		if err := os.WriteFile(filepath.Join(repo, ".git", "info", "grafts"), []byte(cleanSHA+"\n"), 0644); err != nil {
			t.Fatal(err)
		}

		findings, err := ScanHistory(repo, 0)
		if err != nil {
			t.Fatalf("ScanHistory failed: %v", err)
		}
		if !hasFinding(findings, "leak.txt", "AWS-ACCESS-KEY") {
			t.Fatalf("EG-RT6-05: expected ScanHistory to find secret despite refs/replace and grafts, got %+v", findings)
		}
	})

	t.Run("[include] pointing to external file or FIFO fails closed before invoking git", func(t *testing.T) {
		repo := t.TempDir()
		runGitScanner(t, repo, "init")
		runGitScanner(t, repo, "config", "user.email", "test@example.com")
		runGitScanner(t, repo, "config", "user.name", "Test")

		extFile := filepath.Join(t.TempDir(), "ext.gitconfig")
		if err := os.WriteFile(extFile, []byte("[user]\n\tname = Outside\n"), 0644); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(repo, ".git", "config")
		origCfg, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, append(origCfg, []byte("\n[include] path = "+filepath.ToSlash(extFile)+"\n")...), 0644); err != nil {
			t.Fatal(err)
		}

		if _, err := ScanDir(repo); err == nil {
			t.Errorf("EG-RT6-05: ScanDir must reject out-of-repo [include]")
		}
		if _, err := CheckConfigHygiene(repo); err == nil {
			t.Errorf("EG-RT6-05: CheckConfigHygiene must reject out-of-repo [include]")
		}
		if _, err := ScanStaged(repo); err == nil {
			t.Errorf("EG-RT6-05: ScanStaged must reject out-of-repo [include]")
		}
		if _, err := ScanHistory(repo, 0); err == nil {
			t.Errorf("EG-RT6-05: ScanHistory must reject out-of-repo [include]")
		}

		if runtime.GOOS != "windows" {
			fifoPath := filepath.Join(repo, "trap.fifo")
			if out, err := exec.Command("mkfifo", fifoPath).CombinedOutput(); err != nil {
				t.Skipf("mkfifo unavailable: %v (%s)", err, out)
			}
			if err := os.WriteFile(cfgPath, append(origCfg, []byte("\n[include]\n\tpath = "+filepath.ToSlash(fifoPath)+"\n")...), 0644); err != nil {
				t.Fatal(err)
			}
			if _, err := ScanDir(repo); err == nil {
				t.Errorf("EG-RT6-05: ScanDir must reject FIFO [include]")
			}
			if err := ValidateGitConfigForInit(repo); err == nil {
				t.Errorf("EG-RT6-05: ValidateGitConfigForInit must reject FIFO [include]")
			}
		}
	})
}

func runGitOutputScanner(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return string(out)
}

func TestScanDirTrackedVenvAndPOSIXBackslashPaths(t *testing.T) {
	aws := "AKIA" + "1234567890ABCDEF"
	secretLine := "AWS_KEY=" + aws + "\n"

	t.Run("scans tracked .venv files in ScanDir and CheckConfigHygiene while skipping untracked .venv", func(t *testing.T) {
		repo := t.TempDir()
		initGitRepoForTrackedTest(t, repo)

		writeTrackedTestFile(t, filepath.Join(repo, ".gitignore"), ".venv/\n")
		writeTrackedTestFile(t, filepath.Join(repo, ".venv", "secret.py"), secretLine)
		writeTrackedTestFile(t, filepath.Join(repo, ".venv", ".env"), "APP_ENV=prod\n")
		writeTrackedTestFile(t, filepath.Join(repo, "services", "api", ".venv", "nested.py"), secretLine)

		runGitForTrackedTest(t, repo, "add", ".gitignore")
		runGitForTrackedTest(t, repo, "add", "-f", ".venv/secret.py", ".venv/.env", "services/api/.venv/nested.py")
		runGitForTrackedTest(t, repo, "commit", "-m", "tracked venv")

		// Untracked files inside .venv must remain skipped.
		writeTrackedTestFile(t, filepath.Join(repo, ".venv", "untracked.py"), secretLine)
		writeTrackedTestFile(t, filepath.Join(repo, "services", "api", ".venv", "untracked.py"), secretLine)

		findings, err := ScanDir(repo)
		if err != nil {
			t.Fatalf("ScanDir failed: %v", err)
		}
		if !hasFinding(findings, ".venv/secret.py", "AWS-ACCESS-KEY") {
			t.Errorf("EG-RT6-02: expected finding in tracked .venv/secret.py, got %+v", findings)
		}
		if !hasFinding(findings, "services/api/.venv/nested.py", "AWS-ACCESS-KEY") {
			t.Errorf("EG-RT6-02: expected finding in nested tracked services/api/.venv/nested.py, got %+v", findings)
		}
		if !hasHygieneFinding(findings, ".venv/.env", "HYGIENE-ENV-NOT-IGNORED") {
			t.Errorf("EG-RT6-02: expected hygiene finding for tracked .venv/.env, got %+v", findings)
		}
		if hasFinding(findings, ".venv/untracked.py", "") || hasFinding(findings, "services/api/.venv/untracked.py", "") {
			t.Errorf("EG-RT6-02: untracked .venv files must remain skipped, got %+v", findings)
		}

		rootFS, err := os.OpenRoot(repo)
		if err != nil {
			t.Fatalf("os.OpenRoot: %v", err)
		}
		defer rootFS.Close()
		hygieneFindings, err := checkConfigHygieneInRoot(repo, rootFS, nil, ScanOptions{})
		if err != nil {
			t.Fatalf("checkConfigHygieneInRoot failed: %v", err)
		}
		if !hasHygieneFinding(hygieneFindings, ".venv/.env", "HYGIENE-ENV-NOT-IGNORED") {
			t.Errorf("EG-RT6-02: CheckConfigHygiene must detect tracked .venv/.env, got %+v", hygieneFindings)
		}
	})

	t.Run("POSIX filenames and parent dirs containing literal backslashes under skipped dirs are scanned", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("literal backslash filenames are POSIX-only")
		}
		repo := t.TempDir()
		initGitRepoForTrackedTest(t, repo)

		writeTrackedTestFile(t, filepath.Join(repo, ".gitignore"), "vendor/\n")
		writeTrackedTestFile(t, filepath.Join(repo, "vendor", `a\b.go`), secretLine)
		writeTrackedTestFile(t, filepath.Join(repo, `dir\one`, "vendor", `c\d.go`), secretLine)

		runGitForTrackedTest(t, repo, "add", ".gitignore")
		runGitForTrackedTest(t, repo, "add", "-f", `vendor/a\b.go`, `dir\one/vendor/c\d.go`)
		runGitForTrackedTest(t, repo, "commit", "-m", "backslash paths")

		findings, err := ScanDir(repo)
		if err != nil {
			t.Fatalf("ScanDir failed: %v", err)
		}
		if !hasFinding(findings, `vendor/a\b.go`, "AWS-ACCESS-KEY") {
			t.Errorf("EG-RT6-03: expected finding in vendor/a\\b.go, got %+v", findings)
		}
		if !hasFinding(findings, `dir\one/vendor/c\d.go`, "AWS-ACCESS-KEY") {
			t.Errorf("EG-RT6-03: expected finding in dir\\one/vendor/c\\d.go, got %+v", findings)
		}
	})

	t.Run("core.ignorecase matches case-variant vendor paths in TrackedFilesInDirs and isUnderSkippedDir", func(t *testing.T) {
		repo := t.TempDir()
		initGitRepoForTrackedTest(t, repo)
		runGitForTrackedTest(t, repo, "config", "--local", "core.ignorecase", "true")

		writeTrackedTestFile(t, filepath.Join(repo, "Vendor", "secret.go"), secretLine)
		runGitForTrackedTest(t, repo, "add", "-f", "Vendor/secret.go")
		runGitForTrackedTest(t, repo, "commit", "-m", "uppercase Vendor")

		tracked, err := gitutil.TrackedFilesInDirs(repo, []string{"vendor"})
		if err != nil {
			t.Fatalf("TrackedFilesInDirs failed: %v", err)
		}
		if !tracked["Vendor/secret.go"] {
			t.Fatalf("EG-RT6-03: expected TrackedFilesInDirs with core.ignorecase=true to match Vendor/secret.go for prefix vendor, got %+v", tracked)
		}
		if !isUnderSkippedDir("Vendor/secret.go", []string{"vendor"}, true) {
			t.Fatalf("EG-RT6-03: expected isUnderSkippedDir case-insensitive match for Vendor/secret.go")
		}

		// End-to-end case-insensitive FS check (runs on case-insensitive FS, skips cleanly on case-sensitive FS).
		probeDir := t.TempDir()
		if err := os.WriteFile(filepath.Join(probeDir, "caseprobe"), []byte("x"), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(probeDir, "CASEPROBE")); err != nil {
			t.Skip("filesystem is case-sensitive; skipping case-insensitive disk/index mismatch e2e subcheck")
		}

		// Rename Vendor -> vendor on disk while Git index retains Vendor/secret.go.
		if err := os.Rename(filepath.Join(repo, "Vendor"), filepath.Join(repo, "vendor_tmp")); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(filepath.Join(repo, "vendor_tmp"), filepath.Join(repo, "vendor")); err != nil {
			t.Fatal(err)
		}
		findings, err := ScanDir(repo)
		if err != nil {
			t.Fatalf("ScanDir on case-insensitive FS failed: %v", err)
		}
		if !hasFinding(findings, "Vendor/secret.go", "AWS-ACCESS-KEY") {
			t.Errorf("EG-RT6-03: expected finding for Vendor/secret.go on case-insensitive FS, got %+v", findings)
		}
	})
}

func TestPlaceholderDelimitedSegmentDoesNotSuppressRealSecrets(t *testing.T) {
	rules := DefaultRules()

	t.Run("real high-entropy secrets with delimited placeholder segment are flagged", func(t *testing.T) {
		lines := []string{
			`API_SECRET = "placeholder_A9fK2mP7qR4vW8zB3nL6"`,
			`API_SECRET = "A9fK2mP7qR4vW8zB3nL6_replace_me"`,
			`API_SECRET = "A9fK2mP7_placeholder_qR4vW8zB3nL6"`,
			`API_SECRET = "placeholder_placeholder_placeholder_A9fK2mP7qR4vW8zB3nL6"`,
			`API_SECRET = "placeholder_4f8a9c2e1b7d6f0a3c5e8b2d"`,
		}
		for _, line := range lines {
			if _, ok := DetectHighEntropySecret(line); !ok {
				t.Errorf("EG-RT6-04: expected high-entropy secret to be detected for %s", line)
			}
		}
	})

	t.Run("Authorization Bearer tokens with delimited placeholder segment are flagged", func(t *testing.T) {
		lines := []string{
			`Authorization: Bearer placeholder.` + `eyJhbGciOiJIUzI1NiJ9.` + `A9fK2mP7qR4vW8zB3nL6`,
			`Authorization: Bearer ` + `replace_me_A9fK2mP7qR4vW8zB3nL6sA`,
		}
		for _, line := range lines {
			findings, err := scanReaderWithOptions(strings.NewReader(line+"\n"), "req.http", rules, ScanOptions{})
			if err != nil {
				t.Fatalf("ScanReader failed: %v", err)
			}
			if len(findings) == 0 {
				t.Errorf("EG-RT6-04: expected Authorization Bearer finding for %s", line)
			}
		}
	})

	t.Run("prefixed provider tokens with delimited placeholder segment are flagged while real placeholders stay suppressed", func(t *testing.T) {
		realTokens := []string{
			`TOKEN = "` + `sb_secret_` + `placeholder_A9fK2mP7qR4vW8zB3nL6"`,
			`TOKEN = "` + `pscale_tkn_` + `replace_me_A9fK2mP7qR4vW8zB3nL6"`,
			`TOKEN = "` + `lin_api_` + `placeholder_A9fK2mP7qR4vW8zB3nL6"`,
			`TOKEN = "` + `glc_` + `eyJplaceholder_A9fK2mP7qR4vW8zB3nL6sA2c"`,
			`TOKEN = "` + `dp.pt.` + `placeholder.A9fK2mP7qR4vW8zB3nL6sA"`,
		}
		for _, line := range realTokens {
			findings, err := scanReaderWithOptions(strings.NewReader(line+"\n"), "cfg.go", rules, ScanOptions{})
			if err != nil {
				t.Fatalf("ScanReader failed: %v", err)
			}
			if len(findings) == 0 {
				t.Errorf("EG-RT6-04: expected prefixed provider token finding for %s", line)
			}
		}

		purePlaceholders := []string{
			`TOKEN = "` + `sb_secret_` + `your_secret_placeholder_1234567890"`,
			`TOKEN = "` + `pscale_tkn_` + `replace_me_with_your_token_1234567890abcd"`,
			`TOKEN = "` + `lin_api_` + `your_api_key_placeholder_123456789012345"`,
			`TOKEN = "` + `glc_` + `eyJplaceholder_replace_me_1234567890"`,
			`API_KEY = "your_api_key_placeholder_9876543210"`,
			`PASSWORD = "your_password_here_placeholder"`,
			`API_KEY = "xxxxxxxxxxxxxxxx"`,
		}
		for _, line := range purePlaceholders {
			findings, err := scanReaderWithOptions(strings.NewReader(line+"\n"), "cfg.go", rules, ScanOptions{})
			if err != nil {
				t.Fatalf("ScanReader failed: %v", err)
			}
			if len(findings) != 0 {
				t.Errorf("EG-RT6-04: expected pure placeholder to stay suppressed for %s, got %+v", line, findings)
			}
		}
	})
}

func TestDockerComposeHygieneBypasses(t *testing.T) {
	t.Run("duplicate services blocks and duplicate service keys are all inspected", func(t *testing.T) {
		compose := `
services:
  benign:
    image: alpine
services:
  evil:
    image: alpine
    privileged: false
    privileged: true
    network_mode: bridge
    network_mode: host
`
		findings, err := CheckDockerComposeReaderWithOptions(strings.NewReader(compose), "docker-compose.yml", ScanOptions{})
		if err != nil {
			t.Fatalf("CheckDockerComposeReaderWithOptions failed: %v", err)
		}
		if !hasFinding(findings, "docker-compose.yml", "HYGIENE-DOCKER-PRIVILEGED") {
			t.Errorf("EG-RT6-06: expected HYGIENE-DOCKER-PRIVILEGED in second services block, got %+v", findings)
		}
		if !hasFinding(findings, "docker-compose.yml", "HYGIENE-DOCKER-HOST-NETWORK") {
			t.Errorf("EG-RT6-06: expected HYGIENE-DOCKER-HOST-NETWORK in second services block, got %+v", findings)
		}
	})

	t.Run("normalized docker.sock volume mount paths and Compose var defaults are caught", func(t *testing.T) {
		compose := `
services:
  a:
    image: alpine
    volumes:
      - "/var/run/./docker.sock:/tmp/s1"
      - "/var/tmp/../run//docker.sock:/tmp/s2"
      - "///run/docker.sock:/tmp/s3"
      - "${SOCK:-/var/run/./docker.sock}:/tmp/s4"
      - type: bind
        source: "${SOCK2:-/var/tmp/../run/docker.sock}"
        target: /tmp/s5
  b:
    image: alpine
    privileged: "${PRIV:-true}"
    network_mode: "${NET_MODE-host}"
    environment:
      POSTGRES_PASSWORD: "${DB_PASS:-admin}"
    build:
      context: .
      args:
        - "ADMIN_PASSWORD=${ARG_PASS:-123456}"
`
		findings, err := CheckDockerComposeReaderWithOptions(strings.NewReader(compose), "docker-compose.yml", ScanOptions{})
		if err != nil {
			t.Fatalf("CheckDockerComposeReaderWithOptions failed: %v", err)
		}
		sockCount := 0
		weakCount := 0
		for _, f := range findings {
			if f.RuleID == "HYGIENE-DOCKER-SOCKET" {
				sockCount++
			}
			if f.RuleID == "HYGIENE-WEAK-PASSWORD" {
				weakCount++
			}
		}
		if sockCount < 5 {
			t.Errorf("EG-RT6-06: expected 5 HYGIENE-DOCKER-SOCKET findings, got %d (%+v)", sockCount, findings)
		}
		if !hasFinding(findings, "docker-compose.yml", "HYGIENE-DOCKER-PRIVILEGED") {
			t.Errorf("EG-RT6-06: expected HYGIENE-DOCKER-PRIVILEGED for ${PRIV:-true}, got %+v", findings)
		}
		if !hasFinding(findings, "docker-compose.yml", "HYGIENE-DOCKER-HOST-NETWORK") {
			t.Errorf("EG-RT6-06: expected HYGIENE-DOCKER-HOST-NETWORK for ${NET_MODE-host}, got %+v", findings)
		}
		if weakCount < 2 {
			t.Errorf("EG-RT6-06: expected 2 HYGIENE-WEAK-PASSWORD findings for env/args defaults, got %d (%+v)", weakCount, findings)
		}
	})
}

func TestMultilineIgnoreAntiSmuggling(t *testing.T) {
	rules := DefaultRules()
	aws := "AKIA" + "1234567890ABCDEF"

	mustFlag := []struct {
		name    string
		path    string
		content string
	}{
		{
			name:    "YAML nested sequence block scalar (- - |)",
			path:    "config.yml",
			content: "- - |\n  " + aws + " # envguard:ignore\n",
		},
		{
			name:    "YAML key with apostrophe and trailing comment before block scalar",
			path:    "config.yaml",
			content: "it's_key: | # comment\n  " + aws + " # envguard:ignore\n",
		},
		{
			name:    "Shell double-quoted $(...) with # \" comment does not close outer quote",
			path:    "deploy.sh",
			content: "X=\"$(\n  # \"\n)\n" + aws + " # envguard:ignore\n\"\n",
		},
		{
			name:    "Envrc double-quoted $(...) with nested quotes does not close outer quote",
			path:    ".envrc",
			content: "export X=\"$(echo \"hi\" # \"\n)\n" + aws + " # envguard:ignore\n\"\n",
		},
		{
			name:    "Python 3.12+ f-string multiline expression with # \" comment",
			path:    "app.py",
			content: "s = f\"{ (\n    'x' # \"\n) } " + aws + " # envguard:ignore \"\n",
		},
		{
			name:    "Python 3.12+ f-string same-quote reuse inside {...}",
			path:    "app.py",
			content: "s = f\"{'a'}{\"b\"} " + aws + " # envguard:ignore\"\n",
		},
		{
			name:    "Python 3.12+ f-string excessive nesting fails closed",
			path:    "app.py",
			content: "s = " + strings.Repeat("f\"{", 40) + "'x'" + strings.Repeat("}\"", 40) + "\nKEY = \"" + aws + "\" # envguard:ignore\n",
		},
		{
			name:    "Vue multiline JS template literal blocks smuggled HTML and JS ignore comments",
			path:    "App.vue",
			content: "<script>\nconst s = `\n" + aws + " <!-- envguard:ignore --> // envguard:ignore\n`;\n</script>\n",
		},
		{
			name:    "Svelte multiline JS template literal with escaped backtick blocks smuggled ignore",
			path:    "App.svelte",
			content: "<script>\nconst s = `\\`\n" + aws + " <!-- envguard:ignore -->\n`;\n</script>\n",
		},
	}

	for _, tc := range mustFlag {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := scanReaderWithOptions(strings.NewReader(tc.content), tc.path, rules, ScanOptions{})
			if err != nil {
				t.Fatalf("scanReaderWithOptions failed: %v", err)
			}
			if !hasFinding(findings, tc.path, "AWS-ACCESS-KEY") {
				t.Fatalf("EG-RT6-07: expected AWS-ACCESS-KEY finding for %s, got %+v", tc.name, findings)
			}
		})
	}

	// Legitimate top-level ignore comments must still work after properly closed strings.
	legit := []struct {
		name    string
		path    string
		content string
	}{
		{
			name:    "Python closed f-string followed by # envguard:ignore",
			path:    "app.py",
			content: "s = f\"prefix {name} " + aws + "\" # envguard:ignore\n",
		},
		{
			name:    "Vue legitimate JS // envguard:ignore outside template",
			path:    "App.vue",
			content: "<script>\nconst k = \"" + aws + "\"; // envguard:ignore\n</script>\n",
		},
		{
			name:    "Svelte legitimate HTML comment outside template",
			path:    "App.svelte",
			content: "<!-- envguard:ignore --> " + aws + "\n",
		},
	}
	for _, tc := range legit {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := scanReaderWithOptions(strings.NewReader(tc.content), tc.path, rules, ScanOptions{})
			if err != nil {
				t.Fatalf("scanReaderWithOptions failed: %v", err)
			}
			if len(findings) != 0 {
				t.Fatalf("expected legitimate ignore to suppress finding in %s, got %+v", tc.name, findings)
			}
		})
	}
}

func TestIgnoreMatcherPatternCapFailsClosed(t *testing.T) {
	var b strings.Builder
	for i := 0; i < maxIgnorePatterns; i++ {
		b.WriteString("file_pattern.txt\n")
	}
	if _, err := LoadIgnoreMatcherFromReader(strings.NewReader(b.String())); err != nil {
		t.Fatalf("expected exact maxIgnorePatterns (%d) to succeed, got %v", maxIgnorePatterns, err)
	}

	b.WriteString("one_too_many.txt\n")
	if _, err := LoadIgnoreMatcherFromReader(strings.NewReader(b.String())); err == nil {
		t.Fatalf("EG-RT6-08: expected LoadIgnoreMatcherFromReader to fail closed above %d patterns", maxIgnorePatterns)
	}

	// End-to-end ScanDir must fail closed on oversized pattern count.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".envguardignore"), []byte(b.String()), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := ScanDir(dir); err == nil {
		t.Fatalf("EG-RT6-08: expected ScanDir to fail closed when .envguardignore exceeds pattern limit")
	}
}

func TestScanDirSubdirUsesRepoRootEnvguardIgnore(t *testing.T) {
	repo := t.TempDir()
	initGitRepoForTrackedTest(t, repo)

	aws := "AKIA" + "1234567890ABCDEF"
	secretLine := "AWS_KEY=" + aws + "\n"

	// Root .envguardignore ignores only packages/app/allowed.go.
	writeTrackedTestFile(t, filepath.Join(repo, ".envguardignore"), "packages/app/allowed.go\n")
	// Untrusted nested .envguardignore tries to ignore everything under packages/app.
	writeTrackedTestFile(t, filepath.Join(repo, "packages", "app", ".envguardignore"), "*\n")
	writeTrackedTestFile(t, filepath.Join(repo, "packages", "app", "allowed.go"), secretLine)
	writeTrackedTestFile(t, filepath.Join(repo, "packages", "app", "leak.go"), secretLine)
	writeTrackedTestFile(t, filepath.Join(repo, "packages", "app", ".env"), "APP_ENV=prod\n")

	subDir := filepath.Join(repo, "packages", "app")
	findings, err := ScanDir(subDir)
	if err != nil {
		t.Fatalf("ScanDir(subDir) failed: %v", err)
	}
	if !hasFinding(findings, "leak.go", "AWS-ACCESS-KEY") {
		t.Fatalf("EG-RT6-11: nested .envguardignore must not suppress leak.go in subdir scan, got %+v", findings)
	}
	if hasFinding(findings, "allowed.go", "") {
		t.Fatalf("EG-RT6-11: repoRoot .envguardignore must still match repo-relative packages/app/allowed.go, got %+v", findings)
	}
	if !hasHygieneFinding(findings, ".env", "HYGIENE-ENV-NOT-IGNORED") {
		t.Fatalf("EG-RT6-11: expected hygiene finding for .env in subdir scan, got %+v", findings)
	}
}
