package scanner

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestV164N1CircularYAMLNoStackOverflow(t *testing.T) {
	// Exact 44-byte circular YAML payload.
	circular := "services:\n  a:\n    command: &loop [ *loop ]\n"
	if len(circular) != 44 {
		t.Fatalf("expected 44-byte payload, got %d", len(circular))
	}

	cases := []struct {
		name    string
		content string
	}{
		{"circular command 44B", circular},
		{"circular entrypoint", "services:\n  a:\n    entrypoint: &loop [ *loop ]\n"},
		{"circular healthcheck test", "services:\n  a:\n    healthcheck:\n      test: &loop [ *loop ]\n"},
		{"circular merge key", "x-a: &a\n  <<: *a\n  privileged: true\nservices:\n  app:\n    <<: *a\n"},
		{"deep nested command sequence", "services:\n  a:\n    command: " + strings.Repeat("[", 45) + `"DB_PASSWORD=admin"` + strings.Repeat("]", 45) + "\n"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			_, err := CheckDockerComposeReader(strings.NewReader(tc.content), "docker-compose.yml")
			elapsed := time.Since(start)
			if err != nil {
				t.Fatalf("CheckDockerComposeReader returned error: %v", err)
			}
			if elapsed > time.Second {
				t.Fatalf("circular/deep YAML took too long: %v", elapsed)
			}
		})
	}
}

func TestV164N2YAMLMergeKeyDAGBomb(t *testing.T) {
	buildBomb := func(depth int, withPrivileged bool) string {
		var b strings.Builder
		b.WriteString("x-a0: &a0\n")
		b.WriteString("  k0: v0\n")
		if withPrivileged {
			b.WriteString("  privileged: true\n")
		}
		for i := 1; i <= depth; i++ {
			fmt.Fprintf(&b, "x-a%d: &a%d\n  <<: [*a%d, *a%d]\n", i, i, i-1, i-1)
		}
		fmt.Fprintf(&b, "services:\n  app:\n    <<: *a%d\n", depth)
		return b.String()
	}

	t.Run("depth 25 merge bomb finishes under 1s and preserves detection", func(t *testing.T) {
		yamlBomb := buildBomb(25, true)
		start := time.Now()
		findings, err := CheckDockerComposeReader(strings.NewReader(yamlBomb), "docker-compose.yml")
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("CheckDockerComposeReader failed: %v", err)
		}
		if elapsed >= time.Second {
			t.Fatalf("depth-25 YAML merge bomb took %v, expected < 1s", elapsed)
		}
		if !hasRule(findings, "HYGIENE-DOCKER-PRIVILEGED") {
			t.Fatalf("expected inherited HYGIENE-DOCKER-PRIVILEGED to still be detected, got %+v", findings)
		}
	})

	t.Run("depth 30 diamond DAG bomb finishes under 1s", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("x-a0: &a0\n  k0: v0\n")
		b.WriteString("x-b0: &b0\n  k1: v1\n")
		for i := 1; i <= 30; i++ {
			fmt.Fprintf(&b, "x-a%d: &a%d\n  <<: [*a%d, *b%d]\n", i, i, i-1, i-1)
			fmt.Fprintf(&b, "x-b%d: &b%d\n  <<: [*a%d, *b%d]\n", i, i, i-1, i-1)
		}
		b.WriteString("services:\n  app:\n    <<: [*a30, *b30]\n")

		start := time.Now()
		_, err := CheckDockerComposeReader(strings.NewReader(b.String()), "docker-compose.yml")
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("CheckDockerComposeReader failed: %v", err)
		}
		if elapsed >= time.Second {
			t.Fatalf("depth-30 diamond DAG bomb took %v, expected < 1s", elapsed)
		}
	})
}

func TestV164N3RootSymlinkRejected(t *testing.T) {
	realDir := t.TempDir()
	realFile := filepath.Join(realDir, "leak.txt")
	if err := os.WriteFile(realFile, []byte("AWS_KEY="+testAWSKey()+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	linkBase := t.TempDir()
	linkDir := filepath.Join(linkBase, "sym_dir")
	if err := os.Symlink(realDir, linkDir); err != nil {
		t.Skipf("symlinks not supported: %v", err)
	}
	linkFile := filepath.Join(linkBase, "sym_file.txt")
	if err := os.Symlink(realFile, linkFile); err != nil {
		t.Fatal(err)
	}

	for _, target := range []string{linkDir, linkDir + string(filepath.Separator), linkFile} {
		findings, err := ScanDir(target)
		if err == nil {
			t.Fatalf("ScanDir(%q) succeeded with %d findings, expected symlink security error", target, len(findings))
		}
		if !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Fatalf("ScanDir(%q) error = %v, expected error mentioning symlink", target, err)
		}
	}

	if _, err := CheckConfigHygiene(linkDir); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("CheckConfigHygiene(%q) = %v, expected symlink security error", linkDir, err)
	}
}

func TestV164N4MultilineScalarsFallback(t *testing.T) {
	compose := strings.Join([]string{
		"services:",
		"  app:",
		"    volumes:",
		`      - "/var/run/\`,
		`        docker.sock:/sock"`,
		"    environment:",
		`      - "DB_PASSWORD=`,
		`        admin"`,
		"      - |",
		"        MYSQL_PASSWORD=",
		"        root",
		"    command:",
		`      - "/run/\`,
		`        docker.sock"`,
		`      - "REDIS_PASSWORD=`,
		`        redis"`,
	}, "\n") + "\n"

	findings, err := CheckDockerComposeReader(strings.NewReader(compose), "docker-compose.yml")
	if err != nil {
		t.Fatalf("CheckDockerComposeReader failed: %v", err)
	}

	type want struct {
		line   int
		ruleID string
	}
	expected := []want{
		{4, "HYGIENE-DOCKER-SOCKET"},
		{7, "HYGIENE-WEAK-PASSWORD"},
		{9, "HYGIENE-WEAK-PASSWORD"},
		{13, "HYGIENE-DOCKER-SOCKET"},
		{15, "HYGIENE-WEAK-PASSWORD"},
	}

	got := make(map[want]int)
	for _, f := range findings {
		got[want{f.Line, f.RuleID}]++
	}
	for _, w := range expected {
		if got[w] != 1 {
			t.Errorf("expected 1 finding at %+v, got %d (all: %+v)", w, got[w], findings)
		}
	}
}

func TestV164N5HealthcheckInspection(t *testing.T) {
	compose := strings.Join([]string{
		"services:",
		"  db:",
		"    healthcheck:",
		`      test: ["CMD-SHELL", "PGPASSWORD=postgres pg_isready -U postgres"]`,
		"  monitor:",
		"    healthcheck:",
		`      test: "curl --unix-socket /var/run/docker.sock http://localhost/_ping"`,
		"  ignored:",
		"    healthcheck:",
		`      test: "DB_PASSWORD=admin" # envguard:ignore:HYGIENE-WEAK-PASSWORD`,
	}, "\n") + "\n"

	findings, err := CheckDockerComposeReaderWithOptions(strings.NewReader(compose), "docker-compose.yml", ScanOptions{})
	if err != nil {
		t.Fatalf("CheckDockerComposeReaderWithOptions failed: %v", err)
	}

	if len(findings) != 2 {
		t.Fatalf("expected 2 findings (healthcheck weak pass + docker.sock), got %d: %+v", len(findings), findings)
	}
	if !hasRule(findings, "HYGIENE-WEAK-PASSWORD") || !hasRule(findings, "HYGIENE-DOCKER-SOCKET") {
		t.Fatalf("expected HYGIENE-WEAK-PASSWORD and HYGIENE-DOCKER-SOCKET, got %+v", findings)
	}

	forced, err := CheckDockerComposeReaderWithOptions(strings.NewReader(compose), "docker-compose.yml", ScanOptions{NoIgnore: true})
	if err != nil {
		t.Fatalf("CheckDockerComposeReaderWithOptions(NoIgnore) failed: %v", err)
	}
	if len(forced) != 3 {
		t.Fatalf("expected 3 findings with NoIgnore=true, got %d: %+v", len(forced), forced)
	}
}

func TestV164N6ComposeExposedPortInterpolation(t *testing.T) {
	if h, p, tgt := parseComposeShortPort("${DB_PORT:-5432}:5432"); h != "" || p != "5432" || tgt != "5432" {
		t.Errorf("parseComposeShortPort(${DB_PORT:-5432}:5432) = (%q, %q, %q), want (\"\", \"5432\", \"5432\")", h, p, tgt)
	}
	if h, p, tgt := parseComposeShortPort("${BIND_IP:-0.0.0.0}:8080:80"); h != "0.0.0.0" || p != "8080" || tgt != "80" {
		t.Errorf("parseComposeShortPort(${BIND_IP:-0.0.0.0}:8080:80) = (%q, %q, %q), want (\"0.0.0.0\", \"8080\", \"80\")", h, p, tgt)
	}
	if h, p, tgt := parseComposeShortPort("${BIND_IP-127.0.0.1}:${DB_PORT-5432}:5432"); h != "127.0.0.1" || p != "5432" || tgt != "5432" {
		t.Errorf("parseComposeShortPort(${BIND_IP-127.0.0.1}:${DB_PORT-5432}:5432) = (%q, %q, %q)", h, p, tgt)
	}

	compose := strings.Join([]string{
		"services:",
		"  app:",
		"    ports:",
		`      - "${DB_PORT:-5432}:5432"`,
		`      - "${BIND_IP:-0.0.0.0}:8080:80"`,
		`      - "${BIND_IP-0.0.0.0}:9000:9000"`,
		`      - "${REDIS_PORT-6379}:${REDIS_TARGET-6379}"`,
		`      - "${BIND_IP:-127.0.0.1}:5432:5432"`,
		`      - "[${BIND_IP:-::1}]:6379:6379"`,
		`      - "${WEB_PORT:-8080}:80"`,
		"      - host_ip: ${BIND_IP:-0.0.0.0}",
		"        published: 8081",
		"        target: 81",
	}, "\n") + "\n"

	findings, err := CheckDockerComposeReader(strings.NewReader(compose), "docker-compose.yml")
	if err != nil {
		t.Fatalf("CheckDockerComposeReader failed: %v", err)
	}

	wantLines := map[int]bool{4: true, 5: true, 6: true, 7: true, 11: true}
	if len(findings) != len(wantLines) {
		t.Fatalf("expected %d exposed port findings, got %d: %+v", len(wantLines), len(findings), findings)
	}
	for _, f := range findings {
		if f.RuleID != "HYGIENE-DOCKER-EXPOSED-PORT" || !wantLines[f.Line] {
			t.Errorf("unexpected finding: %+v", f)
		}
	}
}

func TestV164N7FlowMappingServiceIgnore(t *testing.T) {
	compose := strings.Join([]string{
		"services:",
		"  all_ignored: { privileged: true, network_mode: host } # envguard:ignore",
		"  scoped_ignored: { privileged: true, network_mode: host } # envguard:ignore:HYGIENE-DOCKER-PRIVILEGED",
		"  nested_ignored: { volumes: [\"/var/run/docker.sock:/var/run/docker.sock\"], ports: [\"0.0.0.0:8080:80\"], environment: { DB_PASSWORD: admin } } # envguard:ignore",
	}, "\n") + "\n"

	defaultFindings, err := CheckDockerComposeReaderWithOptions(strings.NewReader(compose), "docker-compose.yml", ScanOptions{})
	if err != nil {
		t.Fatalf("CheckDockerComposeReaderWithOptions(default) failed: %v", err)
	}
	if len(defaultFindings) != 1 || defaultFindings[0].Line != 3 || defaultFindings[0].RuleID != "HYGIENE-DOCKER-HOST-NETWORK" {
		t.Fatalf("expected only line 3 HYGIENE-DOCKER-HOST-NETWORK with default options, got %+v", defaultFindings)
	}

	forcedFindings, err := CheckDockerComposeReaderWithOptions(strings.NewReader(compose), "docker-compose.yml", ScanOptions{NoIgnore: true})
	if err != nil {
		t.Fatalf("CheckDockerComposeReaderWithOptions(NoIgnore) failed: %v", err)
	}
	if len(forcedFindings) != 7 {
		t.Fatalf("expected all 7 findings when NoIgnore=true, got %d: %+v", len(forcedFindings), forcedFindings)
	}
}

func TestV164N8StagedColonPrefixedFilename(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows NTFS does not permit ':' in filenames")
	}
	repo := initScannerRepo(t)
	aws := testAWSKey()

	for _, name := range []string{"0:secret.txt", "1:secret.txt", "2:secret.txt", "3:secret.txt"} {
		if err := os.WriteFile(filepath.Join(repo, name), []byte("AWS_KEY="+aws+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		runGitScanner(t, repo, "add", "--", name)
	}

	findings, err := ScanStaged(repo)
	if err != nil {
		t.Fatalf("ScanStaged failed on colon-prefixed files: %v", err)
	}
	found := make(map[string]bool)
	for _, f := range findings {
		if f.RuleID == "AWS-ACCESS-KEY" {
			found[f.File] = true
		}
	}
	for _, name := range []string{"0:secret.txt", "1:secret.txt", "2:secret.txt", "3:secret.txt"} {
		if !found[name] {
			t.Errorf("expected AWS-ACCESS-KEY in staged file %q, findings=%+v", name, findings)
		}
	}
}

func TestV164HistoryTabPaths(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows NTFS does not permit tab characters in filenames")
	}
	repo := initScannerRepo(t)
	aws := testAWSKey()

	tabDir := filepath.Join(repo, "svc\t1")
	if err := os.MkdirAll(tabDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tabDir, ".env"), []byte("DEBUG=true\nAWS_KEY="+aws+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	compose := "services:\n  api:\n    privileged: true\n    volumes:\n      - /run/docker.sock:/run/docker.sock\n"
	if err := os.WriteFile(filepath.Join(tabDir, "docker-compose.yml"), []byte(compose), 0644); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, repo, "add", ".")
	runGitScanner(t, repo, "commit", "-m", "add tabbed paths")
	runGitScanner(t, repo, "rm", "-r", "--", "svc\t1")
	runGitScanner(t, repo, "commit", "-m", "delete tabbed paths")

	findings, err := ScanHistory(repo, 0)
	if err != nil {
		t.Fatalf("ScanHistory failed: %v", err)
	}

	type key struct {
		file   string
		ruleID string
	}
	got := make(map[key]bool)
	for _, f := range findings {
		got[key{f.File, f.RuleID}] = true
	}

	required := []key{
		{"svc\t1/.env", "HYGIENE-HISTORY-ENV-FILE"},
		{"svc\t1/.env", "HYGIENE-DEBUG-ENABLED"},
		{"svc\t1/.env", "AWS-ACCESS-KEY"},
		{"svc\t1/docker-compose.yml", "HYGIENE-DOCKER-PRIVILEGED"},
		{"svc\t1/docker-compose.yml", "HYGIENE-DOCKER-SOCKET"},
	}
	for _, req := range required {
		if !got[req] {
			t.Errorf("missing expected history finding %+v; got %+v", req, findings)
		}
	}
}

func TestV164NULPaddingAndPNGPolyglotTextExtensions(t *testing.T) {
	var warnBuf bytes.Buffer
	oldWriter := WarningWriter
	WarningWriter = &warnBuf
	t.Cleanup(func() { WarningWriter = oldWriter })

	dir := t.TempDir()
	aws := testAWSKey()

	// >45% NUL padding in a .txt file.
	nul45 := append(bytes.Repeat([]byte{0x00}, 60), []byte("AWS_KEY="+aws+"\n")...)
	if err := os.WriteFile(filepath.Join(dir, "nul45.txt"), nul45, 0644); err != nil {
		t.Fatal(err)
	}

	// PNG header polyglot in a .js file.
	pngHeader := []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 'I', 'H', 'D', 'R'}
	polyglotJS := append(append([]byte{}, pngHeader...), []byte("\nconst apiKey = \""+aws+"\";\n")...)
	if err := os.WriteFile(filepath.Join(dir, "png_polyglot.js"), polyglotJS, 0644); err != nil {
		t.Fatal(err)
	}

	// True binary files must continue to be skipped cleanly with 0 findings.
	realPNG := append(append([]byte{}, pngHeader...), []byte("AWS_KEY="+aws+"\n")...)
	if err := os.WriteFile(filepath.Join(dir, "real.png"), realPNG, 0644); err != nil {
		t.Fatal(err)
	}
	realBin := append(bytes.Repeat([]byte{0x00, 0xFF, 0x01, 0x02}, 40), []byte("AWS_KEY="+aws+"\n")...)
	if err := os.WriteFile(filepath.Join(dir, "real.bin"), realBin, 0644); err != nil {
		t.Fatal(err)
	}

	findings, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}

	found := make(map[string]bool)
	for _, f := range findings {
		if f.RuleID == "AWS-ACCESS-KEY" {
			found[f.File] = true
		}
	}
	if !found["nul45.txt"] {
		t.Errorf("expected AWS-ACCESS-KEY in nul45.txt, findings=%+v", findings)
	}
	if !found["png_polyglot.js"] {
		t.Errorf("expected AWS-ACCESS-KEY in png_polyglot.js, findings=%+v", findings)
	}
	if found["real.png"] || found["real.bin"] {
		t.Errorf("expected real binary files (.png, .bin) to be skipped, findings=%+v", findings)
	}

	warnText := warnBuf.String()
	if !strings.Contains(warnText, "nul45.txt") || !strings.Contains(warnText, "png_polyglot.js") {
		t.Errorf("expected stderr warnings for nul45.txt and png_polyglot.js, got %q", warnText)
	}
	if strings.Contains(warnText, "real.png") || strings.Contains(warnText, "real.bin") {
		t.Errorf("did not expect warnings for true binary files, got %q", warnText)
	}
}

func TestV164Unified5MBLimitsAndBaselineLstat(t *testing.T) {
	var warnBuf bytes.Buffer
	oldWriter := WarningWriter
	WarningWriter = &warnBuf
	t.Cleanup(func() { WarningWriter = oldWriter })

	dir := t.TempDir()
	aws := testAWSKey()

	// Oversized .envguardignore (>5MB) listing leak.go must not be loaded (fail closed).
	bigIgnore := append([]byte("leak.go\n"), bytes.Repeat([]byte("# pad\n"), (maxFileSizeBytes/6)+500)...)
	if err := os.WriteFile(filepath.Join(dir, ".envguardignore"), bigIgnore, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "leak.go"), []byte("package main\nvar k = \""+aws+"\"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	// Oversized .env (>5MB) must be skipped safely by hygiene checks without OOM.
	bigEnv := append([]byte("DEBUG=true\n"), bytes.Repeat([]byte("A=1\n"), (maxFileSizeBytes/4)+500)...)
	bigEnvPath := filepath.Join(dir, ".env")
	if err := os.WriteFile(bigEnvPath, bigEnv, 0644); err != nil {
		t.Fatal(err)
	}

	findings, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}
	if !hasRule(findings, "AWS-ACCESS-KEY") {
		t.Fatalf("oversized .envguardignore must not suppress leak.go: %+v", findings)
	}
	if !hasRule(findings, "SCAN-FILE-TOO-LARGE") {
		t.Fatalf("expected SCAN-FILE-TOO-LARGE for oversized .env: %+v", findings)
	}
	if keys, pErr := parseEnvKeys(bigEnvPath); len(keys) != 0 || !errors.Is(pErr, errFileTooLarge) {
		t.Fatalf("expected parseEnvKeys to skip oversized .env with errFileTooLarge, got (%d keys, %v)", len(keys), pErr)
	}

	// LoadBaseline and WriteBaseline must reject symlinks and >5MB files.
	outside := t.TempDir()
	targetBase := filepath.Join(outside, "target.json")
	if err := os.WriteFile(targetBase, []byte("keep-original"), 0644); err != nil {
		t.Fatal(err)
	}
	symBase := filepath.Join(dir, "sym-baseline.json")
	if err := os.Symlink(targetBase, symBase); err == nil {
		if err := WriteBaseline(symBase, findings); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
			t.Errorf("expected WriteBaseline to reject symlink, got %v", err)
		}
		if got, _ := os.ReadFile(targetBase); string(got) != "keep-original" {
			t.Errorf("WriteBaseline modified symlink target: %q", string(got))
		}
		if _, err := LoadBaseline(symBase); err == nil {
			t.Errorf("expected LoadBaseline to reject symlink")
		}
	}

	bigBase := filepath.Join(dir, "big-baseline.json")
	if err := os.WriteFile(bigBase, bytes.Repeat([]byte(" "), maxFileSizeBytes+1024), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBaseline(bigBase); err == nil {
		t.Errorf("expected LoadBaseline to reject oversized baseline file")
	}

	// Staged oversized .envguardignore must return an error rather than buffering >5MB.
	repo := initScannerRepo(t)
	if err := os.WriteFile(filepath.Join(repo, ".envguardignore"), bigIgnore, 0644); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, repo, "add", ".envguardignore")
	if _, err := ScanStaged(repo); err == nil {
		t.Errorf("expected ScanStaged to fail on oversized staged .envguardignore")
	}
}

func TestV164EnvDebugVariants(t *testing.T) {
	content := strings.Join([]string{
		`DEBUG="true"`,
		`DEBUG='true'`,
		`export DEBUG=true`,
		`DEBUG=true#comment`,
		`APP_DEBUG=true`,
		`export MY_SERVICE_DEBUG='1' # inline comment`,
		`DEBUG="true"#comment`,
		`DEBUG=false`,
		`DEBUG_LEVEL=1`,
		`NODE_DEBUG=http`,
		`FOO_DEBUG="true#notcomment"`,
	}, "\n") + "\n"

	findings, err := checkUnsafeEnvFlagsReaderWithOptions(strings.NewReader(content), ".env", ScanOptions{})
	if err != nil {
		t.Fatalf("checkUnsafeEnvFlagsReaderWithOptions failed: %v", err)
	}

	wantLines := map[int]bool{1: true, 2: true, 3: true, 4: true, 5: true, 6: true, 7: true}
	if len(findings) != len(wantLines) {
		t.Fatalf("expected %d HYGIENE-DEBUG-ENABLED findings, got %d: %+v", len(wantLines), len(findings), findings)
	}
	for _, f := range findings {
		if f.RuleID != "HYGIENE-DEBUG-ENABLED" || !wantLines[f.Line] {
			t.Errorf("unexpected finding: %+v", f)
		}
	}
}

func TestV164RunDockerSockShortAndLong(t *testing.T) {
	compose := strings.Join([]string{
		"services:",
		"  short_svc:",
		"    volumes:",
		"      - /run/docker.sock:/run/docker.sock",
		"  long_source:",
		"    volumes:",
		"      - type: bind",
		"        source: /run/docker.sock",
		"        target: /tmp/sock",
		"  long_target:",
		"    volumes:",
		"      - type: bind",
		"        source: /tmp/sock",
		"        target: /run/docker.sock",
	}, "\n") + "\n"

	findings, err := CheckDockerComposeReader(strings.NewReader(compose), "docker-compose.yml")
	if err != nil {
		t.Fatalf("CheckDockerComposeReader failed: %v", err)
	}
	if len(findings) != 3 {
		t.Fatalf("expected 3 HYGIENE-DOCKER-SOCKET findings for /run/docker.sock, got %d: %+v", len(findings), findings)
	}
	for _, f := range findings {
		if f.RuleID != "HYGIENE-DOCKER-SOCKET" || f.Match != "/run/docker.sock" {
			t.Errorf("unexpected docker socket finding: %+v", f)
		}
	}
}

func TestV164NonGitGitignoreNegationAndDirPrefix(t *testing.T) {
	dir := t.TempDir()

	// Root .gitignore ignores .env* then negates !.env, and ignores backend/.
	gitignore := ".env*\n!.env\nbackend/\n"
	if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(gitignore), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("FOO=bar\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env.local"), []byte("FOO=bar\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "backend", "nested"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "backend", ".env"), []byte("FOO=bar\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "backend", "nested", ".env"), []byte("FOO=bar\n"), 0644); err != nil {
		t.Fatal(err)
	}

	findings, err := CheckConfigHygiene(dir)
	if err != nil {
		t.Fatalf("CheckConfigHygiene failed: %v", err)
	}

	var unignored []string
	for _, f := range findings {
		if f.RuleID == "HYGIENE-ENV-NOT-IGNORED" {
			unignored = append(unignored, f.Match)
		}
	}
	if len(unignored) != 1 || unignored[0] != ".env" {
		t.Fatalf("expected only negated .env to be flagged (and .env.local + backend/**/.env ignored), got %v (all=%+v)", unignored, findings)
	}
}

func TestV164ForceTrackedEnvFixHint(t *testing.T) {
	repo := initScannerRepo(t)
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte(".env\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte("FOO=bar\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, repo, "add", ".gitignore")
	runGitScanner(t, repo, "add", "-f", ".env")
	runGitScanner(t, repo, "commit", "-m", "force track .env")

	findings, err := CheckConfigHygiene(repo)
	if err != nil {
		t.Fatalf("CheckConfigHygiene failed: %v", err)
	}
	var envFinding *Finding
	for i := range findings {
		if findings[i].RuleID == "HYGIENE-ENV-NOT-IGNORED" {
			envFinding = &findings[i]
			break
		}
	}
	if envFinding == nil {
		t.Fatalf("expected HYGIENE-ENV-NOT-IGNORED for force-tracked .env, got %+v", findings)
	}
	if !strings.Contains(envFinding.FixHint, "git rm --cached .env") {
		t.Fatalf("expected FixHint to advise 'git rm --cached .env', got %q", envFinding.FixHint)
	}
}

func TestV164SingleFileScanDisplaysFilename(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "nested")
	if err := os.MkdirAll(sub, 0755); err != nil {
		t.Fatal(err)
	}

	txtPath := filepath.Join(sub, "creds.txt")
	if err := os.WriteFile(txtPath, []byte("AWS_KEY="+testAWSKey()+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	findings, err := ScanDir(txtPath)
	if err != nil {
		t.Fatalf("ScanDir(single file) failed: %v", err)
	}
	if len(findings) != 1 || findings[0].File != "creds.txt" || findings[0].Line != 1 {
		t.Fatalf("expected single finding with File=creds.txt Line=1, got %+v", findings)
	}

	composePath := filepath.Join(sub, "docker-compose.yml")
	if err := os.WriteFile(composePath, []byte("services:\n  api:\n    privileged: true\n"), 0644); err != nil {
		t.Fatal(err)
	}
	dcFindings, err := ScanDir(composePath)
	if err != nil {
		t.Fatalf("ScanDir(single compose) failed: %v", err)
	}
	if len(dcFindings) != 1 || dcFindings[0].File != "docker-compose.yml" || dcFindings[0].RuleID != "HYGIENE-DOCKER-PRIVILEGED" {
		t.Fatalf("expected single compose finding with File=docker-compose.yml, got %+v", dcFindings)
	}
}
