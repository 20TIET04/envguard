package scanner

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV163SymlinksIgnoredInScanAndHygiene(t *testing.T) {
	outside := t.TempDir()
	aws := testAWSKey()

	outsideSecret := filepath.Join(outside, "outside_secret.txt")
	if err := os.WriteFile(outsideSecret, []byte("AWS_KEY="+aws+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	outsideHuge := filepath.Join(outside, "outside_huge.log")
	if err := os.WriteFile(outsideHuge, bytes.Repeat([]byte("a"), maxFileSizeBytes+1024), 0644); err != nil {
		t.Fatal(err)
	}
	outsideSubDir := filepath.Join(outside, "nested_dir")
	if err := os.MkdirAll(outsideSubDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideSubDir, "leak.txt"), []byte("AWS_KEY="+aws+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	outsideEnv := filepath.Join(outside, "outside_env")
	if err := os.WriteFile(outsideEnv, []byte("DEBUG=true\nAWS_KEY="+aws+"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	outsideIgnore := filepath.Join(outside, "outside_ignore")
	if err := os.WriteFile(outsideIgnore, []byte("real.go\n"), 0644); err != nil {
		t.Fatal(err)
	}
	outsideCompose := filepath.Join(outside, "outside_compose.yml")
	if err := os.WriteFile(outsideCompose, []byte("services:\n  app:\n    privileged: true\n"), 0644); err != nil {
		t.Fatal(err)
	}

	project := t.TempDir()
	if err := os.Symlink(outsideSecret, filepath.Join(project, "link_secret.txt")); err != nil {
		t.Skipf("symlinks not supported in this environment: %v", err)
	}
	if err := os.Symlink(outsideHuge, filepath.Join(project, "link_huge.log")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideSubDir, filepath.Join(project, "link_dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideEnv, filepath.Join(project, ".env")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideIgnore, filepath.Join(project, ".envguardignore")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideCompose, filepath.Join(project, "docker-compose.yml")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "real.go"), []byte("package main\nvar k = \""+aws+"\"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	findings, err := ScanDir(project)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}

	// Only real.go should be flagged: symlinked files, dirs, .env, docker-compose.yml,
	// and symlinked .envguardignore must all be ignored.
	if len(findings) != 1 || findings[0].File != "real.go" || findings[0].RuleID != "AWS-ACCESS-KEY" {
		t.Fatalf("expected only real.go AWS-ACCESS-KEY finding, got %+v", findings)
	}

	// Direct CheckDockerComposeFile call must also ignore symlink targets.
	dcFindings, err := CheckDockerComposeFile(filepath.Join(project, "docker-compose.yml"), "docker-compose.yml")
	if err != nil {
		t.Fatalf("CheckDockerComposeFile on symlink returned error: %v", err)
	}
	if len(dcFindings) != 0 {
		t.Fatalf("expected 0 findings from symlinked docker-compose.yml, got %+v", dcFindings)
	}

	// Verify symlinked .gitignore and .env.example are not followed in non-repo hygiene checks.
	hygieneDir := t.TempDir()
	outsideGitignore := filepath.Join(outside, "outside_gitignore")
	if err := os.WriteFile(outsideGitignore, []byte(".env\n"), 0644); err != nil {
		t.Fatal(err)
	}
	outsideExample := filepath.Join(outside, "outside_example")
	if err := os.WriteFile(outsideExample, []byte("ONLY_OTHER=1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hygieneDir, ".env"), []byte("DEBUG=true\nAPP_KEY=1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideGitignore, filepath.Join(hygieneDir, ".gitignore")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideExample, filepath.Join(hygieneDir, ".env.example")); err != nil {
		t.Fatal(err)
	}

	hygieneFindings, err := CheckConfigHygiene(hygieneDir)
	if err != nil {
		t.Fatalf("CheckConfigHygiene failed: %v", err)
	}
	if !hasRule(hygieneFindings, "HYGIENE-ENV-NOT-IGNORED") {
		t.Fatalf("symlinked .gitignore must not suppress HYGIENE-ENV-NOT-IGNORED: %+v", hygieneFindings)
	}
	if !hasRule(hygieneFindings, "HYGIENE-DEBUG-ENABLED") {
		t.Fatalf("expected HYGIENE-DEBUG-ENABLED on real .env: %+v", hygieneFindings)
	}
	if hasRule(hygieneFindings, "HYGIENE-ENV-DRIFT") {
		t.Fatalf("symlinked .env.example must not be followed for HYGIENE-ENV-DRIFT: %+v", hygieneFindings)
	}
}

func TestV163PGPPrivateKeyBlockDetectionRedactionAndBaseline(t *testing.T) {
	pgpHeader := "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----"
	pgpFooter := "-----END " + "PGP PRIVATE KEY BLOCK-----"
	pgpPubHeader := "-----BEGIN " + "PGP PUBLIC KEY BLOCK-----"
	pgpPubFooter := "-----END " + "PGP PUBLIC KEY BLOCK-----"

	key1 := strings.Join([]string{
		pgpHeader,
		"Version: GnuPG v2",
		"Comment: ops@example.com",
		"Comment: production signing key",
		"Charset: UTF-8",
		"",
		"lQOYBFtestKeyOneLine1111111111111111111111",
		"abcdefTestKeyOneLine2222222222222222222222",
		pgpFooter,
	}, "\n") + "\n"

	key2 := strings.Join([]string{
		pgpHeader,
		"Version: GnuPG v2",
		"Comment: ops@example.com",
		"Comment: production signing key",
		"Charset: UTF-8",
		"",
		"lQOYBFrotatedKeyTwoLine9999999999999999999",
		"zzzzzzRotatedKeyTwoLine8888888888888888888",
		pgpFooter,
	}, "\n") + "\n"

	pubKey := strings.Join([]string{
		pgpPubHeader,
		"Version: GnuPG v2",
		"",
		"mQENBFpublicKeyMaterialOnly111111111111111",
		pgpPubFooter,
	}, "\n") + "\n"

	rules := DefaultRules()

	findings1, err := scanReader(strings.NewReader(key1), "signing.asc", rules)
	if err != nil {
		t.Fatalf("scanReader failed: %v", err)
	}
	if len(findings1) != 1 || findings1[0].RuleID != "PRIVATE-KEY" || findings1[0].Severity != SeverityCritical {
		t.Fatalf("expected 1 CRITICAL PRIVATE-KEY finding for PGP private key block, got %+v", findings1)
	}
	if findings1[0].Match != "-----BEGIN [REDACTED PRIVATE KEY]-----" {
		t.Fatalf("unexpected redacted match for PGP key: %q", findings1[0].Match)
	}
	if strings.Contains(findings1[0].Match, "PGP") {
		t.Fatalf("redacted PGP header leaked key type: %q", findings1[0].Match)
	}

	// Rotating the key body while keeping 4 identical PGP armor headers must change the baseline fingerprint.
	findings2, err := scanReader(strings.NewReader(key2), "signing.asc", rules)
	if err != nil {
		t.Fatalf("scanReader failed on key2: %v", err)
	}
	if len(findings2) != 1 {
		t.Fatalf("expected 1 finding for key2, got %+v", findings2)
	}
	if FindingFingerprint(findings1[0]) == FindingFingerprint(findings2[0]) {
		t.Fatalf("expected distinct baseline fingerprints when PGP key body rotates past armor headers")
	}

	base := BuildBaseline(findings1)
	if rem := FilterWithBaseline(findings1, base); len(rem) != 0 {
		t.Fatalf("expected unchanged PGP key to be suppressed by baseline, got %+v", rem)
	}
	if rem := FilterWithBaseline(findings2, base); len(rem) != 1 {
		t.Fatalf("expected rotated PGP key to bypass baseline suppression, got %+v", rem)
	}

	// Public PGP key block must not be flagged.
	pubFindings, err := scanReader(strings.NewReader(pubKey), "public.asc", rules)
	if err != nil {
		t.Fatalf("scanReader failed on public PGP key: %v", err)
	}
	if len(pubFindings) != 0 {
		t.Fatalf("expected 0 findings for PGP PUBLIC KEY BLOCK, got %+v", pubFindings)
	}

	// Existing PEM headers must continue to match.
	pemHeaders := []string{
		"-----BEGIN " + "PRIVATE KEY-----",
		"-----BEGIN " + "RSA PRIVATE KEY-----",
		"-----BEGIN " + "EC PRIVATE KEY-----",
		"-----BEGIN " + "DSA PRIVATE KEY-----",
		"-----BEGIN " + "OPENSSH PRIVATE KEY-----",
		"-----BEGIN " + "ENCRYPTED PRIVATE KEY-----",
	}
	for _, h := range pemHeaders {
		got, err := scanReader(strings.NewReader(h+"\n"), "key.pem", rules)
		if err != nil {
			t.Fatalf("scanReader failed for %q: %v", h, err)
		}
		if !hasRule(got, "PRIVATE-KEY") {
			t.Errorf("expected PRIVATE-KEY match for %q, got %+v", h, got)
		}
	}
}

func TestV163ScanStagedOversizedUsesBoundedSampling(t *testing.T) {
	var warnBuf bytes.Buffer
	oldWriter := WarningWriter
	WarningWriter = &warnBuf
	t.Cleanup(func() { WarningWriter = oldWriter })

	repo := initScannerRepo(t)
	aws := testAWSKey()

	// Stage an oversized text blob (>5 MiB), an oversized binary blob (>5 MiB), and a regular secret file.
	bigText := bytes.Repeat([]byte("staged text line for sampling\n"), (maxFileSizeBytes/30)+2000)
	bigBin := append([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D}, bytes.Repeat([]byte("x"), maxFileSizeBytes+4096)...)

	if err := os.WriteFile(filepath.Join(repo, "huge_staged.log"), bigText, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "huge_staged.png"), bigBin, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "normal.go"), []byte("package main\nvar k = \""+aws+"\"\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, repo, "add", "huge_staged.log", "huge_staged.png", "normal.go")

	findings, err := ScanStaged(repo)
	if err != nil {
		t.Fatalf("ScanStaged failed: %v", err)
	}

	var gotOversizedText, gotNormalAWS bool
	for _, f := range findings {
		if f.File == "huge_staged.png" {
			t.Fatalf("oversized binary file huge_staged.png should have been skipped: %+v", f)
		}
		if f.File == "huge_staged.log" && f.RuleID == "SCAN-FILE-TOO-LARGE" && f.Severity == SeverityHigh {
			gotOversizedText = true
		}
		if f.File == "normal.go" && f.RuleID == "AWS-ACCESS-KEY" {
			gotNormalAWS = true
		}
	}
	if !gotOversizedText || !gotNormalAWS {
		t.Fatalf("expected oversized text and normal AWS findings (oversized=%v normal=%v), got %+v", gotOversizedText, gotNormalAWS, findings)
	}
	if !strings.Contains(warnBuf.String(), "huge_staged.log") {
		t.Fatalf("expected warning mentioning huge_staged.log, got %q", warnBuf.String())
	}
}

func TestV163NoIgnoreEnforcedOnInlineCommentsEverywhere(t *testing.T) {
	aws := testAWSKey()

	goContent := strings.Join([]string{
		"package main",
		`var a = "` + aws + `" // envguard:ignore`,
		`var b = "` + aws + `" // envguard:ignore:AWS-ACCESS-KEY`,
	}, "\n") + "\n"

	envContent := "DEBUG=true # envguard:ignore:HYGIENE-DEBUG-ENABLED\n"

	composeContent := strings.Join([]string{
		"services:",
		"  app:",
		"    privileged: true # envguard:ignore",
		"    network_mode: host # envguard:ignore:HYGIENE-DOCKER-HOST-NETWORK",
		"    ports:",
		`      - "0.0.0.0:8080:80" # envguard:ignore:HYGIENE-DOCKER-EXPOSED-PORT`,
		"    volumes:",
		"      - /var/run/docker.sock:/var/run/docker.sock # envguard:ignore",
		"    environment:",
		"      DB_PASSWORD: admin # envguard:ignore:HYGIENE-WEAK-PASSWORD",
	}, "\n") + "\n"

	t.Run("CheckDockerComposeReaderWithOptions", func(t *testing.T) {
		defaultFindings, err := CheckDockerComposeReaderWithOptions(strings.NewReader(composeContent), "docker-compose.yml", ScanOptions{})
		if err != nil {
			t.Fatalf("CheckDockerComposeReaderWithOptions(default) failed: %v", err)
		}
		if len(defaultFindings) != 0 {
			t.Fatalf("expected 0 findings with default options, got %+v", defaultFindings)
		}

		forcedFindings, err := CheckDockerComposeReaderWithOptions(strings.NewReader(composeContent), "docker-compose.yml", ScanOptions{NoIgnore: true})
		if err != nil {
			t.Fatalf("CheckDockerComposeReaderWithOptions(NoIgnore=true) failed: %v", err)
		}
		for _, ruleID := range []string{
			"HYGIENE-DOCKER-PRIVILEGED",
			"HYGIENE-DOCKER-HOST-NETWORK",
			"HYGIENE-DOCKER-EXPOSED-PORT",
			"HYGIENE-DOCKER-SOCKET",
			"HYGIENE-WEAK-PASSWORD",
		} {
			if !hasRule(forcedFindings, ruleID) {
				t.Errorf("expected %s with NoIgnore=true, got %+v", ruleID, forcedFindings)
			}
		}
	})

	t.Run("ScanDirWithOptions", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "app.go"), []byte(goContent), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(envContent), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte(composeContent), 0644); err != nil {
			t.Fatal(err)
		}

		defaultFindings, err := ScanDirWithOptions(dir, ScanOptions{})
		if err != nil {
			t.Fatalf("ScanDirWithOptions(default) failed: %v", err)
		}
		if hasRule(defaultFindings, "AWS-ACCESS-KEY") ||
			hasRule(defaultFindings, "HYGIENE-DEBUG-ENABLED") ||
			hasRule(defaultFindings, "HYGIENE-DOCKER-PRIVILEGED") ||
			hasRule(defaultFindings, "HYGIENE-WEAK-PASSWORD") {
			t.Fatalf("expected inline ignores to suppress findings by default, got %+v", defaultFindings)
		}

		forcedFindings, err := ScanDirWithOptions(dir, ScanOptions{NoIgnore: true})
		if err != nil {
			t.Fatalf("ScanDirWithOptions(NoIgnore=true) failed: %v", err)
		}
		awsCount := 0
		for _, f := range forcedFindings {
			if f.RuleID == "AWS-ACCESS-KEY" {
				awsCount++
			}
		}
		if awsCount != 2 {
			t.Errorf("expected 2 AWS-ACCESS-KEY findings with NoIgnore=true, got %d (%+v)", awsCount, forcedFindings)
		}
		for _, ruleID := range []string{
			"HYGIENE-DEBUG-ENABLED",
			"HYGIENE-DOCKER-PRIVILEGED",
			"HYGIENE-DOCKER-HOST-NETWORK",
			"HYGIENE-DOCKER-EXPOSED-PORT",
			"HYGIENE-DOCKER-SOCKET",
			"HYGIENE-WEAK-PASSWORD",
		} {
			if !hasRule(forcedFindings, ruleID) {
				t.Errorf("expected %s in ScanDirWithOptions(NoIgnore=true), got %+v", ruleID, forcedFindings)
			}
		}
	})

	t.Run("ScanStagedWithOptions and ScanHistoryWithOptions", func(t *testing.T) {
		repo := initScannerRepo(t)
		if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte(goContent), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, ".env"), []byte(envContent), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(repo, "docker-compose.yml"), []byte(composeContent), 0644); err != nil {
			t.Fatal(err)
		}
		runGitScanner(t, repo, "add", "app.go", ".env", "docker-compose.yml")

		stagedDefault, err := ScanStagedWithOptions(repo, ScanOptions{})
		if err != nil {
			t.Fatalf("ScanStagedWithOptions(default) failed: %v", err)
		}
		if hasRule(stagedDefault, "AWS-ACCESS-KEY") ||
			hasRule(stagedDefault, "HYGIENE-DEBUG-ENABLED") ||
			hasRule(stagedDefault, "HYGIENE-DOCKER-PRIVILEGED") ||
			hasRule(stagedDefault, "HYGIENE-WEAK-PASSWORD") {
			t.Fatalf("expected staged inline ignores to apply by default, got %+v", stagedDefault)
		}

		stagedForced, err := ScanStagedWithOptions(repo, ScanOptions{NoIgnore: true})
		if err != nil {
			t.Fatalf("ScanStagedWithOptions(NoIgnore=true) failed: %v", err)
		}
		for _, ruleID := range []string{
			"AWS-ACCESS-KEY",
			"HYGIENE-DEBUG-ENABLED",
			"HYGIENE-DOCKER-PRIVILEGED",
			"HYGIENE-WEAK-PASSWORD",
			"HYGIENE-DOCKER-EXPOSED-PORT",
		} {
			if !hasRule(stagedForced, ruleID) {
				t.Errorf("expected %s in ScanStagedWithOptions(NoIgnore=true), got %+v", ruleID, stagedForced)
			}
		}

		// Commit and delete files, then verify --history with and without --no-ignore.
		runGitScanner(t, repo, "commit", "-m", "commit inline ignored findings")
		runGitScanner(t, repo, "rm", "app.go", ".env", "docker-compose.yml")
		runGitScanner(t, repo, "commit", "-m", "remove files")

		histDefault, err := ScanHistoryWithOptions(repo, HistoryOptions{})
		if err != nil {
			t.Fatalf("ScanHistoryWithOptions(default) failed: %v", err)
		}
		if hasRule(histDefault, "AWS-ACCESS-KEY") ||
			hasRule(histDefault, "HYGIENE-DEBUG-ENABLED") ||
			hasRule(histDefault, "HYGIENE-DOCKER-PRIVILEGED") ||
			hasRule(histDefault, "HYGIENE-WEAK-PASSWORD") {
			t.Fatalf("expected history inline ignores to apply by default, got %+v", histDefault)
		}

		histForced, err := ScanHistoryWithOptions(repo, HistoryOptions{NoIgnore: true})
		if err != nil {
			t.Fatalf("ScanHistoryWithOptions(NoIgnore=true) failed: %v", err)
		}
		for _, ruleID := range []string{
			"AWS-ACCESS-KEY",
			"HYGIENE-DEBUG-ENABLED",
			"HYGIENE-DOCKER-PRIVILEGED",
			"HYGIENE-WEAK-PASSWORD",
			"HYGIENE-DOCKER-EXPOSED-PORT",
		} {
			if !hasRule(histForced, ruleID) {
				t.Errorf("expected %s in ScanHistoryWithOptions(NoIgnore=true), got %+v", ruleID, histForced)
			}
		}
	})
}

func TestV163DockerComposeYAMLv3Structured(t *testing.T) {
	t.Run("mapping, sequence, anchors, merge override, multiline, long volumes, and ports", func(t *testing.T) {
		compose := strings.Join([]string{
			"# Comment with privileged: true and DB_PASSWORD: admin and 0.0.0.0:5432:5432",
			"x-weak-pass: &weak_pass changeme",
			"x-base: &base",
			"  privileged: true",
			"  network_mode: host",
			"services:",
			"  inherited:",
			"    <<: *base",
			"    environment:",
			"      - POSTGRES_PASSWORD=postgres",
			"      - SAFE_TOKEN=${REAL_TOKEN}",
			"      - JUST_A_FLAG",
			"    ports:",
			`      - "0.0.0.0:8080:80"`,
			`      - "5432:5432"`,
			`      - "127.0.0.1:5432:5432"`,
			`      - "[::1]:6379:6379"`,
			`      - "8080:80"`,
			"    volumes:",
			"      - type: bind",
			"        source: /var/run/docker.sock",
			"        target: /var/run/docker.sock",
			"  overridden:",
			"    <<: *base",
			"    privileged: false",
			"    network_mode: bridge",
			"    environment:",
			"      API_SECRET: *weak_pass",
			"      MULTI_PASSWORD: |-",
			"        qwerty",
			"      SCRIPT: |",
			"        REDIS_PASSWORD=redis # envguard:ignore",
			"    ports:",
			"      - target: 6379",
			"        published: 6379",
			"      - target: 5432",
			"        published: 5432",
			"        host_ip: 127.0.0.1",
			"      - target: 80",
			"        published: 9000",
			"        host_ip: 0.0.0.0",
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
			{4, "HYGIENE-DOCKER-PRIVILEGED"},
			{5, "HYGIENE-DOCKER-HOST-NETWORK"},
			{10, "HYGIENE-WEAK-PASSWORD"},
			{14, "HYGIENE-DOCKER-EXPOSED-PORT"},
			{15, "HYGIENE-DOCKER-EXPOSED-PORT"},
			{21, "HYGIENE-DOCKER-SOCKET"},
			{28, "HYGIENE-WEAK-PASSWORD"},
			{30, "HYGIENE-WEAK-PASSWORD"},
			{32, "HYGIENE-WEAK-PASSWORD"},
			{34, "HYGIENE-DOCKER-EXPOSED-PORT"},
			{41, "HYGIENE-DOCKER-EXPOSED-PORT"},
		}

		gotSet := make(map[want]int)
		for _, f := range findings {
			gotSet[want{f.Line, f.RuleID}]++
		}
		for _, w := range expected {
			if gotSet[w] != 1 {
				t.Errorf("expected exactly 1 finding %+v, got %d (all findings: %+v)", w, gotSet[w], findings)
			}
		}
		if len(findings) != len(expected) {
			t.Fatalf("expected %d total findings, got %d: %+v", len(expected), len(findings), findings)
		}
	})

	t.Run("anchor privileged overridden to false on sole consumer produces zero privileged findings", func(t *testing.T) {
		compose := strings.Join([]string{
			"x-base: &base",
			"  privileged: true",
			"services:",
			"  safe:",
			"    <<: *base",
			"    privileged: false",
			"    ports:",
			`      - "127.0.0.1:5432:5432"`,
			`      - "8080:80"`,
		}, "\n") + "\n"

		findings, err := CheckDockerComposeReader(strings.NewReader(compose), "compose.yml")
		if err != nil {
			t.Fatalf("CheckDockerComposeReader failed: %v", err)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings when merged privileged: true is overridden to false, got %+v", findings)
		}
	})
}
