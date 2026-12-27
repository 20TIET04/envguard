package scanner

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV165R31YAMLComplexityBudgetAndDepthFailClosed(t *testing.T) {
	var warnBuf bytes.Buffer
	oldWriter := WarningWriter
	WarningWriter = &warnBuf
	t.Cleanup(func() { WarningWriter = oldWriter })

	t.Run("3069 byte file with 100 anchor services exhausts budget and triggers fallback", func(t *testing.T) {
		warnBuf.Reset()
		var b strings.Builder
		b.WriteString("x-row: &row\n  privileged: true\n")
		for i := 0; i < 100; i++ {
			fmt.Fprintf(&b, "  k%d: %d\n", i, i)
		}
		b.WriteString("services:\n")
		for i := 1; i <= 100; i++ {
			fmt.Fprintf(&b, "  s%d: &s%d\n    <<: *row\n    image: redis\n", i, i)
		}
		b.WriteString("  late_svc:\n    image: redis\n    environment:\n      - POSTGRES_PASSWORD=admin\n")

		composeContent := b.String()

		findings, err := CheckDockerComposeReaderWithOptions(strings.NewReader(composeContent), "docker-compose.yml", ScanOptions{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		foundLimitExceeded := false
		foundPrivileged := false
		foundWeakPassword := false
		for _, f := range findings {
			if f.RuleID == "SCAN-YAML-LIMIT-EXCEEDED" {
				foundLimitExceeded = true
			}
			if f.RuleID == "HYGIENE-DOCKER-PRIVILEGED" {
				foundPrivileged = true
			}
			if f.RuleID == "HYGIENE-WEAK-PASSWORD" {
				foundWeakPassword = true
			}
		}

		if !foundLimitExceeded {
			t.Errorf("expected SCAN-YAML-LIMIT-EXCEEDED finding, got: %+v", findings)
		}
		if !foundPrivileged {
			t.Errorf("expected HYGIENE-DOCKER-PRIVILEGED finding from AST or fallback, got: %+v", findings)
		}
		if !foundWeakPassword {
			t.Errorf("expected HYGIENE-WEAK-PASSWORD finding from fallback scanner for late_svc, got: %+v", findings)
		}

		if !strings.Contains(warnBuf.String(), "YAML complexity limit exceeded") {
			t.Errorf("expected stderr warning, got: %q", warnBuf.String())
		}
	})

	t.Run("depth 33 merge bomb <<: *a32 fails closed cleanly without panic", func(t *testing.T) {
		warnBuf.Reset()
		var b strings.Builder
		b.WriteString("x-a0: &a0\n  privileged: true\n")
		for i := 1; i <= 32; i++ {
			fmt.Fprintf(&b, "x-a%d: &a%d\n  <<: *a%d\n", i, i, i-1)
		}
		b.WriteString("services:\n  app:\n    <<: *a32\n")

		findings, err := CheckDockerComposeReaderWithOptions(strings.NewReader(b.String()), "docker-compose.yml", ScanOptions{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		foundLimitExceeded := false
		foundPrivileged := false
		for _, f := range findings {
			if f.RuleID == "SCAN-YAML-LIMIT-EXCEEDED" {
				foundLimitExceeded = true
			}
			if f.RuleID == "HYGIENE-DOCKER-PRIVILEGED" {
				foundPrivileged = true
			}
		}
		if !foundLimitExceeded {
			t.Errorf("expected SCAN-YAML-LIMIT-EXCEEDED on depth 33, got: %+v", findings)
		}
		if !foundPrivileged {
			t.Errorf("expected HYGIENE-DOCKER-PRIVILEGED from fallback scanner, got: %+v", findings)
		}
	})
}

func TestV165R32UnifiedOversizedBinaryAndPolyglotAcrossFourModes(t *testing.T) {
	var warnBuf bytes.Buffer
	oldWriter := WarningWriter
	WarningWriter = &warnBuf
	t.Cleanup(func() { WarningWriter = oldWriter })

	aws := testAWSKey()
	pngHeader := []byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}

	// Create test files
	createPolyglot := func(header []byte) []byte {
		padLen := maxFileSizeBytes + 512
		buf := make([]byte, padLen)
		copy(buf, header)
		// Embed AWS secret at the end
		copy(buf[len(buf)-64:], []byte("AWS_SECRET_KEY="+aws+"\n"))
		return buf
	}

	polyglotPNG := createPolyglot(pngHeader)
	nulPad := createPolyglot(bytes.Repeat([]byte{0x00}, 200)) // >36% NUL sample

	shebangScript := createPolyglot([]byte("#!/usr/bin/env python3\n"))

	truePNG := createPolyglot(pngHeader)
	trueBin := createPolyglot(bytes.Repeat([]byte{0x00, 0xFF, 0x01, 0x02}, 50))

	t.Run("single file mode", func(t *testing.T) {
		dir := t.TempDir()
		// Text file with PNG polyglot -> SCAN-FILE-TOO-LARGE
		jsPath := filepath.Join(dir, "big.js")
		if err := os.WriteFile(jsPath, polyglotPNG, 0644); err != nil {
			t.Fatal(err)
		}
		findings, err := ScanDirWithOptions(jsPath, ScanOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(findings) != 1 || findings[0].RuleID != "SCAN-FILE-TOO-LARGE" {
			t.Errorf("expected SCAN-FILE-TOO-LARGE for big.js, got: %+v", findings)
		}

		// Shebang script without extension -> SCAN-FILE-TOO-LARGE
		shPath := filepath.Join(dir, "my_script")
		if err := os.WriteFile(shPath, shebangScript, 0755); err != nil {
			t.Fatal(err)
		}
		shFindings, err := ScanDirWithOptions(shPath, ScanOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(shFindings) != 1 || shFindings[0].RuleID != "SCAN-FILE-TOO-LARGE" {
			t.Errorf("expected SCAN-FILE-TOO-LARGE for my_script shebang, got: %+v", shFindings)
		}

		// True binary .png -> skipped cleanly (0 findings)
		pngPath := filepath.Join(dir, "image.png")
		if err := os.WriteFile(pngPath, truePNG, 0644); err != nil {
			t.Fatal(err)
		}
		pngFindings, err := ScanDirWithOptions(pngPath, ScanOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if len(pngFindings) != 0 {
			t.Errorf("expected true png to be skipped cleanly, got: %+v", pngFindings)
		}
	})

	t.Run("directory walk mode", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "poly.txt"), nulPad, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "real.bin"), trueBin, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "real.png"), truePNG, 0644); err != nil {
			t.Fatal(err)
		}

		findings, err := ScanDir(dir)
		if err != nil {
			t.Fatal(err)
		}

		found := make(map[string]bool)
		for _, f := range findings {
			if f.RuleID == "SCAN-FILE-TOO-LARGE" {
				found[f.File] = true
			}
		}

		if !found["poly.txt"] {
			t.Errorf("expected SCAN-FILE-TOO-LARGE for poly.txt, got: %+v", findings)
		}
		if found["real.bin"] || found["real.png"] {
			t.Errorf("expected real.bin and real.png to be skipped cleanly, got: %+v", findings)
		}
	})
}

func TestV165R33TextExtensionAllowlistAndNULSplitSecrets(t *testing.T) {
	var warnBuf bytes.Buffer
	oldWriter := WarningWriter
	WarningWriter = &warnBuf
	t.Cleanup(func() { WarningWriter = oldWriter })

	aws := testAWSKey()

	t.Run("expanded text file extensions recognized", func(t *testing.T) {
		exts := []string{
			"build.gradle",
			"app.gradle",
			".npmrc",
			".netrc",
			".pypirc",
			"terraform.tfstate",
			"state.tfstate",
			"id_rsa",
			"id_ed25519",
			"id_ecdsa",
			"id_dsa",
			"template.j2",
			"config.jinja2",
			"old.bak",
			"default.nix",
			"config.dist",
		}
		for _, p := range exts {
			if !isTextExtensionPath(p) {
				t.Errorf("expected isTextExtensionPath(%q) to be true", p)
			}
		}
	})

	t.Run("hasShebangPrefix detects executable scripts with leading NULs", func(t *testing.T) {
		if !hasShebangPrefix([]byte("#!/bin/bash\n")) {
			t.Error("expected #!/bin/bash to be detected")
		}
		if !hasShebangPrefix([]byte("\x00\x00#!/usr/bin/env python\n")) {
			t.Error("expected leading NULs before #! to be detected")
		}
		if hasShebangPrefix([]byte("not a shebang")) {
			t.Error("expected plain text to return false")
		}
	})

	t.Run("NUL-split secrets detected in text files", func(t *testing.T) {
		dir := t.TempDir()

		// 1. AWS key split with NUL: AKIA\x00IOSFODNN7EXAMPLE
		splitAWS := "AKIA\x00" + aws[4:]
		if err := os.WriteFile(filepath.Join(dir, "aws.txt"), []byte("KEY="+splitAWS+"\n"), 0644); err != nil {
			t.Fatal(err)
		}

		// 2. PGP private key header split with NUL
		splitPGP := "-----BEGIN\x00 PGP PRIVATE KEY BLOCK-----\nVersion: BCPG v1.58\n\nmQENBF..."
		if err := os.WriteFile(filepath.Join(dir, "key.bak"), []byte(splitPGP), 0644); err != nil {
			t.Fatal(err)
		}

		// 3. Database URL split with NUL
		splitDB := "DATABASE_URL=postgres://user:RealPass\x0099!@host:5432/app\n"
		if err := os.WriteFile(filepath.Join(dir, "app.dist"), []byte(splitDB), 0644); err != nil {
			t.Fatal(err)
		}

		findings, err := ScanDir(dir)
		if err != nil {
			t.Fatal(err)
		}

		found := make(map[string]bool)
		for _, f := range findings {
			found[f.RuleID+":"+f.File] = true
		}

		if !found["AWS-ACCESS-KEY:aws.txt"] {
			t.Errorf("expected AWS-ACCESS-KEY in aws.txt, got findings: %+v", findings)
		}
		if !found["PRIVATE-KEY:key.bak"] {
			t.Errorf("expected PRIVATE-KEY in key.bak, got findings: %+v", findings)
		}
		if !found["DATABASE-URL-SECRET:app.dist"] {
			t.Errorf("expected DATABASE-URL-SECRET in app.dist, got findings: %+v", findings)
		}
	})

	t.Run("parseEnvKeys on NUL-padded .env triggers HYGIENE-ENV-DRIFT", func(t *testing.T) {
		dir := t.TempDir()
		// .env padded with NULs
		envContent := append([]byte("SECRET_KEY=foo\nEXTRA_VAL=bar\n"), bytes.Repeat([]byte{0x00}, 50)...)
		if err := os.WriteFile(filepath.Join(dir, ".env"), envContent, 0644); err != nil {
			t.Fatal(err)
		}
		// .env.example missing EXTRA_VAL
		if err := os.WriteFile(filepath.Join(dir, ".env.example"), []byte("SECRET_KEY=\n"), 0644); err != nil {
			t.Fatal(err)
		}

		findings, err := ScanDir(dir)
		if err != nil {
			t.Fatal(err)
		}

		foundDrift := false
		for _, f := range findings {
			if f.RuleID == "HYGIENE-ENV-DRIFT" && strings.Contains(f.Match, "EXTRA_VAL") {
				foundDrift = true
				break
			}
		}
		if !foundDrift {
			t.Errorf("expected HYGIENE-ENV-DRIFT detecting missing EXTRA_VAL from NUL-padded .env, got: %+v", findings)
		}
	})
}

func TestV165R35WildcardHostIPAndPortExpansion(t *testing.T) {
	t.Run("isWildcardHostIP supports IPv6 and interpolated defaults", func(t *testing.T) {
		wildcards := []string{
			"0.0.0.0",
			"::",
			"*",
			"[::0]",
			"[0:0:0:0:0:0:0:0]",
			"[::ffff:0.0.0.0]",
			"${BIND_IP:-::0}",
			"${BIND_IP:-[::0]}",
			"${BIND_IP:-0.0.0.0}",
			"${BIND_IP:-::}",
		}
		for _, ip := range wildcards {
			if !isWildcardHostIP(ip) {
				t.Errorf("expected isWildcardHostIP(%q) to be true", ip)
			}
		}

		nonWildcards := []string{
			"127.0.0.1",
			"::1",
			"[::1]",
			"192.168.1.1",
			"${BIND_IP:-127.0.0.1}",
		}
		for _, ip := range nonWildcards {
			if isWildcardHostIP(ip) {
				t.Errorf("expected isWildcardHostIP(%q) to be false", ip)
			}
		}
	})

	t.Run("parseComposeShortPort with variable expansion", func(t *testing.T) {
		tests := []struct {
			input    string
			wantHost string
			wantPub  string
			wantTarg string
		}{
			{
				input:    `"${PORT_PAIR:-5432:5432}"`,
				wantHost: "",
				wantPub:  "5432",
				wantTarg: "5432",
			},
			{
				input:    `"${FULL_BIND:-0.0.0.0:8080:80}"`,
				wantHost: "0.0.0.0",
				wantPub:  "8080",
				wantTarg: "80",
			},
			{
				input:    `"${BIND_IP:-::0}:8080:80"`,
				wantHost: "::0",
				wantPub:  "8080",
				wantTarg: "80",
			},
			{
				input:    `"${A:-${B:-5432:5432}}"`,
				wantHost: "",
				wantPub:  "5432",
				wantTarg: "5432",
			},
		}

		for _, tc := range tests {
			host, pub, targ := parseComposeShortPort(tc.input)
			if host != tc.wantHost || pub != tc.wantPub || targ != tc.wantTarg {
				t.Errorf("parseComposeShortPort(%q) = (%q, %q, %q), want (%q, %q, %q)", tc.input, host, pub, targ, tc.wantHost, tc.wantPub, tc.wantTarg)
			}
		}
	})

	t.Run("expansion bomb ${A:-${A}${A}} capped at 5 rounds and 1024 bytes", func(t *testing.T) {
		bomb := "${A:-${A}${A}}"
		res := expandComposeVarDefaults(bomb)
		if len(res) > 1024 {
			t.Errorf("expected result <= 1024 bytes, got %d", len(res))
		}
	})
}

func TestV165R36UnclosedQuoteInEnvAssignment(t *testing.T) {
	tests := []struct {
		line    string
		wantKey string
		wantVal string
		wantOK  bool
	}{
		{line: `DEBUG="true`, wantKey: "DEBUG", wantVal: "true", wantOK: true},
		{line: `DEBUG='true`, wantKey: "DEBUG", wantVal: "true", wantOK: true},
		{line: `DEBUG="true # comment`, wantKey: "DEBUG", wantVal: "true", wantOK: true},
		{line: `APP_KEY='secret123`, wantKey: "APP_KEY", wantVal: "secret123", wantOK: true},
	}

	for _, tc := range tests {
		k, v, ok := parseEnvAssignment(tc.line)
		if !ok || k != tc.wantKey || v != tc.wantVal {
			t.Errorf("parseEnvAssignment(%q) = (%q, %q, %v), want (%q, %q, %v)", tc.line, k, v, ok, tc.wantKey, tc.wantVal, tc.wantOK)
		}
	}
}
