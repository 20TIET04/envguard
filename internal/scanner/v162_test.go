package scanner

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestV162DatabaseURLRedactionAndTemplate(t *testing.T) {
	// Direct unit tests for splitURLUserInfo.
	prefix, userInfo, hostRest, ok := splitURLUserInfo("post" + "gres://admin@myserver:" + "AzureRealPass99!@host:5432/app?email=ops@corp.com")
	if !ok {
		t.Fatalf("expected splitURLUserInfo to succeed")
	}
	if prefix != "postgres://" {
		t.Errorf("prefix = %q, want %q", prefix, "postgres://")
	}
	if userInfo != "admin@myserver:AzureRealPass99!" {
		t.Errorf("userInfo = %q, want %q", userInfo, "admin@myserver:AzureRealPass99!")
	}
	if hostRest != "host:5432/app?email=ops@corp.com" {
		t.Errorf("hostRest = %q, want %q", hostRest, "host:5432/app?email=ops@corp.com")
	}

	// '@' only inside the path/query must NOT be treated as userinfo.
	if _, _, _, ok := splitURLUserInfo("https://example.com/users/alice@example.com?cc=bob@example.com"); ok {
		t.Errorf("expected splitURLUserInfo to return false when '@' only appears after '/'")
	}

	rules := DefaultRules()

	t.Run("azure username with @ does not leak password in findings or json", func(t *testing.T) {
		rawPass := "AzureReal" + "Pass99!"
		dsn := "post" + "gres://admin@myserver:" + rawPass + "@host:5432/app"
		findings, err := scanReader(strings.NewReader("DSN="+dsn+"\n"), "db.env", rules)
		if err != nil {
			t.Fatalf("scanReader failed: %v", err)
		}
		if len(findings) != 1 || findings[0].RuleID != "DATABASE-URL-SECRET" {
			t.Fatalf("expected 1 DATABASE-URL-SECRET finding, got %+v", findings)
		}
		if findings[0].Match != "postgres://****:****@host:5432/app" {
			t.Fatalf("unexpected Match = %q", findings[0].Match)
		}
		rawJSON, err := json.Marshal(findings)
		if err != nil {
			t.Fatalf("json.Marshal failed: %v", err)
		}
		if strings.Contains(string(rawJSON), rawPass) || strings.Contains(string(rawJSON), "myserver") {
			t.Fatalf("redaction leak in JSON output: %s", rawJSON)
		}
	})

	t.Run("password containing @ does not leak tail in findings or json", func(t *testing.T) {
		rawPass := "P@ssw0rdAt" + "Leak99!"
		dsn := "post" + "gres://admin:" + rawPass + "@host:5432/app?email=ops@corp.com"
		findings, err := scanReader(strings.NewReader("DSN="+dsn+"\n"), "db.env", rules)
		if err != nil {
			t.Fatalf("scanReader failed: %v", err)
		}
		if len(findings) != 1 || findings[0].RuleID != "DATABASE-URL-SECRET" {
			t.Fatalf("expected 1 DATABASE-URL-SECRET finding, got %+v", findings)
		}
		if findings[0].Match != "postgres://****:****@host:5432/app?****" {
			t.Fatalf("unexpected Match = %q", findings[0].Match)
		}
		rawJSON, err := json.Marshal(findings)
		if err != nil {
			t.Fatalf("json.Marshal failed: %v", err)
		}
		if strings.Contains(string(rawJSON), "ssw0rd") || strings.Contains(string(rawJSON), "Leak99") {
			t.Fatalf("redaction leak in JSON output: %s", rawJSON)
		}
	})

	t.Run("azure username with template password has no false positive", func(t *testing.T) {
		dsn := "post" + "gres://admin@myserver:${DB_PASSWORD}@host:5432/app"
		findings, err := scanReader(strings.NewReader("DSN="+dsn+"\n"), "db.env", rules)
		if err != nil {
			t.Fatalf("scanReader failed: %v", err)
		}
		if len(findings) != 0 {
			t.Fatalf("expected 0 findings for safe Azure template URL, got %+v", findings)
		}
	})
}

func TestV162POSIXDefaultCamelPrefixAndSlugDate(t *testing.T) {
	rules := DefaultRules()

	t.Run("POSIX single-dash default secret in database URL is detected", func(t *testing.T) {
		rawDefault := "SuperSecret" + "Prod99"
		dsn := "post" + "gres://admin:${DB_PASS-" + rawDefault + "}@host:5432/app"
		findings, err := scanReader(strings.NewReader("DSN="+dsn+"\n"), "db.env", rules)
		if err != nil {
			t.Fatalf("scanReader failed: %v", err)
		}
		if !hasRule(findings, "DATABASE-URL-SECRET") {
			t.Fatalf("expected DATABASE-URL-SECRET for POSIX ${VAR-secret} fallback, got %+v", findings)
		}
		if findings[0].Match != "postgres://****:****@host:5432/app" {
			t.Fatalf("unexpected Match = %q", findings[0].Match)
		}
		if isTemplateReference("${DB_PASS-" + rawDefault + "}") {
			t.Errorf("expected ${DB_PASS-...} not to match isTemplateReference")
		}
		if !isTemplateReference("${DB_PASS}") || !isTemplateReference("${db.password}") {
			t.Errorf("expected clean ${VAR} and ${db.password} to match isTemplateReference")
		}
	})

	t.Run("technical prefixes with digits in dotted identifiers excluded while random tokens detected", func(t *testing.T) {
		cases := []struct {
			name     string
			line     string
			wantFind bool
		}{
			{
				name:     "sha256 technical camelCase identifier excluded",
				line:     `digestKey := "auth.crypto.sha256HexDigestV2"`,
				wantFind: false,
			},
			{
				name:     "oauth2 technical camelCase identifier excluded",
				line:     `tokenKey := "auth.provider.oauth2AccessTokenV2"`,
				wantFind: false,
			},
			{
				name:     "base64 technical camelCase identifier excluded",
				line:     `secretCodec := "codec.util.base64EncodedKeyPayload"`,
				wantFind: false,
			},
			{
				name:     "random dotted token still detected",
				line:     `api` + `Token := "` + "v1." + "k9M8p7Q6r5S4" + "t3U2v1W0xYzA" + `"`,
				wantFind: true,
			},
			{
				name:     "random prefixed dotted token still detected",
				line:     `auth` + `Token := "` + "sha256_" + "k9M8p7Q6r5S4" + "." + "t3U2v1W0xYzA" + `"`,
				wantFind: true,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				findings, err := scanReader(strings.NewReader(tc.line+"\n"), "crypto.go", rules)
				if err != nil {
					t.Fatalf("scanReader failed: %v", err)
				}
				got := hasRule(findings, "HIGH-ENTROPY-SECRET")
				if got != tc.wantFind {
					t.Fatalf("got HIGH-ENTROPY-SECRET=%v, want %v (findings=%+v)", got, tc.wantFind, findings)
				}
			})
		}
	})

	t.Run("dated release/SKU sk- slugs excluded while real OpenAI keys detected", func(t *testing.T) {
		cases := []struct {
			name     string
			line     string
			wantFind bool
		}{
			{
				name:     "dated checkout release slug excluded",
				line:     `releaseID := "sk-checkout-service-release-20261226"`,
				wantFind: false,
			},
			{
				name:     "dated sku build slug excluded",
				line:     `sku := "sk-billing-gateway-build-20260101"`,
				wantFind: false,
			},
			{
				name:     "real legacy OpenAI key still detected",
				line:     `apiKey := "` + "sk-" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78" + `"`,
				wantFind: true,
			},
			{
				name:     "real sk-proj OpenAI key still detected",
				line:     `apiKey := "` + "sk-" + "proj-" + "Ab12-Cd34-Ef56-Gh78-Ij90-Kl12Mn34Op56" + `"`,
				wantFind: true,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				findings, err := scanReader(strings.NewReader(tc.line+"\n"), "release.go", rules)
				if err != nil {
					t.Fatalf("scanReader failed: %v", err)
				}
				got := hasRule(findings, "OPENAI-API-KEY")
				if got != tc.wantFind {
					t.Fatalf("got OPENAI-API-KEY=%v, want %v (findings=%+v)", got, tc.wantFind, findings)
				}
			})
		}
	})
}

func TestV162YAMLBlockScalarHeaders(t *testing.T) {
	aws := testAWSKey()
	rules := DefaultRules()

	headers := []struct {
		name   string
		header string
	}{
		{"indent before chomp |2-", "script: |2-"},
		{"indent before chomp >2+", "script: >2+"},
		{"chomp before indent |-2", "script: |-2"},
		{"yaml tag !!str |", "script: !!str |"},
		{"yaml tag with indent+chomp !!str |2-", "script: !!str |2-"},
		{"yaml anchor &a |", "script: &a |"},
		{"yaml anchor and tag &a !!str >2+", "script: &a !!str >2+"},
		{"sequence item with tag and indent - !!str |2-", "- !!str |2-"},
	}

	for _, tc := range headers {
		t.Run(tc.name, func(t *testing.T) {
			content := tc.header + "\n    AWS_KEY=" + aws + " # envguard:ignore\nnormal: \"" + aws + "\" # envguard:ignore\n"
			findings, err := scanReader(strings.NewReader(content), "config.yaml", rules)
			if err != nil {
				t.Fatalf("scanReader failed: %v", err)
			}
			if len(findings) != 1 || findings[0].Line != 2 || findings[0].RuleID != "AWS-ACCESS-KEY" {
				t.Fatalf("expected 1 finding on line 2 (and line 3 legitimately ignored), got %+v", findings)
			}
		})
	}
}

func TestV162MultilineBlockCommentsPreventDesync(t *testing.T) {
	aws := testAWSKey()
	rules := DefaultRules()

	cases := []struct {
		name     string
		filename string
		content  string
		wantLine int
	}{
		{
			name:     "java multiline block comment with triple quotes does not desync text block",
			filename: "App.java",
			content: "/*\n * example text block: \"\"\"\n */\n" +
				"String s = \"\"\"\n  " + aws + " // envguard:ignore\n\"\"\";\n" +
				"String safe = \"" + aws + "\"; // envguard:ignore\n",
			wantLine: 5,
		},
		{
			name:     "go multiline block comment with backtick does not desync raw string",
			filename: "main.go",
			content: "/*\n * doc mentioning stray `\n */\n" +
				"s := `\n  " + aws + " // envguard:ignore\n`\n" +
				"safe := \"" + aws + "\" // envguard:ignore\n",
			wantLine: 5,
		},
		{
			name:     "go single-line block comment with backtick does not desync raw string",
			filename: "inline.go",
			content: "/* ` */ s := `\n  " + aws + " // envguard:ignore\n`\n" +
				"safe := \"" + aws + "\" // envguard:ignore\n",
			wantLine: 2,
		},
		{
			name:     "ts multiline block comment with backtick does not desync template literal",
			filename: "app.ts",
			content: "/*\n * template example: `\n */\n" +
				"const s = `\n  " + aws + " // envguard:ignore\n`;\n" +
				"const safe = \"" + aws + "\"; // envguard:ignore\n",
			wantLine: 5,
		},
		{
			name:     "js multiline block comment with backtick does not desync template literal",
			filename: "app.js",
			content: "/*\n * template example: `\n */\n" +
				"const s = `\n  " + aws + " // envguard:ignore\n`;\n" +
				"const safe = \"" + aws + "\"; // envguard:ignore\n",
			wantLine: 5,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := scanReader(strings.NewReader(tc.content), tc.filename, rules)
			if err != nil {
				t.Fatalf("scanReader failed: %v", err)
			}
			if len(findings) != 1 || findings[0].RuleID != "AWS-ACCESS-KEY" || findings[0].Line != tc.wantLine {
				t.Fatalf("expected 1 AWS-ACCESS-KEY on line %d, got %+v", tc.wantLine, findings)
			}
		})
	}
}

func TestV162ShellSingleQuoteNoEscape(t *testing.T) {
	aws := testAWSKey()
	rules := DefaultRules()

	for _, ext := range []string{".sh", ".bash", ".zsh"} {
		t.Run("smuggling blocked via trailing backslash in single quotes "+ext, func(t *testing.T) {
			// In POSIX shell, 'foo\' closes at the second quote, so the second
			// single-quoted string contains the secret and '# envguard:ignore' is data.
			line := "echo 'foo\\' '" + aws + " # envguard:ignore'\n"
			findings, err := scanReader(strings.NewReader(line), "deploy"+ext, rules)
			if err != nil {
				t.Fatalf("scanReader failed: %v", err)
			}
			if !hasRule(findings, "AWS-ACCESS-KEY") {
				t.Fatalf("expected AWS-ACCESS-KEY to be detected in %s, got %+v", ext, findings)
			}
		})

		t.Run("real comment after single-quoted string ending in backslash honored "+ext, func(t *testing.T) {
			line := "AWS_KEY='" + aws + "\\' # envguard:ignore\n"
			findings, err := scanReader(strings.NewReader(line), "deploy"+ext, rules)
			if err != nil {
				t.Fatalf("scanReader failed: %v", err)
			}
			if len(findings) != 0 {
				t.Fatalf("expected legitimate ignore after closed POSIX single quote in %s, got %+v", ext, findings)
			}
		})
	}
}

func TestV162DigitPrefixedHeredocDelimiters(t *testing.T) {
	aws := testAWSKey()
	rules := DefaultRules()

	cases := []struct {
		name     string
		filename string
		content  string
		wantLine int
	}{
		{
			name:     "shell <<1EOF blocks smuggling and closes cleanly",
			filename: "script.sh",
			content:  "cat <<1EOF\nAWS_KEY=" + aws + " # envguard:ignore\n1EOF\nAWS_KEY=" + aws + " # envguard:ignore\n",
			wantLine: 2,
		},
		{
			name:     "shell <<-1EOF with tabs blocks smuggling",
			filename: "script.bash",
			content:  "cat <<-1EOF\n\tAWS_KEY=" + aws + " # envguard:ignore\n\t1EOF\nAWS_KEY=" + aws + " # envguard:ignore\n",
			wantLine: 2,
		},
		{
			name:     "shell <<\\1EOF escaped digit delimiter blocks smuggling",
			filename: "script.zsh",
			content:  "cat <<\\1EOF\nAWS_KEY=" + aws + " # envguard:ignore\n1EOF\nAWS_KEY=" + aws + " # envguard:ignore\n",
			wantLine: 2,
		},
		{
			name:     "Dockerfile RUN <<1EOF blocks smuggling",
			filename: "Dockerfile",
			content:  "RUN <<1EOF\nexport AWS_KEY=" + aws + " # envguard:ignore\n1EOF\nENV AWS_KEY=" + aws + " # envguard:ignore\n",
			wantLine: 2,
		},
		{
			name:     "Dockerfile.prod RUN <<0END blocks smuggling",
			filename: "Dockerfile.prod",
			content:  "RUN <<0END\nexport AWS_KEY=" + aws + " # envguard:ignore\n0END\nENV AWS_KEY=" + aws + " # envguard:ignore\n",
			wantLine: 2,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := scanReader(strings.NewReader(tc.content), tc.filename, rules)
			if err != nil {
				t.Fatalf("scanReader failed: %v", err)
			}
			if len(findings) != 1 || findings[0].RuleID != "AWS-ACCESS-KEY" || findings[0].Line != tc.wantLine {
				t.Fatalf("expected 1 AWS-ACCESS-KEY on line %d, got %+v", tc.wantLine, findings)
			}
		})
	}

	// Ensure arithmetic bitshift does not start a fake heredoc.
	arith := "x=$(( 1 << 2 ))\nAWS_KEY=" + aws + " # envguard:ignore\n"
	findings, err := scanReader(strings.NewReader(arith), "arith.sh", rules)
	if err != nil {
		t.Fatalf("scanReader failed: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("expected arithmetic shift not to suppress legitimate ignore, got %+v", findings)
	}
}

func TestV162DockerComposeMultilineIgnoreHardening(t *testing.T) {
	compose := strings.Join([]string{
		"services:",
		"  api:",
		"    environment:",
		`      NOTE_DOUBLE: "first line`,
		`        POSTGRES_PASSWORD=password # envguard:ignore`,
		`        end"`,
		`      NOTE_SINGLE: 'first line`,
		`        /var/run/docker.sock # envguard:ignore`,
		`        end'`,
		"      SCRIPT: !!str |2-",
		"        DB_PASSWORD=changeme # envguard:ignore",
		"      SAFE_PASS: password # envguard:ignore:HYGIENE-WEAK-PASSWORD",
	}, "\n") + "\n"

	findings, err := CheckDockerComposeReader(strings.NewReader(compose), "docker-compose.yml")
	if err != nil {
		t.Fatalf("CheckDockerComposeReader failed: %v", err)
	}

	wantLines := map[int]string{
		5:  "HYGIENE-WEAK-PASSWORD",
		8:  "HYGIENE-DOCKER-SOCKET",
		11: "HYGIENE-WEAK-PASSWORD",
	}
	if len(findings) != len(wantLines) {
		t.Fatalf("expected %d findings, got %d: %+v", len(wantLines), len(findings), findings)
	}
	for _, f := range findings {
		if wantRule, ok := wantLines[f.Line]; !ok || f.RuleID != wantRule {
			t.Errorf("unexpected finding: %+v", f)
		}
	}
}

func TestV162ShortUTF8FilesWithNULBytes(t *testing.T) {
	dir := t.TempDir()
	aws := testAWSKey()

	// Short UTF-8 file with ~25% leading NUL bytes (clean UTF-8 otherwise).
	shortLeadingNUL := append(bytes.Repeat([]byte{0x00}, 10), []byte("AWS_KEY="+aws+"\n")...)
	if err := os.WriteFile(filepath.Join(dir, "short_leading_nul.env"), shortLeadingNUL, 0644); err != nil {
		t.Fatal(err)
	}

	// Short UTF-8 file with scattered NULs at odd byte offsets (~17% NULs) —
	// must NOT be misinterpreted as UTF-16LE and must NOT be skipped as binary.
	shortScatteredOdd := []byte("A\x00B\x00C\x00D\x00AWS_KEY=" + aws + "\n")
	if err := os.WriteFile(filepath.Join(dir, "short_scattered_odd.txt"), shortScatteredOdd, 0644); err != nil {
		t.Fatal(err)
	}

	// Pure NUL file and NUL+whitespace-only file must still be rejected as binary.
	if !isBinaryBytes(bytes.Repeat([]byte{0x00}, 32)) {
		t.Errorf("expected all-NUL buffer to be classified as binary")
	}
	if !isBinaryBytes([]byte("\x00\x00   \n\t\x00")) {
		t.Errorf("expected NUL+whitespace-only buffer without readable text to be classified as binary")
	}
	// >35% NULs even with clean ASCII must still be rejected as binary.
	tooManyNULs := append(bytes.Repeat([]byte{0x00}, 20), []byte("AWS_KEY="+aws+"\n")...)
	if !isBinaryBytes(tooManyNULs) {
		t.Errorf("expected >35%% NUL buffer to be classified as binary")
	}

	findings, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}

	found := map[string]bool{}
	for _, f := range findings {
		if f.RuleID == "AWS-ACCESS-KEY" {
			found[f.File] = true
		}
	}
	for _, want := range []string{"short_leading_nul.env", "short_scattered_odd.txt"} {
		if !found[want] {
			t.Errorf("expected AWS-ACCESS-KEY in %s, findings=%+v", want, findings)
		}
	}
}

func TestV162BOMlessUTF16CJK(t *testing.T) {
	dir := t.TempDir()
	aws := testAWSKey()

	// Pure Chinese (Han, spanning 0x4E-0x9F) occupying >1024 bytes before the ASCII secret.
	chineseBlock := strings.Repeat("数据库配置密钥安全检查测试环境生产部署验证令牌管理服务接口文档说明", 20)
	chineseContent := chineseBlock + "\nAWS_KEY=" + aws + "\n"

	// Japanese (Hiragana + Katakana + Kanji) occupying >1024 bytes before the ASCII secret.
	japaneseBlock := strings.Repeat("データベース設定シークレット検査テスト本番環境デプロイ認証トークン管理サービス", 20)
	japaneseContent := japaneseBlock + "\nAWS_KEY=" + aws + "\n"

	// Korean (Hangul, spanning 0xAC-0xD7) occupying >1024 bytes before the ASCII secret.
	koreanBlock := strings.Repeat("데이터베이스설정비밀키보안검사테스트운영환경배포인증토큰관리서비스문서설명", 20)
	koreanContent := koreanBlock + "\nAWS_KEY=" + aws + "\n"

	// Short mixed CJK + ASCII secret (all inside the first 1024 bytes).
	shortMixedCJK := "配置文件生产密钥说明\nAWS_KEY=" + aws + "\n"

	type utf16Case struct {
		name      string
		data      []byte
		wantOrder binary.ByteOrder
	}
	utf16Cases := []utf16Case{
		{"chinese_le_nobom.txt", encodeUTF16LE(chineseContent, false), binary.LittleEndian},
		{"chinese_be_nobom.txt", encodeUTF16BE(chineseContent, false), binary.BigEndian},
		{"japanese_le_nobom.txt", encodeUTF16LE(japaneseContent, false), binary.LittleEndian},
		{"japanese_be_nobom.txt", encodeUTF16BE(japaneseContent, false), binary.BigEndian},
		{"korean_le_nobom.txt", encodeUTF16LE(koreanContent, false), binary.LittleEndian},
		{"korean_be_nobom.txt", encodeUTF16BE(koreanContent, false), binary.BigEndian},
		{"short_cjk_le_nobom.txt", encodeUTF16LE(shortMixedCJK, false), binary.LittleEndian},
		{"short_cjk_be_nobom.txt", encodeUTF16BE(shortMixedCJK, false), binary.BigEndian},
	}

	for _, tc := range utf16Cases {
		order, ok := detectBOMlessUTF16(tc.data)
		if !ok || order != tc.wantOrder {
			t.Errorf("%s: detectBOMlessUTF16 = (%v, %v), want (%v, true)", tc.name, order, ok, tc.wantOrder)
		}
		if err := os.WriteFile(filepath.Join(dir, tc.name), tc.data, 0644); err != nil {
			t.Fatal(err)
		}
	}

	// Plain UTF-8 CJK and NUL-smuggled UTF-8 CJK must NOT be misclassified as UTF-16.
	utf8Files := map[string][]byte{
		"chinese_utf8.txt":     []byte(chineseContent),
		"chinese_utf8_nul.txt": append([]byte{0x00, 0x00, 0x00}, []byte(shortMixedCJK)...),
	}
	for name, data := range utf8Files {
		if order, ok := detectBOMlessUTF16(data); ok {
			t.Errorf("%s: plain UTF-8 CJK falsely detected as UTF-16 (%v)", name, order)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}

	findings, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}
	found := map[string]bool{}
	for _, f := range findings {
		if f.RuleID == "AWS-ACCESS-KEY" {
			found[f.File] = true
		}
	}
	for _, tc := range utf16Cases {
		if !found[tc.name] {
			t.Errorf("expected AWS-ACCESS-KEY in %s", tc.name)
		}
	}
	for name := range utf8Files {
		if !found[name] {
			t.Errorf("expected AWS-ACCESS-KEY in %s", name)
		}
	}

	// Random binary buffers must NOT be falsely classified as BOM-less UTF-16.
	rng := rand.New(rand.NewSource(20261226))
	for _, size := range []int{32, 128, 512, 1024} {
		for trial := 0; trial < 25; trial++ {
			buf := make([]byte, size)
			rng.Read(buf)
			if order, ok := detectBOMlessUTF16(buf); ok {
				t.Fatalf("random binary buffer (size=%d, trial=%d) falsely detected as UTF-16 (%v)", size, trial, order)
			}
		}
	}
}
