package scanner

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

func encodeUTF16BE(s string, withBOM bool) []byte {
	var buf bytes.Buffer
	if withBOM {
		buf.Write([]byte{0xFE, 0xFF})
	}
	for _, u := range utf16.Encode([]rune(s)) {
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], u)
		buf.Write(b[:])
	}
	return buf.Bytes()
}

func TestV161OpenAIKeyDashRegression(t *testing.T) {
	cases := []struct {
		name     string
		line     string
		wantFind bool
	}{
		{
			name:     "sk-proj key with 5 dashes detected",
			line:     `k := "` + "sk-" + "proj-" + "Ab12-Cd34-Ef56-Gh78-Ij90-Kl12Mn34Op56" + `"`,
			wantFind: true,
		},
		{
			name:     "sk-svcacct key with 5 dashes detected",
			line:     `k := "` + "sk-" + "svcacct-" + "Xy98-Zw76-Vu54-Ts32-Rq10-Po98Nm76Lk54" + `"`,
			wantFind: true,
		},
		{
			name:     "legacy sk- key with 4 dashes and random mixed case/digits detected",
			line:     `k := "` + "sk-" + "Ab12-Cd34-Ef56-Gh78-Ij90Kl12Mn34Op56" + `"`,
			wantFind: true,
		},
		{
			name:     "hyphenated lowercase deployment slug excluded",
			line:     `slug := "sk-app-v2-prod-us-east-1-blue-green-deploy"`,
			wantFind: false,
		},
		{
			name:     "css-style sk identifier without leading dot excluded",
			line:     `className := "sk-user-profile-avatar-container-v2-default"`,
			wantFind: false,
		},
		{
			name:     "css-style sk selector with leading dot excluded",
			line:     `.sk-user-profile-avatar-container-v2-default { display: flex; }`,
			wantFind: false,
		},
	}

	rules := DefaultRules()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := scanReader(strings.NewReader(tc.line+"\n"), "openai.go", rules)
			if err != nil {
				t.Fatalf("scanReader failed: %v", err)
			}
			got := hasRule(findings, "OPENAI-API-KEY")
			if got != tc.wantFind {
				t.Fatalf("got OPENAI-API-KEY=%v, want %v (findings=%+v)", got, tc.wantFind, findings)
			}
		})
	}
}

func TestV161TemplateDatabaseURLAndReference(t *testing.T) {
	cases := []struct {
		name     string
		url      string
		wantFind bool
	}{
		{
			name:     "real password containing double open braces",
			url:      "post" + "gres://appuser:" + "Pass{{" + "123!@db.internal:5432/prod",
			wantFind: true,
		},
		{
			name:     "real password containing dollar brace",
			url:      "post" + "gres://appuser:" + "x9${" + "realPass!@db.internal:5432/prod",
			wantFind: true,
		},
		{
			name:     "real password containing double close braces",
			url:      "post" + "gres://appuser:" + "Pass}}" + "123!@db.internal:5432/prod",
			wantFind: true,
		},
		{
			name:     "real password with prefix before template-like substring",
			url:      "post" + "gres://appuser:" + "pre${" + "DB_PASS}@db.internal:5432/prod",
			wantFind: true,
		},
		{
			name:     "real password with suffix after template-like substring",
			url:      "post" + "gres://appuser:" + "${DB_PASS}" + "suf9!@db.internal:5432/prod",
			wantFind: true,
		},
		{
			name:     "real password with balanced braces inside larger secret",
			url:      "post" + "gres://appuser:" + "my{{p}}9!" + "@db.internal:5432/prod",
			wantFind: true,
		},
		{
			name:     "template username with fallback and real password",
			url:      "post" + "gres://${DB_USER:-app}:" + "RealP@ss" + "987!@db.internal:5432/prod",
			wantFind: true,
		},
		{
			name:     "hardcoded fallback password in shell default expression detected",
			url:      "post" + "gres://admin:${DB_PASS:-" + "HardcodedPass2026}@host:5432/prod",
			wantFind: true,
		},
		{
			name:     "full balanced dollar-brace template excluded",
			url:      "post" + "gres://${DB_USER}:${DB_PASS}@db.internal:5432/prod",
			wantFind: false,
		},
		{
			name:     "template username with fallback and pure template password excluded",
			url:      "post" + "gres://${DB_USER:-app}:${DB_PASS}@db.internal:5432/prod",
			wantFind: false,
		},
		{
			name:     "full balanced mustache template excluded",
			url:      "post" + "gres://user:{{.Values.db.password}}@db.internal:5432/prod",
			wantFind: false,
		},
		{
			name:     "full github actions template excluded",
			url:      "post" + "gres://user:${{secrets.DB_PASS}}@db.internal:5432/prod",
			wantFind: false,
		},
		{
			name:     "full shell variable template excluded",
			url:      "red" + "is://:$REDIS_PASSWORD@localhost:6379/0",
			wantFind: false,
		},
		{
			name:     "full angle-bracket placeholder excluded",
			url:      "post" + "gres://user:<db_password>@localhost:5432/app",
			wantFind: false,
		},
	}

	rules := DefaultRules()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := scanReader(strings.NewReader("DSN="+tc.url+"\n"), "db.env", rules)
			if err != nil {
				t.Fatalf("scanReader failed: %v", err)
			}
			got := hasRule(findings, "DATABASE-URL-SECRET")
			if got != tc.wantFind {
				t.Fatalf("got DATABASE-URL-SECRET=%v, want %v (findings=%+v)", got, tc.wantFind, findings)
			}
		})
	}

	// Verify isTemplateReference directly on spaced mustache and non-template values.
	if !isTemplateReference("{{ db.password }}") {
		t.Errorf("expected spaced mustache template to be recognized")
	}
	for _, bad := range []string{"Pass{{123!", "x9${realPass!", "Pass}}123!", "${VAR}extra", "pre{{var}}", "<a b>", "$123invalid", "${DB_PASS:-HardcodedPass2026}"} {
		if isTemplateReference(bad) {
			t.Errorf("expected %q NOT to be treated as a template reference", bad)
		}
	}
}

func TestV161PascalCaseSuffixAndDottedTokens(t *testing.T) {
	cases := []struct {
		name     string
		line     string
		wantFind bool
	}{
		{
			name:     "graphql PascalCase type ending in V2 excluded",
			line:     `tokenType := "PasswordResetTokenMutationInputV2"`,
			wantFind: false,
		},
		{
			name:     "i18n PascalCase message ending in 2026 excluded",
			line:     `passwordMsg := "InvalidPasswordPolicyMessage2026"`,
			wantFind: false,
		},
		{
			name:     "i18n PascalCase message ending in 99 excluded",
			line:     `authTokenLabel := "UserSessionTokenExpiredNotice99"`,
			wantFind: false,
		},
		{
			name:     "dotted i18n snake_case key excluded",
			line:     `passwordMsg = "auth.errors.invalid_password_complexity"`,
			wantFind: false,
		},
		{
			name:     "dotted camelCase object path excluded",
			line:     `tokenPath = "auth.errors.invalidPasswordComplexityV2"`,
			wantFind: false,
		},
		{
			name:     "dotted path with PascalCase type excluded",
			line:     `tokenSchema = "graphql.PasswordResetTokenMutationInputV2"`,
			wantFind: false,
		},
		{
			name:     "random password with digits still detected",
			line:     `db` + `Password := "` + "k9M8p7Q6r5S4" + "t3U2v1W0xYzA" + `"`,
			wantFind: true,
		},
		{
			name:     "random consonant-heavy mixed-case password with numeric suffix still detected",
			line:     `api` + `Password := "` + "QpzXrtBnmKjh" + "WvcFgh2026" + `"`,
			wantFind: true,
		},
		{
			name:     "dotted versioned random token v1.<random> detected",
			line:     `api` + `Token := "` + "v1." + "k9M8p7Q6r5S4" + "t3U2v1W0xYzA" + `"`,
			wantFind: true,
		},
		{
			name:     "dotted prefixed random token tok_<rand>.<rand> detected",
			line:     `auth` + `Token := "` + "tok_" + "k9M8p7Q6r5S4" + "." + "t3U2v1W0xYzA" + `"`,
			wantFind: true,
		},
		{
			name:     "dotted hex-like random token v2.<hex> detected",
			line:     `signing` + `Token := "` + "v2." + "a3f9c2e1b4d80756" + "9a2c4f8e1b7d" + `"`,
			wantFind: true,
		},
	}

	rules := DefaultRules()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := scanReader(strings.NewReader(tc.line+"\n"), "tokens.go", rules)
			if err != nil {
				t.Fatalf("scanReader failed: %v", err)
			}
			got := hasRule(findings, "HIGH-ENTROPY-SECRET")
			if got != tc.wantFind {
				t.Fatalf("got HIGH-ENTROPY-SECRET=%v, want %v (findings=%+v)", got, tc.wantFind, findings)
			}
		})
	}
}

func TestV161DockerComposeV2Files(t *testing.T) {
	shouldMatch := []string{
		"compose.yml",
		"compose.yaml",
		"compose.prod.yml",
		"compose.override.yaml",
		"deploy/compose.staging.yml",
		"docker-compose.yml",
		"docker-compose.prod.yaml",
	}
	for _, p := range shouldMatch {
		if !IsDockerComposeFile(p) {
			t.Errorf("expected IsDockerComposeFile(%q) == true", p)
		}
	}

	shouldNotMatch := []string{
		"my-compose.prod.yml",
		"compose.prod.txt",
		"docker-compose.txt",
		"values.yaml",
	}
	for _, p := range shouldNotMatch {
		if IsDockerComposeFile(p) {
			t.Errorf("expected IsDockerComposeFile(%q) == false", p)
		}
	}

	dir := t.TempDir()
	composeContent := "services:\n  api:\n    network_mode: host\n    environment:\n      POSTGRES_PASSWORD: password\n"
	if err := os.WriteFile(filepath.Join(dir, "compose.prod.yml"), []byte(composeContent), 0644); err != nil {
		t.Fatal(err)
	}
	findings, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}
	if !hasRule(findings, "HYGIENE-WEAK-PASSWORD") || !hasRule(findings, "HYGIENE-DOCKER-HOST-NETWORK") {
		t.Fatalf("expected compose.prod.yml hygiene findings, got %+v", findings)
	}
}

func TestV161IgnoreDirectiveSmugglingHardening(t *testing.T) {
	aws := testAWSKey()
	cases := []struct {
		name     string
		filename string
		content  string
		wantFind bool
	}{
		{
			name:     "python single-line triple double quotes block smuggling",
			filename: "app.py",
			content:  `s = """` + aws + ` # envguard:ignore"""` + "\n",
			wantFind: true,
		},
		{
			name:     "python single-line triple single quotes block smuggling",
			filename: "app.py",
			content:  `s = '''` + aws + ` # envguard:ignore'''` + "\n",
			wantFind: true,
		},
		{
			name:     "python real comment after closed single-line triple quotes still suppresses",
			filename: "app.py",
			content:  `s = """` + aws + `""" # envguard:ignore` + "\n",
			wantFind: false,
		},
		{
			name:     "java text block multiline blocks smuggling",
			filename: "App.java",
			content:  "class App {\n  String s = \"\"\"\n    " + aws + " // envguard:ignore\n    \"\"\";\n}\n",
			wantFind: true,
		},
		{
			name:     "java single-line triple quotes block smuggling",
			filename: "App.java",
			content:  `String s = """` + aws + ` // envguard:ignore""";` + "\n",
			wantFind: true,
		},
		{
			name:     "java real comment after closing text block still suppresses",
			filename: "App.java",
			content:  "String a = \"\"\"\nhello\n\"\"\";\nString b = \"" + aws + "\"; // envguard:ignore\n",
			wantFind: false,
		},
		{
			name:     "shell heredoc <<EOF blocks smuggling",
			filename: "deploy.sh",
			content:  "cat <<EOF\nAWS_KEY=" + aws + " # envguard:ignore\nEOF\n",
			wantFind: true,
		},
		{
			name:     "shell heredoc <<-EOF with tabs blocks smuggling",
			filename: "deploy.bash",
			content:  "cat <<-EOF\n\tAWS_KEY=" + aws + " # envguard:ignore\n\tEOF\n",
			wantFind: true,
		},
		{
			name:     "shell heredoc <<'EOF' blocks smuggling",
			filename: "deploy.zsh",
			content:  "cat <<'EOF'\nAWS_KEY=" + aws + " # envguard:ignore\nEOF\n",
			wantFind: true,
		},
		{
			name:     "shell heredoc <<\"EOF\" blocks smuggling",
			filename: "deploy.sh",
			content:  "cat <<\"EOF\"\nAWS_KEY=" + aws + " # envguard:ignore\nEOF\n",
			wantFind: true,
		},
		{
			name:     "shell real comment after heredoc terminator still suppresses",
			filename: "deploy.sh",
			content:  "cat <<EOF\nhello\nEOF\nAWS_KEY=" + aws + " # envguard:ignore\n",
			wantFind: false,
		},
		{
			name:     "shell here-string does not disable ignore on next line",
			filename: "deploy.sh",
			content:  "cat <<< \"hello\"\nAWS_KEY=" + aws + " # envguard:ignore\n",
			wantFind: false,
		},
		{
			name:     "yaml multiline double-quoted scalar blocks smuggling",
			filename: "config.yaml",
			content:  "msg: \"first line\n  " + aws + " # envguard:ignore\n  end\"\n",
			wantFind: true,
		},
		{
			name:     "yaml multiline single-quoted scalar blocks smuggling",
			filename: "config.yml",
			content:  "msg: 'it''s first line\n  " + aws + " # envguard:ignore\n  end'\n",
			wantFind: true,
		},
		{
			name:     "yaml real comment after closed multiline quoted scalar suppresses",
			filename: "config.yaml",
			content:  "msg: \"line1\n  line2\"\nkey: \"" + aws + "\" # envguard:ignore\n",
			wantFind: false,
		},
		{
			name:     "Dockerfile.prod rejects slash-slash ignore",
			filename: "Dockerfile.prod",
			content:  "ENV AWS_KEY=" + aws + " // envguard:ignore\n",
			wantFind: true,
		},
		{
			name:     "Dockerfile.prod accepts hash ignore",
			filename: "Dockerfile.prod",
			content:  "ENV AWS_KEY=" + aws + " # envguard:ignore\n",
			wantFind: false,
		},
		{
			name:     "Dockerfile.prod heredoc blocks smuggling",
			filename: "Dockerfile.prod",
			content:  "RUN <<EOF\nexport AWS_KEY=" + aws + " # envguard:ignore\nEOF\n",
			wantFind: true,
		},
		{
			name:     "app.env rejects slash-slash ignore",
			filename: "app.env",
			content:  "AWS_KEY=" + aws + " // envguard:ignore\n",
			wantFind: true,
		},
		{
			name:     "app.env accepts hash ignore",
			filename: "app.env",
			content:  "AWS_KEY=" + aws + " # envguard:ignore\n",
			wantFind: false,
		},
		{
			name:     "txt file rejects slash-slash ignore",
			filename: "notes.txt",
			content:  "AWS_KEY=" + aws + " // envguard:ignore\n",
			wantFind: true,
		},
		{
			name:     "txt file accepts hash ignore",
			filename: "notes.txt",
			content:  "AWS_KEY=" + aws + " # envguard:ignore\n",
			wantFind: false,
		},
	}

	rules := DefaultRules()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := scanReader(strings.NewReader(tc.content), tc.filename, rules)
			if err != nil {
				t.Fatalf("scanReader failed: %v", err)
			}
			got := hasRule(findings, "AWS-ACCESS-KEY")
			if got != tc.wantFind {
				t.Fatalf("got AWS-ACCESS-KEY=%v, want %v (findings=%+v)", got, tc.wantFind, findings)
			}
		})
	}
}

func TestV161MultiNulSmugglingAndBinarySignatures(t *testing.T) {
	dir := t.TempDir()
	aws := testAWSKey()

	// Readable UTF-8 text with two adjacent NUL bytes and additional isolated NULs
	// must NOT be rejected as binary; NUL bytes are replaced with spaces before scanning.
	twoNulAdjacent := append([]byte{0x00, 0x00}, []byte("AWS_KEY="+aws+"\n"+strings.Repeat("normal utf8 config line\n", 4))...)
	if err := os.WriteFile(filepath.Join(dir, "two_nul_adjacent.txt"), twoNulAdjacent, 0644); err != nil {
		t.Fatal(err)
	}

	scatteredNul := []byte("header line\x00middle line\nAWS_KEY=" + aws + "\x00\nfooter line\n")
	if err := os.WriteFile(filepath.Join(dir, "scattered_nul.txt"), scatteredNul, 0644); err != nil {
		t.Fatal(err)
	}

	// Known binary signatures (even when followed by ASCII text) must be skipped as binary.
	binaryFiles := map[string][]byte{
		"img.png":  append([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A}, []byte("AWS_KEY="+aws+"\n"+strings.Repeat("padding\n", 40))...),
		"prog.elf": append([]byte{0x7F, 'E', 'L', 'F', 0x02, 0x01, 0x01, 0x00}, []byte("AWS_KEY="+aws+"\n"+strings.Repeat("padding\n", 40))...),
		"arc.zip":  append([]byte{'P', 'K', 0x03, 0x04, 0x14, 0x00, 0x00, 0x00}, []byte("AWS_KEY="+aws+"\n"+strings.Repeat("padding\n", 40))...),
		"mod.wasm": append([]byte{0x00, 'a', 's', 'm', 0x01, 0x00, 0x00, 0x00}, []byte("AWS_KEY="+aws+"\n"+strings.Repeat("padding\n", 40))...),
		"raw.bin":  append(bytes.Repeat([]byte{0xFF, 0xFE, 0x00, 0x01, 0x80, 0x90}, 20), []byte("AWS_KEY="+aws+"\n")...),
	}
	for name, content := range binaryFiles {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0644); err != nil {
			t.Fatal(err)
		}
	}

	findings, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}

	foundFiles := map[string]bool{}
	for _, f := range findings {
		if f.RuleID == "AWS-ACCESS-KEY" {
			foundFiles[f.File] = true
		}
	}

	for _, want := range []string{"two_nul_adjacent.txt", "scattered_nul.txt"} {
		if !foundFiles[want] {
			t.Errorf("expected NUL-smuggled readable text file %s to be scanned, findings=%+v", want, findings)
		}
	}
	for name := range binaryFiles {
		if foundFiles[name] {
			t.Errorf("expected binary file %s to be skipped, findings=%+v", name, findings)
		}
	}
}

func TestV161BOMlessUTF16NonLatin(t *testing.T) {
	dir := t.TempDir()
	aws := testAWSKey()

	// >85% Arabic characters in the first 1024 bytes (fewer than 20% NUL bytes).
	arabicBlock := strings.Repeat("مرحبا بكم في ملف الاعدادات السري للتحقق من فك الترميز العربي بدون علامة الترتيب ", 10)
	fullArabicContent := "# " + arabicBlock + "\nAWS_KEY=" + aws + "\n"

	// 100% Arabic characters (zero NUL bytes in the first 1024 bytes).
	pureArabicNoSpaces := strings.Repeat("العربيةترميزنصيبدونفراغات", 25)
	pureArabicContent := pureArabicNoSpaces + "\nAWS_KEY=" + aws + "\n"

	// >85% Cyrillic characters in the first 1024 bytes.
	cyrillicBlock := strings.Repeat("Привет мир проверка декодирования кириллицы без метки порядка байтов ", 12)
	cyrillicContent := "# " + cyrillicBlock + "\nAWS_KEY=" + aws + "\n"

	files := map[string][]byte{
		"arabic_le_nobom.txt":      encodeUTF16LE(fullArabicContent, false),
		"arabic_be_nobom.txt":      encodeUTF16BE(fullArabicContent, false),
		"arabic_nonul_le.txt":      encodeUTF16LE(pureArabicContent, false),
		"arabic_nonul_be.txt":      encodeUTF16BE(pureArabicContent, false),
		"cyrillic_le_nobom.txt":    encodeUTF16LE(cyrillicContent, false),
		"arabic_utf8_normal.txt":   []byte(fullArabicContent),
		"arabic_utf8_with_nul.txt": append([]byte{0x00, 0x00}, []byte(fullArabicContent)...),
	}

	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0644); err != nil {
			t.Fatal(err)
		}
	}

	findings, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}

	foundFiles := map[string]bool{}
	for _, f := range findings {
		if f.RuleID == "AWS-ACCESS-KEY" {
			foundFiles[f.File] = true
		}
	}

	for name := range files {
		if !foundFiles[name] {
			t.Errorf("expected AWS-ACCESS-KEY to be detected in %s", name)
		}
	}

	// Ensure plain UTF-8 Arabic text is NOT falsely classified as BOM-less UTF-16.
	if order, ok := detectBOMlessUTF16([]byte(fullArabicContent)); ok {
		t.Fatalf("plain UTF-8 Arabic text falsely detected as UTF-16 (%v)", order)
	}
	if order, ok := detectBOMlessUTF16(files["arabic_utf8_with_nul.txt"]); ok {
		t.Fatalf("UTF-8 Arabic text with 2 NULs falsely detected as UTF-16 (%v)", order)
	}
}

func TestV161AccuracyCorpus(t *testing.T) {
	positives := []struct {
		name string
		line string
	}{
		{"openai_proj_many_dashes", `oa := "` + "sk-" + "proj-" + "Ab12-Cd34-Ef56-Gh78-Ij90-Kl12Mn34Op56" + `"`},
		{"openai_svcacct_many_dashes", `oa := "` + "sk-" + "svcacct-" + "Xy98-Zw76-Vu54-Ts32-Rq10-Po98Nm76Lk54" + `"`},
		{"db_url_pass_open_braces", `DSN="` + "post" + "gres://u:" + "Pass{{" + `123!@db.internal:5432/prod"`},
		{"db_url_pass_dollar_brace", `DSN="` + "post" + "gres://u:" + "x9${" + `realPass!@db.internal:5432/prod"`},
		{"db_url_pass_close_braces", `DSN="` + "post" + "gres://u:" + "Pass}}" + `123!@db.internal:5432/prod"`},
		{"dotted_v1_random_token", `api` + `Token := "` + "v1." + "k9M8p7Q6r5S4" + "t3U2v1W0xYzA" + `"`},
		{"dotted_prefixed_random_token", `auth` + `Token := "` + "tok_" + "k9M8p7Q6r5S4" + "." + "t3U2v1W0xYzA" + `"`},
		{"random_special_password", `db` + `Password := "` + "9f!K2#mP" + "8$vL4@qR" + `"`},
	}

	negatives := []struct {
		name string
		line string
	}{
		{"graphql_type_v2", `tokenType := "PasswordResetTokenMutationInputV2"`},
		{"i18n_pascal_year", `passwordMsg := "InvalidPasswordPolicyMessage2026"`},
		{"i18n_pascal_num", `authError := "UserAuthTokenExpiredMessage99"`},
		{"db_url_balanced_env", `DSN="` + "post" + `gres://${DB_USER}:${DB_PASS}@localhost:5432/app"`},
		{"db_url_balanced_mustache", `DSN="` + "post" + `gres://app:{{.Values.db.password}}@localhost:5432/app"`},
		{"db_url_balanced_angle", `DSN="` + "post" + `gres://app:<db_password>@localhost:5432/app"`},
		{"sk_slug_many_dashes", `slug := "sk-app-v2-prod-us-east-1-blue-green-deploy"`},
		{"dotted_i18n_camel_v2", `passwordMsg = "auth.errors.invalidPasswordComplexityV2"`},
	}

	rules := DefaultRules()
	tp, fn, tn, fp := 0, 0, 0, 0

	for _, p := range positives {
		findings, err := scanReader(strings.NewReader(p.line+"\n"), "corpus_v161.go", rules)
		if err != nil {
			t.Fatalf("positive %s error: %v", p.name, err)
		}
		if len(findings) > 0 {
			tp++
		} else {
			fn++
			t.Errorf("FALSE NEGATIVE [%s]: %s", p.name, p.line)
		}
	}

	for _, n := range negatives {
		findings, err := scanReader(strings.NewReader(n.line+"\n"), "corpus_v161.go", rules)
		if err != nil {
			t.Fatalf("negative %s error: %v", n.name, err)
		}
		if len(findings) == 0 {
			tn++
		} else {
			fp++
			t.Errorf("FALSE POSITIVE [%s]: got %+v for %s", n.name, findings, n.line)
		}
	}

	if fn > 0 || fp > 0 {
		t.Fatalf("v1.6.1 corpus expected 100%% precision/recall, got TP=%d FN=%d TN=%d FP=%d", tp, fn, tn, fp)
	}
}
