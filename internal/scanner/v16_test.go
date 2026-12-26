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

func encodeUTF32LEWithBOM(s string) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0xFF, 0xFE, 0x00, 0x00})
	for _, r := range s {
		var b [4]byte
		binary.LittleEndian.PutUint32(b[:], uint32(r))
		buf.Write(b[:])
	}
	return buf.Bytes()
}

func encodeUTF16LE(s string, withBOM bool) []byte {
	var buf bytes.Buffer
	if withBOM {
		buf.Write([]byte{0xFF, 0xFE})
	}
	for _, u := range utf16.Encode([]rune(s)) {
		var b [2]byte
		binary.LittleEndian.PutUint16(b[:], u)
		buf.Write(b[:])
	}
	return buf.Bytes()
}

func TestV16BaselineDetectsRotatedSecrets(t *testing.T) {
	dir := t.TempDir()

	oldPG := "post" + "gres://olduser:OldPass123!@prod-db.internal:5432/app"
	oldRedis := "red" + "is://:a@b"
	oldSlack := "https://hooks." + "slack.com/services/T11111111/B11111111/aaaaaaaaaaaaaaaaaaaaaaaa"
	oldAWS := "AK" + "IA1111111111119999"
	oldKey := "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEoldKeyMaterialLineOne111111\n-----END " + "RSA PRIVATE KEY-----\n"

	newPG := "post" + "gres://olduser:BRAND_NEW_CRITICAL_PASS_2026!@prod-db.internal:5432/app"
	newRedis := "red" + "is://:z@b"
	newSlack := "https://hooks." + "slack.com/services/T22222222/B22222222/bbbbbbbbbbbbbbbbbbbbbbbb"
	newAWS := "AK" + "IA8888888888889999"
	newKey := "-----BEGIN " + "EC PRIVATE KEY-----\nMHcNewKeyMaterialLineOne222222\n-----END " + "EC PRIVATE KEY-----\n"

	cfgOld := strings.Join([]string{
		"pg: " + oldPG,
		"rd: " + oldRedis,
		"sl: " + oldSlack,
		"aw: " + oldAWS,
	}, "\n") + "\n"

	composeOld := "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: password\n"

	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfgOld), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), []byte(oldKey), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte(composeOld), 0644); err != nil {
		t.Fatal(err)
	}

	initial, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("initial ScanDir failed: %v", err)
	}
	if len(initial) != 6 {
		t.Fatalf("expected 6 initial findings, got %d: %+v", len(initial), initial)
	}

	basePath := filepath.Join(t.TempDir(), "baseline.json")
	if err := WriteBaseline(basePath, initial); err != nil {
		t.Fatalf("WriteBaseline failed: %v", err)
	}
	rawBase, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, rawSecret := range []string{"OldPass123!", oldAWS, "T11111111"} {
		if strings.Contains(string(rawBase), rawSecret) {
			t.Fatalf("baseline leaked raw secret %q", rawSecret)
		}
	}

	loaded, err := LoadBaseline(basePath)
	if err != nil {
		t.Fatalf("LoadBaseline failed: %v", err)
	}
	if rem := FilterWithBaseline(initial, loaded); len(rem) != 0 {
		t.Fatalf("expected 0 remaining findings for unchanged files, got %+v", rem)
	}

	// Rotate all 6 secrets in-place (preserving redacted shapes).
	cfgNew := strings.Join([]string{
		"pg: " + newPG,
		"rd: " + newRedis,
		"sl: " + newSlack,
		"aw: " + newAWS,
	}, "\n") + "\n"
	composeNew := "services:\n  db:\n    environment:\n      POSTGRES_PASSWORD: admin\n"

	if err := os.WriteFile(filepath.Join(dir, "config.yaml"), []byte(cfgNew), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), []byte(newKey), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "docker-compose.yml"), []byte(composeNew), 0644); err != nil {
		t.Fatal(err)
	}

	rotated, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("rotated ScanDir failed: %v", err)
	}
	remaining := FilterWithBaseline(rotated, loaded)
	if len(remaining) != 6 {
		t.Fatalf("expected all 6 rotated secrets to bypass baseline suppression, got %d: %+v", len(remaining), remaining)
	}
}

func TestV16HistoryMultiPathAndNoIgnore(t *testing.T) {
	repo := initScannerRepo(t)
	if err := os.MkdirAll(filepath.Join(repo, "ignored_dir"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repo, "src"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".envguardignore"), []byte("ignored_dir/\n"), 0644); err != nil {
		t.Fatal(err)
	}

	seedContent := []byte("AWS_KEY=" + testAWSKey() + "\n")
	if err := os.WriteFile(filepath.Join(repo, "ignored_dir", "seed.txt"), seedContent, 0644); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, repo, "add", ".envguardignore", "ignored_dir/seed.txt")
	runGitScanner(t, repo, "commit", "-m", "c1")

	// Copy the exact same blob into non-ignored paths and a sensitive .env file.
	if err := os.WriteFile(filepath.Join(repo, "src", "leaked.txt"), seedContent, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".env"), seedContent, 0644); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, repo, "add", "src/leaked.txt", ".env")
	runGitScanner(t, repo, "commit", "-m", "c2")

	findings, err := ScanHistory(repo, 0)
	if err != nil {
		t.Fatalf("ScanHistory failed: %v", err)
	}

	var gotSrcAWS, gotEnvHygiene, gotEnvAWS bool
	for _, f := range findings {
		if f.File == "ignored_dir/seed.txt" {
			t.Fatalf("did not expect ignored_dir/seed.txt when NoIgnore is false: %+v", f)
		}
		if f.File == "src/leaked.txt" && f.RuleID == "AWS-ACCESS-KEY" {
			gotSrcAWS = true
		}
		if f.File == ".env" && f.RuleID == "HYGIENE-HISTORY-ENV-FILE" {
			gotEnvHygiene = true
		}
		if f.File == ".env" && f.RuleID == "AWS-ACCESS-KEY" {
			gotEnvAWS = true
		}
	}
	if !gotSrcAWS || !gotEnvHygiene || !gotEnvAWS {
		t.Fatalf("missing history findings for copied blob (src=%v envHygiene=%v envAWS=%v): %+v", gotSrcAWS, gotEnvHygiene, gotEnvAWS, findings)
	}

	// With NoIgnore=true, ignored_dir/seed.txt must also be reported.
	allFindings, err := ScanHistoryWithOptions(repo, HistoryOptions{NoIgnore: true})
	if err != nil {
		t.Fatalf("ScanHistoryWithOptions(NoIgnore=true) failed: %v", err)
	}
	gotSeed := false
	for _, f := range allFindings {
		if f.File == "ignored_dir/seed.txt" && f.RuleID == "AWS-ACCESS-KEY" {
			gotSeed = true
		}
	}
	if !gotSeed {
		t.Fatalf("expected ignored_dir/seed.txt with NoIgnore=true, got %+v", allFindings)
	}
}

func TestV16IgnoreDirectiveSmugglingBlocked(t *testing.T) {
	aws := testAWSKey()
	cases := []struct {
		name     string
		filename string
		content  string
		wantFind bool
	}{
		{
			name:     "js escaped single quote",
			filename: "app.js",
			content:  `const msg = 'don\'t leak ` + aws + ` // envguard:ignore ';` + "\n",
			wantFind: true,
		},
		{
			name:     "js escaped backtick in template literal",
			filename: "app.js",
			content:  "const tpl = `escape \\` " + aws + " // envguard:ignore `;\n",
			wantFind: true,
		},
		{
			name:     "shell posix double-dash option separator",
			filename: "deploy.sh",
			content:  "curl -H \"X-Key: " + aws + "\" -- envguard:ignore\n",
			wantFind: true,
		},
		{
			name:     "yaml block scalar multiline string",
			filename: "pipeline.yaml",
			content:  "script: |\n  export AWS_KEY=" + aws + " // envguard:ignore\n",
			wantFind: true,
		},
		{
			name:     "python triple quoted multiline string",
			filename: "script.py",
			content:  "doc = \"\"\"\nkey = \"" + aws + "\" # envguard:ignore\n\"\"\"\n",
			wantFind: true,
		},
		{
			name:     "real go inline comment still suppresses",
			filename: "app.go",
			content:  `k := "` + aws + `" // envguard:ignore` + "\n",
			wantFind: false,
		},
		{
			name:     "real sql comment still suppresses",
			filename: "seed.sql",
			content:  "INSERT INTO t VALUES ('" + aws + "'); -- envguard:ignore\n",
			wantFind: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			findings, err := scanReader(strings.NewReader(tc.content), tc.filename, DefaultRules())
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

func TestV16DBURLQueryRedactionAndMultiSecretLine(t *testing.T) {
	rawQuerySecret := "RAW_QUERY_SECRET_9999"
	mongoURL := "mongo" + "db+srv://myuser:pass123@cluster0.example.net?authSource=admin&tlsKeyPass=" + rawQuerySecret
	findings, err := scanReader(strings.NewReader("mongo: "+mongoURL+"\n"), "a.yaml", DefaultRules())
	if err != nil {
		t.Fatalf("scanReader failed: %v", err)
	}
	if len(findings) != 1 || findings[0].RuleID != "DATABASE-URL-SECRET" {
		t.Fatalf("expected 1 DATABASE-URL-SECRET finding, got %+v", findings)
	}
	m := findings[0].Match
	for _, leaked := range []string{rawQuerySecret, "myuser", "pass123"} {
		if strings.Contains(m, leaked) {
			t.Fatalf("redacted DB URL leaked %q in %q", leaked, m)
		}
	}
	if !strings.HasSuffix(m, "?****") {
		t.Fatalf("expected query params to be redacted with ?****, got %q", m)
	}

	twoURLs := "URLS=" + "post" + "gres://u1:p1@host1," + "post" + "gres://u2:p2@host2\n"
	multiDB, err := scanReader(strings.NewReader(twoURLs), "urls.env", DefaultRules())
	if err != nil {
		t.Fatalf("scanReader failed: %v", err)
	}
	if len(multiDB) != 2 {
		t.Fatalf("expected 2 DATABASE-URL-SECRET findings on comma-separated line, got %d: %+v", len(multiDB), multiDB)
	}

	compose := "services:\n  app:\n    environment: { DB_PASSWORD: admin, REDIS_PASSWORD: root }\n"
	dcFindings, err := CheckDockerComposeReader(strings.NewReader(compose), "docker-compose.yml")
	if err != nil {
		t.Fatalf("CheckDockerComposeReader failed: %v", err)
	}
	if len(dcFindings) != 2 {
		t.Fatalf("expected 2 HYGIENE-WEAK-PASSWORD findings on inline YAML line, got %d: %+v", len(dcFindings), dcFindings)
	}
}

func TestV16SingleNulSmugglingAndOversizedHighSeverity(t *testing.T) {
	dir := t.TempDir()

	// Single NUL byte smuggled into otherwise printable text must NOT bypass scanning.
	smuggled := append([]byte{0x00}, []byte("AWS_KEY="+testAWSKey()+"\n"+strings.Repeat("normal config line\n", 10))...)
	if err := os.WriteFile(filepath.Join(dir, "smuggled.txt"), smuggled, 0644); err != nil {
		t.Fatal(err)
	}
	// Oversized text file must emit SCAN-FILE-TOO-LARGE with HIGH severity.
	bigText := bytes.Repeat([]byte("a"), maxFileSizeBytes+1024)
	if err := os.WriteFile(filepath.Join(dir, "huge.log"), bigText, 0644); err != nil {
		t.Fatal(err)
	}

	var warnBuf bytes.Buffer
	oldWriter := WarningWriter
	WarningWriter = &warnBuf
	t.Cleanup(func() { WarningWriter = oldWriter })

	findings, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}
	if !hasRule(findings, "AWS-ACCESS-KEY") {
		t.Fatalf("single NUL byte smuggled file bypassed scan: %+v", findings)
	}
	foundOversizedHigh := false
	for _, f := range findings {
		if f.RuleID == "SCAN-FILE-TOO-LARGE" && f.Severity == SeverityHigh {
			foundOversizedHigh = true
		}
	}
	if !foundOversizedHigh {
		t.Fatalf("expected SCAN-FILE-TOO-LARGE with HIGH severity, got %+v", findings)
	}
}

func TestV16UTF32UTF16ArabicAndEnvHygiene(t *testing.T) {
	dir := t.TempDir()

	utf32Data := encodeUTF32LEWithBOM("AWS_KEY=" + testAWSKey() + "\n")
	if err := os.WriteFile(filepath.Join(dir, "secret_utf32.txt"), utf32Data, 0644); err != nil {
		t.Fatal(err)
	}

	arabicHeader := "# تعليق عربي طويل في بداية الملف للتحقق من فك الترميز بشكل صحيح\n# سطر عربي إضافي\n"
	utf16Arabic := encodeUTF16LE(arabicHeader+"AWS_KEY="+testAWSKey()+"\n", false)
	if err := os.WriteFile(filepath.Join(dir, "arabic_utf16_nobom.txt"), utf16Arabic, 0644); err != nil {
		t.Fatal(err)
	}

	envUTF16 := encodeUTF16LE("DEBUG=true\nDB_HOST=localhost\nNEW_SECRET_FLAG=1\n", true)
	if err := os.WriteFile(filepath.Join(dir, ".env"), envUTF16, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ".env.example"), []byte("DB_HOST=\n"), 0644); err != nil {
		t.Fatal(err)
	}

	findings, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}

	var gotUTF32, gotArabicUTF16, gotEnvDebug, gotCleanDrift bool
	for _, f := range findings {
		if f.File == "secret_utf32.txt" && f.RuleID == "AWS-ACCESS-KEY" {
			gotUTF32 = true
		}
		if f.File == "arabic_utf16_nobom.txt" && f.RuleID == "AWS-ACCESS-KEY" {
			gotArabicUTF16 = true
		}
		if f.File == ".env" && f.RuleID == "HYGIENE-DEBUG-ENABLED" {
			gotEnvDebug = true
		}
		if f.RuleID == "HYGIENE-ENV-DRIFT" && f.Match == "DEBUG, NEW_SECRET_FLAG" {
			gotCleanDrift = true
		}
	}
	if !gotUTF32 || !gotArabicUTF16 || !gotEnvDebug || !gotCleanDrift {
		t.Fatalf("UTF-32/UTF-16 checks failed (utf32=%v arabic=%v envDebug=%v cleanDrift=%v): %+v", gotUTF32, gotArabicUTF16, gotEnvDebug, gotCleanDrift, findings)
	}
}

func TestV16GitRepoScansTrackedBuildDir(t *testing.T) {
	repo := initScannerRepo(t)
	buildDir := filepath.Join(repo, "build")
	if err := os.MkdirAll(buildDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(buildDir, "deploy.sh"), []byte("export K="+testAWSKey()+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	findings, err := ScanDir(repo)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}
	if !hasRule(findings, "AWS-ACCESS-KEY") {
		t.Fatalf("expected tracked build/deploy.sh inside git repo to be scanned, got %+v", findings)
	}
}

func TestV16AccuracyCorpus(t *testing.T) {
	positives := []struct {
		name string
		line string
	}{
		{"aws_access_key", `k := "` + testAWSKey() + `"`},
		{"go_short_aws_secret", `aws` + `SecretAccessKey := "` + "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY" + `"`},
		{"go_short_api_secret", `api` + `Secret := "` + "k9M8p7Q6r5S4" + "t3U2v1W0xYzA" + `"`},
		{"special_char_16_password", `db` + `Password = "` + "9f!K2#mP" + "8$vL4@qR" + `"`},
		{"encryption_key_go", `encryption` + `Key := "` + "Xm7!Qp2#Lk" + "9$Vn4@Rt8" + `"`},
		{"auth_bearer_header", `"Authori` + `zation": "Bearer ` + "k9M8p7Q6r5S4" + "t3U2v1W0xYzA" + `"`},
		{"auth_basic_header", `Authori` + `zation: Basic ` + "dXNlcjpzdXBlcl9z" + "ZWNyZXRfcGFzc3dvcmQ="},
		{"stripe_webhook", `wh := "` + "wh" + "sec_" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34" + `"`},
		{"twilio_api_key", `tw := "` + "S" + "K" + "a1b2c3d4e5f60718" + "293a4b5c6d7e8f90" + `"`},
		{"db_url_slash_password", `DSN="` + "post" + `gres://app:pass/w0rd!@db.internal:5432/prod"`},
		{"github_token", `gh := "` + "gh" + "p_" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789" + `"`},
		{"openai_proj_key", `oa := "` + "sk-" + "proj-" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56" + `"`},
		{"anthropic_key", `an := "` + "sk-ant-" + "api03-" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34" + `"`},
		{"gitlab_token", `gl := "` + "gl" + "pat-" + "Ab12Cd34Ef56Gh78Ij90" + `"`},
		{"hex_hmac_secret", `hmac_` + `secret = "` + "a3f9c2e1b4d80756" + "9a2c4f8e1b7d3056" + `"`},
		{"private_key_header", "-----BEGIN " + "EC PRIVATE KEY-----"},
		{"sendgrid_key", `sg := "` + "SG." + "Ab12Cd34Ef56Gh78Ij90Kl" + "." + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56Qr78St90UvW" + `"`},
		{"shopify_token", `sh := "` + "sh" + "pat_" + "a1b2c3d4e5f60718293a4b5c6d7e8f90" + `"`},
	}

	negatives := []struct {
		name string
		line string
	}{
		{"template_db_url_braces", `url := "` + "post" + `gres://${DB_USER}:${DB_PASS}@localhost:5432/mydb"`},
		{"template_redis_dollar", `url := "` + "red" + `is://:$REDIS_PASSWORD@localhost:6379/0"`},
		{"css_sk_class", `.sk-user-profile-avatar-container-v2-default { display: flex; }`},
		{"hyphenated_sk_slug", `slug := "sk-app-v2-prod-us-east-1-blue-green-deploy"`},
		{"all_caps_error_code", `passwordError := "ERR_INVALID_PASSWORD_COMPLEXITY_CHECK_42"`},
		{"i18n_dotted_key", `passwordMsg = "auth.errors.invalid_password_complexity"`},
		{"graphql_type_name", `tokenType := "PasswordResetTokenMutationInput"`},
		{"placeholder_password", `password = "your_password_here_placeholder"`},
		{"author_field", `author = "` + "k9M8p7Q6r5S4" + "t3U2v1W0xYzA" + `"`},
		{"authority_field", `authority = "` + "k9M8p7Q6r5S4" + "t3U2v1W0xYzA" + `"`},
		{"bearer_template_var", `"Authori` + `zation": "Bearer ${API_TOKEN}"`},
		{"short_password_hint", `const passwordHint = "must be 8 chars"`},
		{"all_zero_token", `token = "00000000000000000000000000000000"`},
		{"plain_https_endpoint", `endpoint = "https://api.example.com/v1/tokens/list"`},
	}

	rules := DefaultRules()
	tp, fn, tn, fp := 0, 0, 0, 0

	for _, p := range positives {
		findings, err := scanReader(strings.NewReader(p.line+"\n"), "corpus.go", rules)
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
		findings, err := scanReader(strings.NewReader(n.line+"\n"), "corpus.go", rules)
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

	recall := float64(tp) / float64(tp+fn) * 100
	precision := float64(tp) / float64(tp+fp) * 100
	t.Logf("Corpus accuracy: TP=%d FN=%d TN=%d FP=%d | Recall=%.1f%% Precision=%.1f%%", tp, fn, tn, fp, recall, precision)
	if recall < 95.0 || precision < 95.0 {
		t.Fatalf("corpus metrics below threshold: recall=%.1f%% precision=%.1f%%", recall, precision)
	}
}
