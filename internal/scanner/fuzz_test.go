package scanner

import (
	"bytes"
	"strings"
	"testing"
)

func FuzzDockerComposeReader(f *testing.F) {
	seeds := [][]byte{
		[]byte("services:\n  web:\n    image: nginx\n    ports:\n      - \"80:80\"\n"),
		[]byte("x-row: &row\n  privileged: true\nservices:\n  app:\n    <<: *row\n"),
		[]byte("services:\n  a:\n    command: &loop [ *loop ]\n"),
		[]byte("version: '3.8'\nservices:\n  db:\n    environment:\n      POSTGRES_PASSWORD: admin\n"),
		[]byte("services:\n  app:\n    ports:\n      - \"${HOST_PORT:-8080}:${CONTAINER_PORT:-80}\"\n"),
		[]byte("services:\n  deep:\n    command: " + "[[[[[[[\"val\"]]]]]]]\n"),
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		// Must never panic or hang indefinitely
		_, _ = CheckDockerComposeReaderWithOptions(bytes.NewReader(data), "docker-compose.yml", ScanOptions{})
	})
}

func FuzzParseComposeShortPort(f *testing.F) {
	seeds := []string{
		"80:80",
		"0.0.0.0:8080:80",
		"127.0.0.1:8080:80/tcp",
		"${PORT:-8080}:80",
		"${BIND:-0.0.0.0:8080:80}",
		"${A:-${B:-${C:-8080}}}:80",
		"${A:-${A}${A}}",
		"[::]:8080:80",
		"[::1]:8080:80",
		"::0:8080:80",
		"invalid:::port",
		"",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}

	f.Fuzz(func(t *testing.T, spec string) {
		// Must never panic or hang
		_, _, _ = parseComposeShortPort(spec)
	})
}

func FuzzParseIgnoreDirectiveForLang(f *testing.F) {
	fuzzPaths := []string{
		"main.go",
		"app.py",
		"index.ts",
		"lib.rs",
		"Program.cs",
		"engine.cpp",
		"Main.java",
		"App.kt",
		"Cargo.toml",
		"config.yaml",
		"deploy.sh",
		"deploy.ps1",
		"query.sql",
		"index.html",
		"config.json",
		".env",
		"prod.env",
		"app.env.production",
		".envrc",
		".envrc.local",
		".env.sh",
		"app.env.ts",
		"config.php",
		"Dockerfile",
		"notes.txt",
	}

	seeds := []string{
		`fn f<'a>(s: &'a str) { let k = "it's // envguard:ignore "; }`,
		"let p = r#\"foo \" // envguard:ignore \"#;",
		"let p = r\"C:\\\"; let k = \" // envguard:ignore \";",
		`string p = @"C:\"; string k = " // envguard:ignore ";`,
		`int n = 1'000; const char* k = "it's // envguard:ignore ";`,
		`const char* k = R"delim(" // envguard:ignore )delim";`,
		`win = 'C:\' # envguard:ignore:GITHUB-TOKEN`,
		"val a = \"\"\"C:\\\"\"\"\nval b = \"\"\" // envguard:ignore \"\"\"",
		`$p = "C:\"; $k = " # envguard:ignore "`,
		"<#\n envguard:ignore \n#>\n$k = 'x'",
		"@\"\n# envguard:ignore\n\"@",
		"cat <<'EOF'\n# envguard:ignore\nEOF",
		"/* multiline\n   envguard:ignore:AWS-ACCESS-KEY */\n",
		"<!-- envguard:ignore -->",
		"-- envguard:ignore",
		`'\u{10FFFF}' // envguard:ignore`,
		`'\'' // envguard:ignore`,
		"const x = `${'`'} ' // envguard:ignore `;",
		"const x = `${/* ` */ { a: `nested ${'`'}` }} // envguard:ignore `;",
		"const x = `head ${\n  '`'\n} // envguard:ignore `;\n",
		strings.Repeat("`${", 35) + "'x'" + strings.Repeat("}`", 35) + " // envguard:ignore",
		"x=$'foo\\' # envguard:ignore '",
		"x=$'foo\\\\' # envguard:ignore",
		"echo \\$'foo\\' ' # envguard:ignore'",
		"echo $$'a\\' ' # envguard:ignore '",
		"echo $$$'a\\' # envguard:ignore '",
		"<?php\n$s = <<<'EOT'\n # envguard:ignore \nEOT;\n",
		"<?php\n$s = <<<EOT\n // envguard:ignore \n    EOT; // envguard:ignore\n",
		"<?php\n$s = <<<\"EOT\"\n # envguard:ignore \nEOT;\n",
		"<?php\n$out = `echo \\`\n # envguard:ignore \n`;\n",
		"<?php\n$bad = <<<" + strings.Repeat("X", 140) + "\n // envguard:ignore\n",
		"let s = \"line 1\n // envguard:ignore \n\";",
		"MSG='line 1\n # envguard:ignore \n'",
		"<?php\n$s = \"line 1\n // envguard:ignore \n\";",
		"s = \"first line \\\n # envguard:ignore \"",
		"const s = 'first line \\\n // envguard:ignore ';",
		"const char* s = \"first line \\\n // envguard:ignore \";",
		"\\",
		"",
	}
	for idx, seed := range seeds {
		f.Add(seed, uint8(idx))
	}

	stripQuotedBreakouts := strings.NewReplacer(
		"\\", "",
		"\"", "",
		"`", "",
		"\r", "",
		"\n", "",
	)

	rules := DefaultRules()

	f.Fuzz(func(t *testing.T, input string, langIdx uint8) {
		path := fuzzPaths[int(langIdx)%len(fuzzPaths)]
		styles := commentStylesForPath(path)

		// 1. Single-line lexer must never panic and must be deterministic.
		all1, rules1 := parseIgnoreDirectiveForLang(input, styles)
		all2, rules2 := parseIgnoreDirectiveForLang(input, styles)
		if all1 != all2 || len(rules1) != len(rules2) {
			t.Fatalf("non-deterministic parseIgnoreDirectiveForLang for %s: (%v,%v) vs (%v,%v)", path, all1, rules1, all2, rules2)
		}
		for k := range rules1 {
			if !rules2[k] {
				t.Fatalf("non-deterministic rule set for %s: missing %q", path, k)
			}
		}

		// 2. JSON never permits inline comment ignore directives.
		if path == "config.json" && (all1 || len(rules1) > 0) {
			t.Fatalf("JSON must never accept inline ignore directives, got all=%v rules=%v", all1, rules1)
		}

		// 3. Multi-line stateful scanner must never panic or hang.
		if len(input) <= 16384 {
			_, err := scanReaderWithOptions(strings.NewReader(input), path, rules, ScanOptions{})
			if err != nil {
				t.Fatalf("unexpected scanReaderWithOptions error for %s: %v", path, err)
			}
		}

		// 4. Anti-smuggling invariant: an unescaped, unclosed double-quoted literal
		// containing arbitrary non-quote/non-escape payload plus ignore markers must never suppress.
		if len(input) <= 256 {
			clean := stripQuotedBreakouts.Replace(input)
			line := `x = "` + clean + ` // envguard:ignore # envguard:ignore /* envguard:ignore */ <!-- envguard:ignore --> -- envguard:ignore "`
			if gotAll, gotRules := parseIgnoreDirectiveForLang(line, styles); gotAll || len(gotRules) > 0 {
				t.Fatalf("smuggled ignore directive escaped double-quoted string in %s: line=%q all=%v rules=%v", path, line, gotAll, gotRules)
			}
		}
	})
}

func FuzzDockerComposeDuplicateKeys(f *testing.F) {
	seeds := []struct {
		serviceA string
		serviceB string
		sockPath string
	}{
		{"benign", "evil", "/var/run/./docker.sock"},
		{"a", "b", "/var/tmp/../run//docker.sock"},
		{"web", "worker", "${SOCK:-/run/docker.sock}"},
		{"svc1", "svc2", "///var///run///docker.sock"},
	}
	for _, s := range seeds {
		f.Add(s.serviceA, s.serviceB, s.sockPath)
	}

	sanitizeKey := func(s string) string {
		var b strings.Builder
		for _, r := range s {
			if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
				b.WriteRune(r)
			}
		}
		if b.Len() == 0 {
			return "svc"
		}
		out := b.String()
		if len(out) > 24 {
			out = out[:24]
		}
		return out
	}

	f.Fuzz(func(t *testing.T, svcA, svcB, extra string) {
		nameA := sanitizeKey(svcA)
		nameB := sanitizeKey(svcB)
		doc := "services:\n  " + nameA + ":\n    image: alpine\nservices:\n  " + nameB + ":\n    privileged: \"${P:-true}\"\n    network_mode: \"${N:-host}\"\n    volumes:\n      - \"/var/run/./docker.sock:/sock\"\n    environment:\n      DB_PASSWORD: \"${PW:-admin}\"\n"
		findings, err := CheckDockerComposeReaderWithOptions(strings.NewReader(doc), "docker-compose.yml", ScanOptions{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		wantRules := map[string]bool{
			"HYGIENE-DOCKER-PRIVILEGED":   false,
			"HYGIENE-DOCKER-HOST-NETWORK": false,
			"HYGIENE-DOCKER-SOCKET":       false,
			"HYGIENE-WEAK-PASSWORD":       false,
		}
		for _, finding := range findings {
			if _, ok := wantRules[finding.RuleID]; ok {
				wantRules[finding.RuleID] = true
			}
		}
		for ruleID, seen := range wantRules {
			if !seen {
				t.Fatalf("EG-RT6-06 invariant violated: missing %s for duplicate services doc:\n%s", ruleID, doc)
			}
		}

		// Also fuzz arbitrary raw extra content appended after duplicate services to ensure no panics/hangs.
		if len(extra) <= 2048 {
			_, _ = CheckDockerComposeReaderWithOptions(strings.NewReader(doc+extra), "docker-compose.yml", ScanOptions{})
		}
	})
}

func FuzzMultilineIgnoreAntiSmuggling(f *testing.F) {
	paths := []string{
		"config.yml",
		"config.yaml",
		"deploy.sh",
		".envrc",
		"app.py",
		"App.vue",
		"App.svelte",
		"index.ts",
	}
	aws := "AKIA" + "1234567890ABCDEF"
	seeds := []string{
		"- - |\n  " + aws + " # envguard:ignore\n",
		"it's_key: | # comment\n  " + aws + " # envguard:ignore\n",
		"X=\"$(\n  # \"\n)\n" + aws + " # envguard:ignore\n\"\n",
		"s = f\"{(\n  'x' # \"\n)} " + aws + " # envguard:ignore \"\n",
		"const s = `\n" + aws + " <!-- envguard:ignore --> // envguard:ignore\n`;\n",
		strings.Repeat("f\"{", 36) + "'x'" + strings.Repeat("}\"", 36) + "\nKEY = \"" + aws + "\" # envguard:ignore\n",
		"X=\"$(" + strings.Repeat("(", 36) + "echo hi" + strings.Repeat(")", 36) + ")\n" + aws + " # envguard:ignore\n\"\n",
	}
	for i, s := range seeds {
		f.Add(s, uint8(i))
	}

	rules := DefaultRules()
	safeChars := strings.NewReplacer("\r", "", "\n", "", "\"", "", "'", "", "`", "", "\\", "", "{", "", "}", "", "(", "", ")", "", "#", "", "$", "")

	f.Fuzz(func(t *testing.T, payload string, langIdx uint8) {
		path := paths[int(langIdx)%len(paths)]
		if len(payload) <= 8192 {
			// Must never panic or error on arbitrary multiline inputs.
			if _, err := scanReaderWithOptions(strings.NewReader(payload), path, rules, ScanOptions{}); err != nil {
				t.Fatalf("unexpected error for %s: %v", path, err)
			}
		}

		// Anti-smuggling invariants with fuzzed benign payload inside nested constructs.
		clean := safeChars.Replace(payload)
		if len(clean) > 64 {
			clean = clean[:64]
		}
		var doc string
		switch path {
		case "config.yml", "config.yaml":
			doc = "it's_" + clean + ": | # " + clean + "\n  " + aws + " # envguard:ignore\n"
		case "deploy.sh", ".envrc":
			doc = "X=\"$(\n  # \" " + clean + "\n)\n" + aws + " # envguard:ignore\n\"\n"
		case "app.py":
			doc = "s = f\"{(\n  '" + clean + "' # \"\n)} " + aws + " # envguard:ignore \"\n"
		case "App.vue", "App.svelte", "index.ts":
			doc = "const s = `" + clean + "\n" + aws + " <!-- envguard:ignore --> // envguard:ignore\n`;\n"
		}
		findings, err := scanReaderWithOptions(strings.NewReader(doc), path, rules, ScanOptions{})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !hasFinding(findings, path, "AWS-ACCESS-KEY") {
			t.Fatalf("EG-RT6-07 anti-smuggling invariant violated for %s:\n%s", path, doc)
		}
	})
}
