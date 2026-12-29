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
