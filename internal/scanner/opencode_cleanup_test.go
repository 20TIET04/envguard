package scanner

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestOpenCodeLongEnvguardIgnoreLineNotTruncated(t *testing.T) {
	t.Run("LoadIgnoreMatcherFromReader handles >64 KiB line and preserves subsequent rules", func(t *testing.T) {
		longLine := "# " + strings.Repeat("a", 70*1024) + "\nignored_secret.go\n"
		m, err := LoadIgnoreMatcherFromReader(strings.NewReader(longLine))
		if err != nil {
			t.Fatalf("LoadIgnoreMatcherFromReader failed on >64 KiB line: %v", err)
		}
		if !m.Match("ignored_secret.go") {
			t.Fatalf("expected rule after >64 KiB line to match")
		}
	})

	t.Run("LoadIgnoreMatcherFromReader returns error when line exceeds maxIgnoreLineBytes cap", func(t *testing.T) {
		tooLong := strings.Repeat("a", maxIgnoreLineBytes+1024) + "\nignored_secret.go\n"
		if _, err := LoadIgnoreMatcherFromReader(strings.NewReader(tooLong)); err == nil {
			t.Fatalf("expected LoadIgnoreMatcherFromReader to return error for line exceeding %d bytes", maxIgnoreLineBytes)
		}
	})

	t.Run("ScanDir respects rule after >64 KiB line in .envguardignore", func(t *testing.T) {
		dir := t.TempDir()
		longComment := "# " + strings.Repeat("a", 70*1024) + "\nignored_secret.go\n"
		if err := os.WriteFile(filepath.Join(dir, ".envguardignore"), []byte(longComment), 0644); err != nil {
			t.Fatal(err)
		}
		aws := testAWSKey()
		if err := os.WriteFile(filepath.Join(dir, "ignored_secret.go"), []byte("package main\nvar k = \""+aws+"\"\n"), 0644); err != nil {
			t.Fatal(err)
		}

		findings, err := ScanDir(dir)
		if err != nil {
			t.Fatalf("ScanDir failed: %v", err)
		}
		if len(findings) != 0 {
			t.Fatalf("expected ignored_secret.go after >64 KiB line in .envguardignore to be ignored, got %+v", findings)
		}
	})
}

func TestOpenCodeHygienePropagatesIgnoredFilesNoIndexError(t *testing.T) {
	repo := initScannerRepo(t)
	if err := os.WriteFile(filepath.Join(repo, ".gitignore"), []byte(".env\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".env"), []byte("APP_KEY=1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	runGitScanner(t, repo, "add", ".gitignore")
	runGitScanner(t, repo, "add", "-f", ".env")
	runGitScanner(t, repo, "commit", "-m", "track .env")

	origFn := ignoredFilesNoIndex
	ignoredFilesNoIndex = func(dir string, relPaths []string) (map[string]bool, error) {
		return nil, errors.New("simulated check-ignore --no-index failure")
	}
	t.Cleanup(func() { ignoredFilesNoIndex = origFn })

	findings, err := CheckConfigHygiene(repo)
	if err == nil || !strings.Contains(err.Error(), "simulated check-ignore --no-index failure") {
		t.Fatalf("expected IgnoredFilesNoIndex error to be propagated, got %v", err)
	}
	var envFinding *Finding
	for i := range findings {
		if findings[i].RuleID == "HYGIENE-ENV-NOT-IGNORED" {
			envFinding = &findings[i]
			break
		}
	}
	if envFinding == nil {
		t.Fatalf("expected HYGIENE-ENV-NOT-IGNORED finding, got %+v", findings)
	}
	if strings.Contains(envFinding.FixHint, "add '.env' to your .gitignore") {
		t.Fatalf("must not emit misleading add-to-.gitignore hint when IgnoredFilesNoIndex failed: %q", envFinding.FixHint)
	}
}

func TestOpenCodeEnvguardIgnoreDirectoryAndPermissionErrors(t *testing.T) {
	t.Run("directory named .envguardignore returns error", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, ".envguardignore"), 0755); err != nil {
			t.Fatal(err)
		}
		if _, err := ScanDir(dir); err == nil {
			t.Fatalf("expected ScanDir to report error when .envguardignore is a directory")
		}
		if _, err := CheckConfigHygiene(dir); err == nil {
			t.Fatalf("expected CheckConfigHygiene to report error when .envguardignore is a directory")
		}
	})

	t.Run("unreadable .envguardignore returns error", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("skipping POSIX chmod permission test on Windows or root")
		}
		dir := t.TempDir()
		ign := filepath.Join(dir, ".envguardignore")
		if err := os.WriteFile(ign, []byte("foo.txt\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(ign, 0000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(ign, 0644) })

		if _, err := CheckConfigHygiene(dir); err == nil {
			t.Fatalf("expected CheckConfigHygiene to report error for unreadable .envguardignore")
		}
	})
}

func TestOpenCodeHygienePropagatesClosedRootLstatError(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("APP_KEY=1\n"), 0644); err != nil {
		t.Fatal(err)
	}
	rootFS, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	// Closing rootFS forces rootFS.Lstat inside isRegularNonSymlinkInRoot to return
	// an unexpected I/O error (fs.ErrClosed) rather than os.ErrNotExist.
	if err := rootFS.Close(); err != nil {
		t.Fatal(err)
	}

	_, hErr := checkConfigHygieneInRoot(dir, rootFS, &IgnoreMatcher{}, ScanOptions{})
	if hErr == nil {
		t.Fatalf("expected checkConfigHygieneInRoot to report unexpected Lstat I/O error instead of silently skipping")
	}
}

func TestOpenCodeParseEnvKeysPropagatesReadErrors(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("skipping POSIX chmod permission test on Windows or root")
	}

	t.Run("unreadable .env.example propagates error without false HYGIENE-ENV-DRIFT", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(".env\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("APP_KEY=secret\n"), 0644); err != nil {
			t.Fatal(err)
		}
		exPath := filepath.Join(dir, ".env.example")
		if err := os.WriteFile(exPath, []byte("APP_KEY=\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(exPath, 0000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(exPath, 0644) })

		findings, err := CheckConfigHygiene(dir)
		if err == nil {
			t.Fatalf("expected CheckConfigHygiene to return error on unreadable .env.example")
		}
		if hasRule(findings, "HYGIENE-ENV-DRIFT") {
			t.Fatalf("must not emit false HYGIENE-ENV-DRIFT when .env.example cannot be read, got %+v", findings)
		}
	})

	t.Run("unreadable ignored .env propagates error instead of silent drift suppression", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(".env\n"), 0644); err != nil {
			t.Fatal(err)
		}
		envPath := filepath.Join(dir, ".env")
		if err := os.WriteFile(envPath, []byte("APP_KEY=secret\nMISSING_IN_EXAMPLE=1\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".env.example"), []byte("APP_KEY=\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(envPath, 0000); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(envPath, 0644) })

		_, err := CheckConfigHygiene(dir)
		if err == nil {
			t.Fatalf("expected CheckConfigHygiene to return error on unreadable .env during drift check")
		}
	})
}

func TestOpenCodeIsLikelyCodeIdentifierMultibyteUTF8(t *testing.T) {
	cases := []struct {
		name string
		val  string
		want bool
	}{
		{
			name: "Hebrew dotted i18n identifier (lead byte 0xD7 is not a Latin-1 letter)",
			val:  "אבג.דהו.שגיאה",
			want: true,
		},
		{
			name: "Full-width ALL_CAPS_SNAKE_CASE (lead byte 0xEF is lowercase Latin-1)",
			val:  "ＡＢＣ_ＤＥＦ_ＧＨＩ",
			want: true,
		},
		{
			name: "Cyrillic ALL_CAPS_SNAKE_CASE",
			val:  "ОШИБКА_ДОСТУПА_КОД",
			want: true,
		},
		{
			name: "Cyrillic dotted i18n key",
			val:  "ошибка.доступа.пароль",
			want: true,
		},
		{
			name: "Full-width dotted identifier",
			val:  "ａｂｃ.ｄｅｆ.ｇｈｉ",
			want: true,
		},
		{
			name: "Empty string does not panic",
			val:  "",
			want: false,
		},
		{
			name: "Invalid UTF-8 lead byte 0xD0 does not match uppercase",
			val:  "\xd0_ABC",
			want: false,
		},
		{
			name: "Invalid UTF-8 lead byte in dotted segment rejected",
			val:  "\xd0.abc",
			want: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := isLikelyCodeIdentifier(tc.val)
			if got != tc.want {
				t.Errorf("isLikelyCodeIdentifier(%q) = %v, want %v", tc.val, got, tc.want)
			}
		})
	}
}
