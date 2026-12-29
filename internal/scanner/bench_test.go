package scanner

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func runGitBench(b *testing.B, dir string, args ...string) {
	b.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		b.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func initBenchRepo(b *testing.B) string {
	b.Helper()
	dir := b.TempDir()
	runGitBench(b, dir, "init")
	runGitBench(b, dir, "config", "user.email", "bench@example.com")
	runGitBench(b, dir, "config", "user.name", "Envguard Bench")
	return dir
}

func syntheticGoFile(idx int) string {
	var sb strings.Builder
	sb.Grow(3072)
	fmt.Fprintf(&sb, "package svc%d\n\nimport (\n\t\"fmt\"\n\t\"strings\"\n)\n\n", idx%20)
	for j := 0; j < 25; j++ {
		fmt.Fprintf(&sb, "// Handler%d_%d processes configuration requests safely.\n", idx, j)
		fmt.Fprintf(&sb, "func Handler%d_%d(input string) string {\n", idx, j)
		fmt.Fprintf(&sb, "\tval := strings.TrimSpace(input)\n")
		fmt.Fprintf(&sb, "\treturn fmt.Sprintf(\"service-%%d-handler-%%d:%%s\", %d, %d, val)\n", idx, j)
		sb.WriteString("}\n\n")
	}
	return sb.String()
}

func syntheticJSFile(idx int) string {
	var sb strings.Builder
	sb.Grow(3072)
	fmt.Fprintf(&sb, "// Module %d\nexport const serviceName = 'svc-%d';\n", idx, idx)
	for j := 0; j < 25; j++ {
		fmt.Fprintf(&sb, "export function computeItem%d_%d(a, b) {\n", idx, j)
		fmt.Fprintf(&sb, "  const label = `module-%d-item-%d-${a}`;\n", idx, j)
		fmt.Fprintf(&sb, "  return { label, total: a + b, ok: true };\n")
		sb.WriteString("}\n")
	}
	return sb.String()
}

func populateSyntheticTree(b *testing.B, root string, fileCount int, withGit bool) {
	b.Helper()

	writeFile := func(rel, content string) {
		b.Helper()
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			b.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0644); err != nil {
			b.Fatal(err)
		}
	}

	writeFile(".gitignore", "node_modules/\ndist/\n*.log\n.env.local\n")
	writeFile(".envguardignore", "fixtures/\n*.generated.js\n")

	for i := 0; i < fileCount; i++ {
		subDir := fmt.Sprintf("pkg/mod%02d", i%15)
		if i%2 == 0 {
			writeFile(fmt.Sprintf("%s/service_%03d.go", subDir, i), syntheticGoFile(i))
		} else {
			writeFile(fmt.Sprintf("%s/client_%03d.js", subDir, i), syntheticJSFile(i))
		}
	}

	// Multiple .env and .env.example files across subdirectories plus nested .gitignore.
	for i := 0; i < 10; i++ {
		svcDir := fmt.Sprintf("services/svc%02d", i)
		if i%2 == 0 {
			writeFile(svcDir+"/.gitignore", ".env\n")
		}
		writeFile(svcDir+"/.env", fmt.Sprintf("APP_ENV=production\nSERVICE_PORT=%d\nDEBUG=%v\nEXTRA_KEY_%d=value\n", 8000+i, i%3 == 0, i))
		writeFile(svcDir+"/.env.example", "APP_ENV=\nSERVICE_PORT=\nDEBUG=false\n")
	}

	// A couple of Docker Compose files and a file with an actual test secret.
	writeFile("docker-compose.yml", "services:\n  api:\n    image: alpine:3.20\n    ports:\n      - \"127.0.0.1:8080:8080\"\n    environment:\n      APP_ENV: production\n")
	writeFile("pkg/mod00/leaked_config.go", fmt.Sprintf("package mod00\nconst leaked = %q\n", "AKIA"+"IOSFODNN7EXAMPLE"))

	if withGit {
		runGitBench(b, root, "add", ".")
		runGitBench(b, root, "commit", "-m", "seed benchmark repo")
	}
}

func BenchmarkScanDirWithOptions(b *testing.B) {
	oldWriter := WarningWriter
	WarningWriter = io.Discard
	b.Cleanup(func() { WarningWriter = oldWriter })

	b.Run("GitRepo_300Files", func(b *testing.B) {
		repo := initBenchRepo(b)
		populateSyntheticTree(b, repo, 300, true)

		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			findings, err := ScanDirWithOptions(repo, ScanOptions{})
			if err != nil {
				b.Fatalf("ScanDirWithOptions failed: %v", err)
			}
			if len(findings) == 0 {
				b.Fatal("expected non-empty findings in synthetic repo")
			}
		}
	})

	b.Run("NonGit_300Files", func(b *testing.B) {
		dir := b.TempDir()
		populateSyntheticTree(b, dir, 300, false)

		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			findings, err := ScanDirWithOptions(dir, ScanOptions{})
			if err != nil {
				b.Fatalf("ScanDirWithOptions failed: %v", err)
			}
			if len(findings) == 0 {
				b.Fatal("expected non-empty findings in synthetic dir")
			}
		}
	})
}

func BenchmarkScanStagedWithOptions(b *testing.B) {
	oldWriter := WarningWriter
	WarningWriter = io.Discard
	b.Cleanup(func() { WarningWriter = oldWriter })

	for _, count := range []int{100, 500} {
		b.Run(fmt.Sprintf("Staged_%dFiles", count), func(b *testing.B) {
			repo := initBenchRepo(b)
			for i := 0; i < count; i++ {
				var rel, content string
				switch {
				case i%25 == 0:
					rel = fmt.Sprintf("services/svc%03d/.env", i)
					content = fmt.Sprintf("APP_ENV=staging\nDEBUG=%v\nAPI_PORT=%d\n", i%50 == 0, 9000+i)
				case i%2 == 0:
					rel = fmt.Sprintf("src/pkg%02d/file_%03d.go", i%10, i)
					content = syntheticGoFile(i)
				default:
					rel = fmt.Sprintf("src/pkg%02d/file_%03d.js", i%10, i)
					content = syntheticJSFile(i)
				}
				full := filepath.Join(repo, filepath.FromSlash(rel))
				if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
					b.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(content), 0644); err != nil {
					b.Fatal(err)
				}
			}
			runGitBench(b, repo, "add", ".")

			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				findings, err := ScanStagedWithOptions(repo, ScanOptions{})
				if err != nil {
					b.Fatalf("ScanStagedWithOptions failed: %v", err)
				}
				if len(findings) == 0 {
					b.Fatal("expected staged .env findings")
				}
			}
		})
	}
}

func BenchmarkScanFileContent(b *testing.B) {
	oldWriter := WarningWriter
	WarningWriter = io.Discard
	b.Cleanup(func() { WarningWriter = oldWriter })

	rules := DefaultRules()

	b.Run("LongMinifiedLine", func(b *testing.B) {
		var sb strings.Builder
		sb.Grow(70 * 1024)
		for i := 0; i < 1000; i++ {
			fmt.Fprintf(&sb, "function f%d(a,b){return a+b+\"segment_%04d_clean_payload\";}", i, i)
		}
		sb.WriteString(`var k="AKIA` + `IOSFODNN7EXAMPLE";`)
		content := []byte(sb.String())

		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			findings, err := scanFileContentWithRules(content, "bundle.min.js", rules, ScanOptions{}, false)
			if err != nil {
				b.Fatalf("scanFileContentWithRules failed: %v", err)
			}
			if len(findings) == 0 {
				b.Fatal("expected finding in minified line")
			}
		}
	})

	b.Run("NULPaddedFile", func(b *testing.B) {
		var buf bytes.Buffer
		buf.Grow(32 * 1024)
		for i := 0; i < 200; i++ {
			fmt.Fprintf(&buf, "CONFIG_ITEM_%03d=value_%03d\n", i, i)
			buf.WriteByte(0x00)
		}
		// Split secret with embedded NUL to exercise the intentional secondary NUL-stripped pass.
		buf.WriteString("AWS_KEY=AKIA\x00IOSFODNN7EXAMPLE\n")
		content := buf.Bytes()

		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			findings, err := scanFileContentWithRules(content, "padded.env", rules, ScanOptions{}, true)
			if err != nil {
				b.Fatalf("scanFileContentWithRules failed: %v", err)
			}
			if len(findings) == 0 {
				b.Fatal("expected finding in NUL-padded file")
			}
		}
	})
}
