package scanner

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRulesAndRedaction(t *testing.T) {
	rules := DefaultRules()
	sample := strings.Join([]string{
		`AWS = "AKIAIOSFODNN7EXAMPLE"`,
		`CLAUDE = "sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456"`,
		`DB = "postgres://admin:TopSecret123@db.example.com:5432/prod"`,
	}, "\n")

	findings, err := scanReader(strings.NewReader(sample), "config.go", rules)
	if err != nil {
		t.Fatalf("scanReader failed: %v", err)
	}

	if len(findings) != 3 {
		t.Fatalf("expected 3 findings, got %d: %+v", len(findings), findings)
	}

	if findings[0].RuleID != "AWS-ACCESS-KEY" || findings[0].Match != "AKIA****MPLE" {
		t.Errorf("unexpected AWS finding: %+v", findings[0])
	}
	if findings[1].RuleID != "ANTHROPIC-API-KEY" {
		t.Errorf("expected ANTHROPIC-API-KEY, got %s", findings[1].RuleID)
	}
	if findings[2].RuleID != "DATABASE-URL-SECRET" || findings[2].Match != "postgres://****:****@db.example.com:5432/prod" {
		t.Errorf("unexpected DB finding: %+v", findings[2])
	}
}

func TestHighEntropyDetection(t *testing.T) {
	if _, ok := DetectHighEntropySecret(`API_SECRET = "x9K2mP7qR4vW8zB3nL6jT1cF5hD0sY"`); !ok {
		t.Errorf("expected high entropy secret to be detected")
	}
	if _, ok := DetectHighEntropySecret(`API_SECRET = "aaaaaaaaaaaaaaaaaaaaaaaaaaaa"`); ok {
		t.Errorf("expected low entropy placeholder not to be detected")
	}
}

func TestDockerComposeHygiene(t *testing.T) {
	compose := strings.Join([]string{
		"services:",
		"  app:",
		"    privileged: true",
		"    privileged: true # envguard:ignore",
		"    volumes:",
		"      - /var/run/docker.sock:/var/run/docker.sock",
		"    environment:",
		"      DB_PASSWORD: admin",
	}, "\n")

	findings, err := CheckDockerComposeReader(strings.NewReader(compose), "docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 3 {
		t.Fatalf("expected 3 docker hygiene findings, got %d: %+v", len(findings), findings)
	}
}

func TestScanDirWithEnvguardIgnore(t *testing.T) {
	dir := t.TempDir()

	write := func(rel, content string) {
		t.Helper()
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}

	write(".gitignore", ".env\n")
	write(".env", "DEBUG=true\nAPI_KEY=123\n")
	write(".env.example", "DEBUG=false\n")
	write(".envguardignore", "fixtures/\n*.mock.txt\n")
	write("fixtures/sample.txt", `KEY="AKIAIOSFODNN7EXAMPLE"`)
	write("demo.mock.txt", `KEY="AKIAIOSFODNN7EXAMPLE"`)
	write("real.go", `const key = "AKIAIOSFODNN7EXAMPLE"`)

	findings, err := ScanDir(dir)
	if err != nil {
		t.Fatalf("ScanDir failed: %v", err)
	}

	if len(findings) != 2 {
		t.Fatalf("expected 2 findings (env drift + real.go), got %d: %+v", len(findings), findings)
	}
}
