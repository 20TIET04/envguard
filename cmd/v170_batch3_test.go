package cmd

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestV170Batch3WorkflowsAndDependabotHygiene(t *testing.T) {
	pinnedActionRE := regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[0-9a-f]{40}$`)

	checkPinnedUses := func(t *testing.T, name string, raw []byte) map[string]any {
		t.Helper()
		var doc map[string]any
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s is not valid YAML: %v", name, err)
		}
		var walk func(v any)
		walk = func(v any) {
			switch node := v.(type) {
			case map[string]any:
				if uses, ok := node["uses"].(string); ok {
					if !pinnedActionRE.MatchString(uses) {
						t.Errorf("%s has non-SHA-pinned action ref: %q", name, uses)
					}
				}
				for _, child := range node {
					walk(child)
				}
			case []any:
				for _, item := range node {
					walk(item)
				}
			}
		}
		walk(doc)
		return doc
	}

	ciRaw, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	checkPinnedUses(t, "ci.yml", ciRaw)
	ciText := string(ciRaw)
	for _, want := range []string{
		"macos-26-intel",
		"windows-latest",
		"fail-fast: false",
		"timeout-minutes: 20",
		"go test -race -count=1 -timeout=10m ./...",
		"go test -count=1 -timeout=10m ./...",
		"FuzzDockerComposeReader",
		"FuzzParseComposeShortPort",
		"FuzzParseIgnoreDirectiveForLang",
		"FuzzTerminalText",
	} {
		if !strings.Contains(ciText, want) {
			t.Errorf("ci.yml missing expected entry %q", want)
		}
	}

	relRaw, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	checkPinnedUses(t, "release.yml", relRaw)
	relText := string(relRaw)
	for _, want := range []string{
		"workflow_dispatch:",
		"anchore/sbom-action@",
		"sigstore/cosign-installer@",
		"actions/attest-build-provenance@",
		`govulncheck" -mode=binary dist/envguard`,
		`govulncheck" -mode=binary dist/envguard.exe`,
		"sha256sum -c checksums.txt",
		"cosign sign-blob --yes",
		"dist/checksums.txt.sigstore.json",
		"startsWith(github.ref, 'refs/tags/v')",
	} {
		if !strings.Contains(relText, want) {
			t.Errorf("release.yml missing expected entry %q", want)
		}
	}

	for _, extra := range []string{
		filepath.Join("..", ".github", "workflows", "codeql.yml"),
		filepath.Join("..", "action.yml"),
	} {
		raw, err := os.ReadFile(extra)
		if err != nil {
			t.Fatal(err)
		}
		checkPinnedUses(t, filepath.Base(extra), raw)
	}

	depRaw, err := os.ReadFile(filepath.Join("..", ".github", "dependabot.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var depDoc struct {
		Version int `yaml:"version"`
		Updates []struct {
			PackageEcosystem string `yaml:"package-ecosystem"`
			Directory        string `yaml:"directory"`
			Schedule         struct {
				Interval string `yaml:"interval"`
			} `yaml:"schedule"`
			OpenPRLimit int `yaml:"open-pull-requests-limit"`
		} `yaml:"updates"`
	}
	if err := yaml.Unmarshal(depRaw, &depDoc); err != nil {
		t.Fatalf("dependabot.yml is not valid YAML: %v", err)
	}
	if depDoc.Version != 2 {
		t.Fatalf("dependabot.yml version = %d, want 2", depDoc.Version)
	}
	ecos := make(map[string]bool)
	for _, u := range depDoc.Updates {
		if u.Schedule.Interval != "weekly" {
			t.Errorf("dependabot ecosystem %q interval = %q, want weekly", u.PackageEcosystem, u.Schedule.Interval)
		}
		if u.OpenPRLimit <= 0 || u.OpenPRLimit > 10 {
			t.Errorf("dependabot ecosystem %q open-pull-requests-limit = %d, want sensible bound (1..10)", u.PackageEcosystem, u.OpenPRLimit)
		}
		ecos[u.PackageEcosystem] = true
	}
	for _, req := range []string{"gomod", "github-actions"} {
		if !ecos[req] {
			t.Errorf("dependabot.yml missing required ecosystem %q", req)
		}
	}
}
