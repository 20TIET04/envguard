package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestV166EG05InitLocalAbsoluteAndTildeEscapingHooksPath(t *testing.T) {
	binPath := buildEnvguardTestBinary(t)

	t.Run("rejects local absolute core.hooksPath outside repoRoot without --allow-global", func(t *testing.T) {
		repo := initCmdTestRepo(t)
		outsideHooks := filepath.Join(t.TempDir(), "external-hooks")
		runGitCmdTest(t, repo, "config", "--local", "core.hooksPath", outsideHooks)

		emptyGlobal := filepath.Join(t.TempDir(), "empty.gitconfig")
		if err := os.WriteFile(emptyGlobal, nil, 0644); err != nil {
			t.Fatal(err)
		}
		env := append(os.Environ(), "GIT_CONFIG_GLOBAL="+emptyGlobal)

		code, _, stderr := runCLISplit(t, binPath, repo, env, "init")
		if code != ExitCodeError {
			t.Fatalf("EG-05 reproduced: expected exit code 2 for external absolute local core.hooksPath, got %d (stderr=%q)", code, stderr)
		}
		if !strings.Contains(stderr, "--allow-global") {
			t.Fatalf("expected error mentioning --allow-global, got %q", stderr)
		}
		if _, err := os.Lstat(filepath.Join(outsideHooks, "pre-commit")); !os.IsNotExist(err) {
			t.Fatalf("pre-commit hook must not be written outside repoRoot without --allow-global")
		}

		// With --allow-global, installation succeeds with a warning on stderr.
		code, stdout, stderr := runCLISplit(t, binPath, repo, env, "init", "--allow-global")
		if code != ExitCodeOK {
			t.Fatalf("expected exit code 0 with --allow-global, got %d (stderr=%q)", code, stderr)
		}
		if !strings.Contains(stderr, "warning:") {
			t.Fatalf("expected warning on stderr with --allow-global, got %q", stderr)
		}
		if !strings.Contains(stdout, "Installed envguard pre-commit hook") {
			t.Fatalf("expected install confirmation, got %q", stdout)
		}
	})

	t.Run("rejects tilde-prefixed local core.hooksPath without --allow-global", func(t *testing.T) {
		repo := initCmdTestRepo(t)
		fakeHome := t.TempDir()
		runGitCmdTest(t, repo, "config", "--local", "core.hooksPath", "~/tilde-hooks")

		emptyGlobal := filepath.Join(t.TempDir(), "empty.gitconfig")
		if err := os.WriteFile(emptyGlobal, nil, 0644); err != nil {
			t.Fatal(err)
		}
		env := append(os.Environ(), "HOME="+fakeHome, "USERPROFILE="+fakeHome, "GIT_CONFIG_GLOBAL="+emptyGlobal)

		code, _, stderr := runCLISplit(t, binPath, repo, env, "init")
		if code != ExitCodeError {
			t.Fatalf("expected exit code 2 for ~/tilde-hooks, got %d (stderr=%q)", code, stderr)
		}
		if _, err := os.Lstat(filepath.Join(fakeHome, "tilde-hooks", "pre-commit")); !os.IsNotExist(err) {
			t.Fatalf("pre-commit hook must not be written into ~/tilde-hooks without --allow-global")
		}
	})
}

func TestV166EG10WorkflowPermissionsAndGoToolchain(t *testing.T) {
	type workflowJob struct {
		If          string            `yaml:"if"`
		Permissions map[string]string `yaml:"permissions"`
		Steps       []struct {
			Name string            `yaml:"name"`
			Uses string            `yaml:"uses"`
			With map[string]string `yaml:"with"`
			Run  string            `yaml:"run"`
		} `yaml:"steps"`
	}
	type workflowDoc struct {
		Permissions map[string]string      `yaml:"permissions"`
		Jobs        map[string]workflowJob `yaml:"jobs"`
	}

	// 1. Verify release.yml enforces least-privilege permissions (top-level contents: read only;
	// non-publish jobs must not hold contents: write, id-token: write, or attestations: write).
	relRaw, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "release.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var relWf workflowDoc
	if err := yaml.Unmarshal(relRaw, &relWf); err != nil {
		t.Fatalf("invalid release.yml: %v", err)
	}
	if relWf.Permissions["contents"] != "read" || len(relWf.Permissions) != 1 {
		t.Errorf("EG-10 reproduced: expected release.yml top-level permissions to be strictly contents=read, got %v", relWf.Permissions)
	}

	isValidPublishGuard := func(expr string) bool {
		s := strings.TrimSpace(expr)
		s = strings.TrimPrefix(s, "${{")
		s = strings.TrimSuffix(s, "}}")
		s = strings.TrimSpace(s)
		if s == "" || strings.Contains(s, "!startsWith") || strings.Contains(s, "||") {
			return false
		}
		hasPushEvent := false
		hasTagRef := false
		for _, clause := range strings.Split(s, "&&") {
			c := strings.TrimSpace(clause)
			if c == "github.event_name == 'push'" {
				hasPushEvent = true
			}
			if c == "startsWith(github.ref, 'refs/tags/v')" {
				hasTagRef = true
			}
		}
		return hasPushEvent && hasTagRef
	}
	for _, badGuard := range []string{
		"",
		"${{ startsWith(github.ref, 'refs/tags/v') }}",
		"${{ github.event_name == 'push' || startsWith(github.ref, 'refs/tags/v') }}",
		"${{ github.event_name == 'push' && !startsWith(github.ref, 'refs/tags/v') }}",
		"${{ github.event_name != 'push' || !startsWith(github.ref, 'refs/tags/v') }}",
	} {
		if isValidPublishGuard(badGuard) {
			t.Fatalf("publish guard validator unexpectedly accepted %q", badGuard)
		}
	}

	foundReadOnlyBuildJob := false
	foundReadOnlyDryRunJob := false
	foundWritePublishJob := false
	for jobName, job := range relWf.Jobs {
		runsTests := false
		publishesRelease := false
		downloadsArtifact := false
		for _, s := range job.Steps {
			if strings.Contains(s.Run, "go test") || strings.Contains(s.Run, "staticcheck") {
				runsTests = true
			}
			if strings.Contains(s.Run, "gh release create") {
				publishesRelease = true
			}
			if strings.HasPrefix(s.Uses, "actions/download-artifact@") {
				downloadsArtifact = true
			}
			if strings.HasPrefix(s.Uses, "actions/setup-go@") && s.With["go-version"] == "1.24.x" {
				t.Errorf("EG-10 reproduced: release.yml still builds with EOL Go 1.24.x")
			}
		}
		if !publishesRelease {
			if len(job.Permissions) != 1 || job.Permissions["contents"] != "read" {
				t.Errorf("EG-10 reproduced: non-publish job %q in release.yml permissions = %v, want strictly contents=read", jobName, job.Permissions)
			}
		}
		if runsTests && job.Permissions["contents"] == "read" {
			foundReadOnlyBuildJob = true
		}
		if !publishesRelease && downloadsArtifact && job.Permissions["contents"] == "read" {
			foundReadOnlyDryRunJob = true
		}
		if publishesRelease {
			if job.Permissions["contents"] == "write" &&
				job.Permissions["id-token"] == "write" &&
				job.Permissions["attestations"] == "write" &&
				len(job.Permissions) == 3 {
				foundWritePublishJob = true
			} else {
				t.Errorf("publish job %q permissions = %v, want strictly contents/id-token/attestations write", jobName, job.Permissions)
			}
			if !isValidPublishGuard(job.If) {
				t.Errorf("publish job %q must be guarded by github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v') (without !startsWith or ||), got %q", jobName, job.If)
			}
		}
	}
	if !foundReadOnlyBuildJob || !foundReadOnlyDryRunJob || !foundWritePublishJob {
		t.Errorf("EG-10 reproduced: expected separated read-only build (%v), read-only dry-run verify (%v), and write publish (%v) jobs",
			foundReadOnlyBuildJob, foundReadOnlyDryRunJob, foundWritePublishJob)
	}

	// 2. Verify go.mod is bumped to go 1.24 (os.OpenRoot support) and CI includes govulncheck.
	goModRaw, err := os.ReadFile(filepath.Join("..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	goModNormalized := strings.ReplaceAll(string(goModRaw), "\r\n", "\n")
	if !strings.Contains(goModNormalized, "\ngo 1.24\n") {
		t.Errorf("expected go.mod to specify 'go 1.24', got:\n%s", string(goModRaw))
	}

	ciRaw, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(ciRaw), "govulncheck@") || strings.Contains(string(ciRaw), "@latest") {
		t.Errorf("EG-10 reproduced: expected pinned govulncheck step (no @latest) in ci.yml")
	}
}
