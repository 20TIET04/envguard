package scanner

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/20TIET04/envguard/internal/gitutil"
)

var (
	dockerPrivilegedPattern = regexp.MustCompile(`(?i)^\s*privileged\s*:\s*true\b`)
	weakPasswordPattern     = regexp.MustCompile(`(?i)(password|passwd|pwd|secret)\s*[:=]\s*["']?(admin|root|password|1234|12345|123456|12345678|postgres|mysql|mongo|redis|secret|changeme|default|test|qwerty)["']?(\s|$)`)
)

func CheckConfigHygiene(root string) []Finding {
	var findings []Finding

	envPath := filepath.Join(root, ".env")
	if _, err := os.Stat(envPath); err == nil {
		ignored := isEnvIgnoredInFile(filepath.Join(root, ".gitignore"))
		if !ignored && gitutil.IsGitRepo(root) {
			ignMap := gitutil.IgnoredFiles(root, []string{".env"})
			ignored = ignMap[".env"]
		}

		if !ignored {
			findings = append(findings, Finding{
				File:        ".gitignore",
				Line:        0,
				RuleID:      "HYGIENE-ENV-NOT-IGNORED",
				Description: ".env file exists in project but is not listed in .gitignore",
				Match:       ".env",
				Severity:    SeverityHigh,
				FixHint:     "Add '.env' to your .gitignore file before committing.",
			})
			findings = append(findings, checkUnsafeEnvFlags(envPath)...)
		}

		findings = append(findings, checkEnvExampleDrift(root, envPath)...)
	}

	return findings
}

func IsSensitiveEnvFile(relPath string) bool {
	base := strings.ToLower(filepath.Base(relPath))
	switch base {
	case ".env.example", ".env.sample", ".env.template", ".env.dist":
		return false
	}
	return base == ".env" || strings.HasPrefix(base, ".env.")
}

func IsDockerComposeFile(relPath string) bool {
	base := strings.ToLower(filepath.Base(relPath))
	if base == "docker-compose.yml" || base == "docker-compose.yaml" || base == "compose.yml" || base == "compose.yaml" {
		return true
	}
	return strings.HasPrefix(base, "docker-compose.") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml"))
}

func CheckDockerComposeFile(fullPath, displayPath string) []Finding {
	f, err := os.Open(fullPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	return CheckDockerComposeReader(f, displayPath)
}

func CheckDockerComposeReader(r io.Reader, displayPath string) []Finding {
	var findings []Finding
	sc := bufio.NewScanner(r)
	lineNum := 0

	for sc.Scan() {
		lineNum++
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.Contains(line, "envguard:ignore") {
			continue
		}

		if dockerPrivilegedPattern.MatchString(line) {
			findings = append(findings, Finding{
				File:        displayPath,
				Line:        lineNum,
				RuleID:      "HYGIENE-DOCKER-PRIVILEGED",
				Description: "Docker container is configured with privileged: true",
				Match:       trimmed,
				Severity:    SeverityHigh,
				FixHint:     "Remove 'privileged: true' and grant only specific Linux capabilities if needed.",
			})
		}

		if strings.Contains(line, "/var/run/docker.sock") {
			findings = append(findings, Finding{
				File:        displayPath,
				Line:        lineNum,
				RuleID:      "HYGIENE-DOCKER-SOCKET",
				Description: "Docker socket (/var/run/docker.sock) is mounted inside container",
				Match:       trimmed,
				Severity:    SeverityHigh,
				FixHint:     "Avoid mounting docker.sock unless strictly required, as it grants host root access.",
			})
		}

		if weakPasswordPattern.MatchString(line) {
			findings = append(findings, Finding{
				File:        displayPath,
				Line:        lineNum,
				RuleID:      "HYGIENE-WEAK-PASSWORD",
				Description: "Weak or default password detected in compose file",
				Match:       trimmed,
				Severity:    SeverityHigh,
				FixHint:     "Use a strong secret loaded from an environment variable (e.g., ${DB_PASSWORD}).",
			})
		}
	}

	return findings
}

func checkEnvExampleDrift(root, envPath string) []Finding {
	exampleNames := []string{".env.example", ".env.sample", ".env.template"}
	exampleFile := ""
	for _, name := range exampleNames {
		candidate := filepath.Join(root, name)
		if _, err := os.Stat(candidate); err == nil {
			exampleFile = name
			break
		}
	}
	if exampleFile == "" {
		return nil
	}

	envKeys := parseEnvKeys(envPath)
	exampleKeys := parseEnvKeys(filepath.Join(root, exampleFile))

	var missing []string
	for k := range envKeys {
		if !exampleKeys[k] {
			missing = append(missing, k)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	sort.Strings(missing)

	return []Finding{
		{
			File:        exampleFile,
			Line:        0,
			RuleID:      "HYGIENE-ENV-DRIFT",
			Description: fmt.Sprintf("Keys present in .env are missing from %s", exampleFile),
			Match:       strings.Join(missing, ", "),
			Severity:    SeverityMedium,
			FixHint:     fmt.Sprintf("Document these variable names (without real values) in %s.", exampleFile),
		},
	}
}

func parseEnvKeys(path string) map[string]bool {
	keys := make(map[string]bool)
	f, err := os.Open(path)
	if err != nil {
		return keys
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		if key != "" {
			keys[key] = true
		}
	}
	return keys
}

func isEnvIgnoredInFile(gitignorePath string) bool {
	data, err := os.ReadFile(gitignorePath)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == ".env" || trimmed == ".env*" || trimmed == "*.env" {
			return true
		}
	}
	return false
}

func checkUnsafeEnvFlags(envPath string) []Finding {
	var findings []Finding
	f, err := os.Open(envPath)
	if err != nil {
		return findings
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	lineNum := 0
	for sc.Scan() {
		lineNum++
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}

		upper := strings.ToUpper(strings.ReplaceAll(line, " ", ""))
		if upper == "DEBUG=TRUE" || upper == "DEBUG=1" {
			findings = append(findings, Finding{
				File:        ".env",
				Line:        lineNum,
				RuleID:      "HYGIENE-DEBUG-ENABLED",
				Description: "Debug mode is enabled in .env",
				Match:       line,
				Severity:    SeverityMedium,
				FixHint:     "Ensure DEBUG=false in production environments.",
			})
		}
	}
	return findings
}
