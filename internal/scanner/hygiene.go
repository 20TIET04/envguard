package scanner

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/20TIET04/envguard/internal/gitutil"
)

var (
	dockerPrivilegedPattern  = regexp.MustCompile(`(?i)^\s*privileged\s*:\s*true\b`)
	dockerHostNetworkPattern = regexp.MustCompile(`(?i)^\s*network_mode\s*:\s*["']?host["']?\b`)
	weakPasswordPattern      = regexp.MustCompile(`(?i)([A-Za-z0-9_.-]*(?:password|passwd|pwd|secret)[A-Za-z0-9_.-]*)["']?\s*([:=])\s*["']?(admin|root|password|1234|12345|123456|12345678|postgres|mysql|mongo|redis|secret|changeme|default|test|qwerty)["']?(?:[,;\s}\]]|$)`)
)

func CheckConfigHygiene(root string) ([]Finding, error) {
	return checkConfigHygiene(root, LoadIgnoreMatcher(root))
}

func checkConfigHygiene(root string, matcher *IgnoreMatcher) ([]Finding, error) {
	var findings []Finding
	var errs []error
	var envRelPaths []string
	isRepo := gitutil.IsGitRepo(root)

	walkErr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root {
				if shouldSkipWalkDir(d.Name(), isRepo) {
					return filepath.SkipDir
				}
				if _, statErr := os.Stat(filepath.Join(p, ".git")); statErr == nil {
					return filepath.SkipDir
				}
			}
			return nil
		}

		rel, err := filepath.Rel(root, p)
		if err != nil {
			rel = p
		}
		if IsSensitiveEnvFile(rel) {
			if matcher != nil && matcher.Match(rel) {
				return nil
			}
			envRelPaths = append(envRelPaths, filepath.ToSlash(rel))
		}
		return nil
	})
	if walkErr != nil {
		errs = append(errs, walkErr)
	}

	if len(envRelPaths) == 0 {
		return findings, errors.Join(errs...)
	}
	sort.Strings(envRelPaths)

	ignoredMap := map[string]bool{}
	if isRepo {
		var ignErr error
		ignoredMap, ignErr = gitutil.IgnoredFiles(root, envRelPaths)
		if ignErr != nil {
			errs = append(errs, ignErr)
		}
	}

	for _, rel := range envRelPaths {
		fullEnvPath := filepath.Join(root, filepath.FromSlash(rel))
		var ignored bool
		if isRepo {
			ignored = ignoredMap[rel]
		} else {
			ignored = isEnvIgnoredInHierarchy(root, rel)
		}

		if !ignored {
			findings = append(findings, Finding{
				File:        ".gitignore",
				Line:        0,
				RuleID:      "HYGIENE-ENV-NOT-IGNORED",
				Description: fmt.Sprintf("%s file exists in project but is not listed in .gitignore", rel),
				Match:       rel,
				Severity:    SeverityHigh,
				FixHint:     fmt.Sprintf("Add '%s' to your .gitignore file before committing.", rel),
			})
			unsafeFindings, uErr := checkUnsafeEnvFlags(fullEnvPath, rel)
			findings = append(findings, unsafeFindings...)
			if uErr != nil {
				errs = append(errs, uErr)
			}
		}

		if strings.ToLower(path.Base(rel)) == ".env" {
			relDir := path.Dir(rel)
			dirFull := filepath.Dir(fullEnvPath)
			findings = append(findings, checkEnvExampleDrift(dirFull, relDir, fullEnvPath)...)
		}
	}

	return findings, errors.Join(errs...)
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
	if !strings.HasSuffix(base, ".yml") && !strings.HasSuffix(base, ".yaml") {
		return false
	}
	// Compose v1 (docker-compose.*.yml) and Compose v2 (compose.*.yml) overrides,
	// e.g. docker-compose.prod.yml, compose.prod.yml, compose.override.yaml.
	return strings.HasPrefix(base, "docker-compose.") || strings.HasPrefix(base, "compose.")
}

func CheckDockerComposeFile(fullPath, displayPath string) ([]Finding, error) {
	data, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s: %w", displayPath, err)
	}
	text, isBin := prepareTextContent(data)
	if isBin {
		return nil, nil
	}
	return CheckDockerComposeReader(bytes.NewReader(text), displayPath)
}

func redactWeakPasswordMatch(matches []string) string {
	if len(matches) < 3 {
		return "****"
	}
	key := matches[1]
	sep := matches[2]
	if sep == ":" {
		return key + ": ****"
	}
	return key + "=****"
}

func CheckDockerComposeReader(r io.Reader, displayPath string) ([]Finding, error) {
	lines, err := readAllLines(r)
	if err != nil {
		return nil, fmt.Errorf("error scanning %s: %w", displayPath, err)
	}

	var findings []Finding
	var yamlState yamlMultilineState
	styles := commentStyles{hash: true, yamlBlocks: true, yamlQuotes: true}

	for idx, line := range lines {
		lineNum := idx + 1
		inMultilineString := yamlState.nextLine(line, styles.yamlQuotes)
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || (!inMultilineString && strings.HasPrefix(trimmed, "#")) {
			continue
		}

		var ignoreAll bool
		var ignoredRules map[string]bool
		if !inMultilineString {
			ignoreAll, ignoredRules = parseIgnoreDirectiveForLang(line, styles)
		}
		isIgnored := func(ruleID string) bool {
			return ignoreAll || ignoredRules[ruleID]
		}

		if dockerPrivilegedPattern.MatchString(line) && !isIgnored("HYGIENE-DOCKER-PRIVILEGED") {
			findings = append(findings, Finding{
				File:        displayPath,
				Line:        lineNum,
				RuleID:      "HYGIENE-DOCKER-PRIVILEGED",
				Description: "Docker container is configured with privileged: true",
				Match:       "privileged: true",
				Severity:    SeverityHigh,
				FixHint:     "Remove 'privileged: true' and grant only specific Linux capabilities if needed.",
			})
		}

		if dockerHostNetworkPattern.MatchString(line) && !isIgnored("HYGIENE-DOCKER-HOST-NETWORK") {
			findings = append(findings, Finding{
				File:        displayPath,
				Line:        lineNum,
				RuleID:      "HYGIENE-DOCKER-HOST-NETWORK",
				Description: "Docker container uses host networking (network_mode: host)",
				Match:       "network_mode: host",
				Severity:    SeverityMedium,
				FixHint:     "Use an isolated bridge network and expose only required ports.",
			})
		}

		if strings.Contains(line, "/var/run/docker.sock") && !isIgnored("HYGIENE-DOCKER-SOCKET") {
			findings = append(findings, Finding{
				File:        displayPath,
				Line:        lineNum,
				RuleID:      "HYGIENE-DOCKER-SOCKET",
				Description: "Docker socket (/var/run/docker.sock) is mounted inside container",
				Match:       "/var/run/docker.sock",
				Severity:    SeverityHigh,
				FixHint:     "Avoid mounting docker.sock unless strictly required, as it grants host root access.",
			})
		}

		if !isIgnored("HYGIENE-WEAK-PASSWORD") {
			for _, m := range weakPasswordPattern.FindAllStringSubmatch(line, -1) {
				if len(m) < 4 {
					continue
				}
				rawCredential := m[1] + m[2] + m[3]
				findings = append(findings, Finding{
					File:        displayPath,
					Line:        lineNum,
					RuleID:      "HYGIENE-WEAK-PASSWORD",
					Description: "Weak or default password detected in compose file",
					Match:       redactWeakPasswordMatch(m),
					Severity:    SeverityHigh,
					FixHint:     "Use a strong secret loaded from an environment variable (e.g., ${DB_PASSWORD}).",
					secretHash:  hashSecret(rawCredential),
				})
			}
		}
	}

	return findings, nil
}

func checkEnvExampleDrift(dirFull, relDir, envPath string) []Finding {
	exampleNames := []string{".env.example", ".env.sample", ".env.template"}
	exampleFile := ""
	for _, name := range exampleNames {
		candidate := filepath.Join(dirFull, name)
		if _, err := os.Stat(candidate); err == nil {
			exampleFile = name
			break
		}
	}
	if exampleFile == "" {
		return nil
	}

	envKeys := parseEnvKeys(envPath)
	exampleKeys := parseEnvKeys(filepath.Join(dirFull, exampleFile))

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

	displayExample := exampleFile
	displayEnv := ".env"
	if relDir != "." && relDir != "" {
		displayExample = path.Join(relDir, exampleFile)
		displayEnv = path.Join(relDir, ".env")
	}

	return []Finding{
		{
			File:        displayExample,
			Line:        0,
			RuleID:      "HYGIENE-ENV-DRIFT",
			Description: fmt.Sprintf("Keys present in %s are missing from %s", displayEnv, displayExample),
			Match:       strings.Join(missing, ", "),
			Severity:    SeverityMedium,
			FixHint:     fmt.Sprintf("Document these variable names (without real values) in %s.", displayExample),
		},
	}
}

func parseEnvKeys(p string) map[string]bool {
	keys := make(map[string]bool)
	data, err := os.ReadFile(p)
	if err != nil {
		return keys
	}
	text, isBin := prepareTextContent(data)
	if isBin {
		return keys
	}

	lines, err := readAllLines(bytes.NewReader(text))
	if err != nil {
		return keys
	}
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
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

func isEnvIgnoredInHierarchy(root, relPath string) bool {
	curDir := path.Dir(relPath)
	for {
		gitignorePath := filepath.Join(root, ".gitignore")
		subRel := relPath
		if curDir != "." && curDir != "" {
			gitignorePath = filepath.Join(root, filepath.FromSlash(curDir), ".gitignore")
			subRel = strings.TrimPrefix(relPath, curDir+"/")
		}
		if isRelPathIgnoredInFile(gitignorePath, subRel) {
			return true
		}
		if curDir == "." || curDir == "" {
			break
		}
		curDir = path.Dir(curDir)
	}
	return false
}

func isRelPathIgnoredInFile(gitignorePath, subRel string) bool {
	data, err := os.ReadFile(gitignorePath)
	if err != nil {
		return false
	}
	base := path.Base(subRel)
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "!") {
			continue
		}
		trimmed = strings.TrimPrefix(trimmed, "./")
		anchored := strings.HasPrefix(trimmed, "/")
		pattern := strings.TrimPrefix(trimmed, "/")
		if strings.HasPrefix(pattern, "**/") {
			pattern = strings.TrimPrefix(pattern, "**/")
			anchored = false
		}

		if anchored || strings.Contains(pattern, "/") {
			if subRel == pattern {
				return true
			}
			if ok, _ := path.Match(pattern, subRel); ok {
				return true
			}
			continue
		}

		if base == pattern {
			return true
		}
		if ok, _ := path.Match(pattern, base); ok {
			return true
		}
	}
	return false
}

func checkUnsafeEnvFlags(envPath, displayPath string) ([]Finding, error) {
	data, err := os.ReadFile(envPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", displayPath, err)
	}
	text, isBin := prepareTextContent(data)
	if isBin {
		return nil, nil
	}
	return checkUnsafeEnvFlagsReader(bytes.NewReader(text), displayPath)
}

func checkUnsafeEnvFlagsReader(r io.Reader, displayPath string) ([]Finding, error) {
	lines, err := readAllLines(r)
	if err != nil {
		return nil, fmt.Errorf("error scanning %s: %w", displayPath, err)
	}

	var findings []Finding
	for idx, raw := range lines {
		lineNum := idx + 1
		if shouldIgnoreRuleForPath(raw, "HYGIENE-DEBUG-ENABLED", displayPath) {
			continue
		}
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "#") || line == "" {
			continue
		}

		if cIdx := strings.Index(line, " #"); cIdx != -1 {
			line = strings.TrimSpace(line[:cIdx])
		}

		upper := strings.ToUpper(strings.ReplaceAll(line, " ", ""))
		if upper == "DEBUG=TRUE" || upper == "DEBUG=1" {
			findings = append(findings, Finding{
				File:        displayPath,
				Line:        lineNum,
				RuleID:      "HYGIENE-DEBUG-ENABLED",
				Description: "Debug mode is enabled in " + displayPath,
				Match:       line,
				Severity:    SeverityMedium,
				FixHint:     "Ensure DEBUG=false in production environments.",
			})
		}
	}
	return findings, nil
}
