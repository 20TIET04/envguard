package scanner

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	maxGitConfigFileBytes                  = 1 << 20 // 1 MiB
	maxGitConfigIncludeDepth               = 10
	maxGitHubActionsCredConfigBytes        = 16 << 10 // 16 KiB
	gitHubActionsContainerRunnerTempPrefix = "/github/runner_temp/"
)

var (
	gitHubActionsCredConfigNamePattern = regexp.MustCompile(`^git-credentials-[0-9a-fA-F-]{8,64}\.config$`)
	gitHubActionsHTTPSectionPattern    = regexp.MustCompile(`^\[(?i:http)(?:\s+"[^"\\]+")?\]$`)
)

// extractGitConfigIncludePaths parses Git config bytes in pure Go and extracts
// every `path = ...` value declared inside `[include]` or `[includeIf ...]`
// sections (including inline declarations after `]`, quoted values, and
// backslash line continuations).
func extractGitConfigIncludePaths(data []byte) []string {
	var paths []string
	inIncludeSection := false

	src := string(data)
	i := 0
	n := len(src)

	skipSpaces := func() {
		for i < n && (src[i] == ' ' || src[i] == '\t') {
			i++
		}
	}
	skipToEOL := func() {
		for i < n && src[i] != '\n' {
			i++
		}
		if i < n && src[i] == '\n' {
			i++
		}
	}

	for i < n {
		// Skip leading whitespace and blank lines.
		for i < n && (src[i] == ' ' || src[i] == '\t' || src[i] == '\r' || src[i] == '\n') {
			i++
		}
		if i >= n {
			break
		}
		if src[i] == '#' || src[i] == ';' {
			skipToEOL()
			continue
		}

		// Section header: [section] or [section "subsection"]
		if src[i] == '[' {
			i++
			skipSpaces()
			secStart := i
			for i < n && src[i] != ']' && src[i] != '"' && src[i] != ' ' && src[i] != '\t' && src[i] != '\n' && src[i] != '\r' {
				i++
			}
			secName := strings.ToLower(src[secStart:i])

			// Advance to closing unquoted ']' on the same line.
			inQuote := false
			for i < n && src[i] != '\n' {
				c := src[i]
				if inQuote {
					if c == '\\' && i+1 < n {
						i += 2
						continue
					}
					if c == '"' {
						inQuote = false
					}
					i++
					continue
				}
				if c == '"' {
					inQuote = true
					i++
					continue
				}
				if c == ']' {
					i++
					break
				}
				i++
			}
			inIncludeSection = secName == "include" || secName == "includeif"
			// Do NOT skip to EOL: Git permits `[include] path = ...` on the same line.
			continue
		}

		// Key [= value]
		keyStart := i
		for i < n && src[i] != '=' && src[i] != '\n' && src[i] != '\r' && src[i] != '#' && src[i] != ';' && src[i] != '[' {
			i++
		}
		key := strings.TrimSpace(src[keyStart:i])
		if i >= n || src[i] != '=' {
			skipToEOL()
			continue
		}
		i++ // consume '='
		skipSpaces()

		var val strings.Builder
		var trailingSpaces strings.Builder
		inQuote := false
		for i < n {
			c := src[i]
			if c == '\r' {
				i++
				continue
			}
			if c == '\n' {
				i++
				break
			}
			if !inQuote && (c == '#' || c == ';') {
				skipToEOL()
				break
			}
			if c == '"' {
				if trailingSpaces.Len() > 0 {
					val.WriteString(trailingSpaces.String())
					trailingSpaces.Reset()
				}
				inQuote = !inQuote
				i++
				continue
			}
			if c == '\\' {
				// Line continuation: `\` followed by `\n` or `\r\n`.
				if i+1 < n && src[i+1] == '\n' {
					i += 2
					continue
				}
				if i+2 < n && src[i+1] == '\r' && src[i+2] == '\n' {
					i += 3
					continue
				}
				if i+1 < n {
					if trailingSpaces.Len() > 0 {
						val.WriteString(trailingSpaces.String())
						trailingSpaces.Reset()
					}
					next := src[i+1]
					switch next {
					case 'n':
						val.WriteByte('\n')
					case 't':
						val.WriteByte('\t')
					case 'b':
						val.WriteByte('\b')
					case '"', '\\':
						val.WriteByte(next)
					default:
						val.WriteByte(next)
					}
					i += 2
					continue
				}
			}
			if !inQuote && (c == ' ' || c == '\t') {
				trailingSpaces.WriteByte(c)
				i++
				continue
			}
			if trailingSpaces.Len() > 0 {
				val.WriteString(trailingSpaces.String())
				trailingSpaces.Reset()
			}
			val.WriteByte(c)
			i++
		}

		if inIncludeSection && strings.EqualFold(key, "path") {
			p := strings.TrimSpace(val.String())
			if p != "" {
				paths = append(paths, p)
			}
		}
	}

	return paths
}

func readBoundedGitConfigFile(cleanPath, displayPath string) ([]byte, error) {
	parentDir := filepath.Dir(cleanPath)
	baseName := filepath.Base(cleanPath)
	root, err := os.OpenRoot(parentDir)
	if err != nil {
		return nil, fmt.Errorf("failed to open parent directory for git config %s: %w", displayPath, err)
	}
	defer root.Close()

	data, err := readRegularFileLimitedInRoot(root, baseName, maxGitConfigFileBytes)
	if err != nil {
		return nil, fmt.Errorf("security error: invalid git config file %s: %w", displayPath, err)
	}
	return data, nil
}

func isIncludedPathAllowedInRepo(cleanTarget string, insp *dotGitInspection) bool {
	if isPathWithinDir(cleanTarget, insp.parentDir) || isPathWithinDir(cleanTarget, insp.cleanGitDir) {
		return true
	}
	if insp.hasCommonDir && insp.cleanCommonDir != "" && isPathWithinDir(cleanTarget, insp.cleanCommonDir) {
		return true
	}
	return false
}

func hasDotDotPathSegment(p string) bool {
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool {
		return r == '/' || r == '\\'
	}) {
		if seg == ".." {
			return true
		}
	}
	return false
}

func isSafeGitHubActionsCredentialsConfig(data []byte) bool {
	if bytes.IndexByte(data, 0x00) != -1 || !utf8.Valid(data) {
		return false
	}

	inHTTPSection := false
	for _, rawLine := range strings.Split(string(data), "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		if strings.ContainsRune(line, '\r') {
			return false
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasSuffix(line, "\\") || strings.HasSuffix(trimmed, "\\") {
			return false
		}
		if trimmed[0] == '#' || trimmed[0] == ';' {
			continue
		}
		if trimmed[0] == '[' {
			if !gitHubActionsHTTPSectionPattern.MatchString(trimmed) {
				return false
			}
			inHTTPSection = true
			continue
		}
		if !inHTTPSection {
			return false
		}
		eqIdx := strings.IndexByte(trimmed, '=')
		if eqIdx < 0 {
			return false
		}
		key := strings.TrimSpace(trimmed[:eqIdx])
		if !strings.EqualFold(key, "extraheader") {
			return false
		}
	}
	return true
}

func readAndVerifyGitHubActionsCredsFile(cleanRunnerTemp, baseName string) (os.FileInfo, bool) {
	if !gitHubActionsCredConfigNamePattern.MatchString(baseName) {
		return nil, false
	}
	runnerTempInfo, err := os.Lstat(cleanRunnerTemp)
	if err != nil || runnerTempInfo.Mode()&os.ModeSymlink != 0 || !runnerTempInfo.IsDir() {
		return nil, false
	}

	root, err := os.OpenRoot(cleanRunnerTemp)
	if err != nil {
		return nil, false
	}
	defer root.Close()

	info, err := root.Lstat(baseName)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, false
	}

	data, err := readRegularFileLimitedInRoot(root, baseName, maxGitHubActionsCredConfigBytes)
	if err != nil || !isSafeGitHubActionsCredentialsConfig(data) {
		return nil, false
	}
	return info, true
}

func isAllowedGitHubActionsCredentialsInclude(rawInc, cleanTarget string) bool {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		return false
	}
	runnerTemp := os.Getenv("RUNNER_TEMP")
	if runnerTemp == "" || !filepath.IsAbs(runnerTemp) {
		return false
	}
	if hasDotDotPathSegment(rawInc) {
		return false
	}

	parentDir := filepath.Dir(cleanTarget)
	parentInfo, err := os.Lstat(parentDir)
	if err != nil || parentInfo.Mode()&os.ModeSymlink != 0 || !parentInfo.IsDir() {
		return false
	}

	cleanRunnerTemp := filepath.Clean(runnerTemp)
	runnerTempInfo, err := os.Lstat(cleanRunnerTemp)
	if err != nil || runnerTempInfo.Mode()&os.ModeSymlink != 0 || !runnerTempInfo.IsDir() {
		return false
	}
	if !os.SameFile(parentInfo, runnerTempInfo) {
		return false
	}

	baseName := filepath.Base(cleanTarget)
	_, ok := readAndVerifyGitHubActionsCredsFile(cleanRunnerTemp, baseName)
	return ok
}

func isAllowedGitHubActionsContainerCredentialsInclude(rawInc, rawTarget, cleanTarget string) bool {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		return false
	}
	runnerTemp := os.Getenv("RUNNER_TEMP")
	if runnerTemp == "" || !filepath.IsAbs(runnerTemp) {
		return false
	}
	if hasDotDotPathSegment(rawInc) {
		return false
	}
	if !strings.HasPrefix(rawInc, gitHubActionsContainerRunnerTempPrefix) {
		return false
	}
	baseName := strings.TrimPrefix(rawInc, gitHubActionsContainerRunnerTempPrefix)
	if baseName == "" || strings.ContainsAny(baseName, "/\\") {
		return false
	}

	hostInfo, ok := readAndVerifyGitHubActionsCredsFile(filepath.Clean(runnerTemp), baseName)
	if !ok {
		return false
	}

	if !filepath.IsAbs(rawTarget) {
		if err := rejectSymlinkPWD(); err != nil {
			return false
		}
	}
	_ = cleanTarget

	prefixes := RawPathPrefixes(rawTarget)
	for idx, comp := range prefixes {
		isFinal := idx == len(prefixes)-1
		info, err := os.Lstat(comp)
		if err != nil {
			return errors.Is(err, os.ErrNotExist)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if !isFinal && IsAllowedSystemSymlinkAncestor(comp, false) {
				continue
			}
			return false
		}
		if !isFinal {
			if !info.IsDir() {
				return false
			}
			continue
		}
		if !info.Mode().IsRegular() || !os.SameFile(info, hostInfo) {
			return false
		}
		return true
	}
	return false
}

// validateGitConfigForScan inspects .git/config (and config.worktree /
// commondir/config) and all [include]/[includeIf] targets as bounded regular
// files confined within the repository before invoking any read-only git
// command. This blocks FIFOs, device reads, symlinks, and out-of-repo host
// file reads via repository git config.
func validateGitConfigForScan(insp *dotGitInspection) error {
	return validateGitConfigEntries(insp, true)
}

// ValidateGitConfigForInit inspects .git/config (and config.worktree /
// commondir/config) and all [include]/[includeIf] targets before invoking git
// in `envguard init`, blocking FIFOs, devices, symlinked leaf files, and
// oversized config files while preserving v1.7.1 out-of-repo [includeIf]
// hooksPath containment checks.
func ValidateGitConfigForInit(dir string) error {
	info, err := rejectSymlinkTarget(dir, false)
	if err != nil {
		return err
	}
	if info == nil || !info.IsDir() {
		return nil
	}
	insp, err := discoverDotGit(dir)
	if err != nil {
		return err
	}
	if insp == nil {
		return nil
	}
	return validateGitConfigEntries(insp, false)
}

func validateGitConfigEntries(insp *dotGitInspection, enforceRepoContainment bool) error {
	if insp == nil {
		return nil
	}

	type rootCfg struct {
		raw   string
		clean string
	}
	var roots []rootCfg
	roots = append(roots,
		rootCfg{raw: joinRawPath(insp.rawGitDir, "config"), clean: filepath.Join(insp.cleanGitDir, "config")},
		rootCfg{raw: joinRawPath(insp.rawGitDir, "config.worktree"), clean: filepath.Join(insp.cleanGitDir, "config.worktree")},
	)
	if insp.hasCommonDir && insp.cleanCommonDir != "" && !SameDirectory(insp.cleanCommonDir, insp.cleanGitDir) {
		roots = append(roots, rootCfg{
			raw:   joinRawPath(insp.cleanCommonDir, "config"),
			clean: filepath.Join(insp.cleanCommonDir, "config"),
		})
	}

	visited := make(map[string]bool)
	for _, rc := range roots {
		info, err := rejectSymlinkTarget(rc.raw, true)
		if err != nil {
			return fmt.Errorf("security error: unsafe git config %s: %w", rc.raw, err)
		}
		if info == nil {
			continue
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("security error: refusing non-regular git config %s", rc.raw)
		}
		if err := inspectGitConfigRecursive(rc.clean, rc.raw, insp, enforceRepoContainment, 0, visited); err != nil {
			return err
		}
	}
	return nil
}

func inspectGitConfigRecursive(cleanCfgPath, displayPath string, insp *dotGitInspection, enforceRepoContainment bool, depth int, visited map[string]bool) error {
	if depth > maxGitConfigIncludeDepth {
		return fmt.Errorf("security error: git config include nesting depth exceeds limit (%d) at %s", maxGitConfigIncludeDepth, displayPath)
	}
	absCfg, err := filepath.Abs(cleanCfgPath)
	if err != nil {
		return fmt.Errorf("failed to resolve git config path %s: %w", displayPath, err)
	}
	absCfg = filepath.Clean(absCfg)
	if visited[absCfg] {
		return nil
	}
	visited[absCfg] = true

	data, err := readBoundedGitConfigFile(absCfg, displayPath)
	if err != nil {
		return err
	}

	incPaths := extractGitConfigIncludePaths(data)
	cfgDir := filepath.Dir(absCfg)
	for _, inc := range incPaths {
		if strings.HasPrefix(inc, "~") {
			if enforceRepoContainment {
				return fmt.Errorf("security error: refusing git config include %q with home expansion in %s", inc, displayPath)
			}
			if !strings.HasPrefix(inc, "~/") {
				return fmt.Errorf("security error: refusing git config include %q with unsupported tilde expansion in %s", inc, displayPath)
			}
			home, hErr := os.UserHomeDir()
			if hErr != nil || home == "" {
				continue
			}
			inc = filepath.Join(home, filepath.FromSlash(inc[2:]))
		}

		rawTarget := joinRawPath(cfgDir, inc)
		cleanTarget := filepath.Clean(rawTarget)
		if !filepath.IsAbs(cleanTarget) {
			absTarget, aErr := filepath.Abs(cleanTarget)
			if aErr != nil {
				return fmt.Errorf("failed to resolve git config include %q: %w", inc, aErr)
			}
			cleanTarget = filepath.Clean(absTarget)
		}

		if enforceRepoContainment {
			if strings.HasPrefix(inc, gitHubActionsContainerRunnerTempPrefix) {
				if isAllowedGitHubActionsContainerCredentialsInclude(inc, rawTarget, cleanTarget) {
					continue
				}
				return fmt.Errorf("security error: refusing unverified GitHub Actions container git config include %q (%s) in %s", inc, cleanTarget, displayPath)
			}
			if !isIncludedPathAllowedInRepo(cleanTarget, insp) {
				if isAllowedGitHubActionsCredentialsInclude(inc, cleanTarget) {
					continue
				}
				return fmt.Errorf("security error: refusing out-of-repo git config include %q (%s) in %s", inc, cleanTarget, displayPath)
			}
			info, err := rejectSymlinkTarget(rawTarget, true)
			if err != nil {
				return fmt.Errorf("security error: unsafe git config include %q in %s: %w", inc, displayPath, err)
			}
			if info == nil {
				continue
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("security error: refusing non-regular git config include %q (%s) in %s", inc, cleanTarget, displayPath)
			}
		} else {
			// Init mode: reject symlinked leaf files, FIFOs, devices, sockets,
			// directories, and oversized files while allowing regular config files
			// under symlinked system/temp directories (e.g. /var -> /private/var).
			info, err := os.Lstat(cleanTarget)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				return fmt.Errorf("failed to inspect git config include %q (%s): %w", inc, cleanTarget, err)
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("security error: refusing symlinked git config include %q (%s) in %s", inc, cleanTarget, displayPath)
			}
			if !info.Mode().IsRegular() {
				return fmt.Errorf("security error: refusing non-regular git config include %q (%s) in %s", inc, cleanTarget, displayPath)
			}
		}

		if err := inspectGitConfigRecursive(cleanTarget, rawTarget, insp, enforceRepoContainment, depth+1, visited); err != nil {
			return err
		}
	}
	return nil
}
