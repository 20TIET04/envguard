package scanner

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf16"

	"github.com/20TIET04/envguard/internal/gitutil"
)

var ignoredDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"dist":         true,
	"build":        true,
	".venv":        true,
}

const maxFileSizeBytes = 1 << 20

// WarningWriter receives non-fatal scan warnings (such as skipped oversized files).
var WarningWriter io.Writer = os.Stderr

var ignoreDirectivePattern = regexp.MustCompile(`(?i)^envguard:ignore(?::([A-Za-z0-9_,-]+))?(?:\s+.*)?$`)

type fileEntry struct {
	fullPath string
	relPath  string
	size     int64
}

func warnf(format string, args ...any) {
	if WarningWriter != nil {
		fmt.Fprintf(WarningWriter, "warning: "+format+"\n", args...)
	}
}

func ScanDir(root string) ([]Finding, error) {
	rules := DefaultRules()
	matcher := LoadIgnoreMatcher(root)
	var findings []Finding
	var scanErrs []error

	hygieneFindings, hErr := CheckConfigHygiene(root)
	findings = append(findings, hygieneFindings...)
	if hErr != nil {
		scanErrs = append(scanErrs, hErr)
	}

	var entries []fileEntry
	var relPaths []string

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() {
			if path != root && ignoredDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return fmt.Errorf("failed to stat %s: %w", path, err)
		}
		if info.Size() == 0 {
			return nil
		}

		relPath, err := filepath.Rel(root, path)
		if err != nil {
			relPath = path
		}

		entries = append(entries, fileEntry{
			fullPath: path,
			relPath:  relPath,
			size:     info.Size(),
		})
		relPaths = append(relPaths, relPath)
		return nil
	})
	if err != nil {
		scanErrs = append(scanErrs, err)
	}

	ignored := map[string]bool{}
	if gitutil.IsGitRepo(root) {
		var ignErr error
		ignored, ignErr = gitutil.IgnoredFiles(root, relPaths)
		if ignErr != nil {
			scanErrs = append(scanErrs, ignErr)
		}
	}

	for _, e := range entries {
		if ignored[filepath.ToSlash(e.relPath)] || matcher.Match(e.relPath) {
			continue
		}

		if e.size > maxFileSizeBytes {
			warnf("skipping %s (%d bytes exceeds %d byte limit)", e.relPath, e.size, maxFileSizeBytes)
			continue
		}

		content, err := os.ReadFile(e.fullPath)
		if err != nil {
			scanErrs = append(scanErrs, fmt.Errorf("failed to read %s: %w", e.relPath, err))
			continue
		}

		text, isBin := prepareTextContent(content)
		if isBin {
			continue
		}

		if IsDockerComposeFile(e.relPath) {
			dcFindings, dcErr := CheckDockerComposeReader(bytes.NewReader(text), e.relPath)
			findings = append(findings, dcFindings...)
			if dcErr != nil {
				scanErrs = append(scanErrs, dcErr)
			}
		}

		fileFindings, fErr := scanReader(bytes.NewReader(text), e.relPath, rules)
		findings = append(findings, fileFindings...)
		if fErr != nil {
			scanErrs = append(scanErrs, fErr)
		}
	}

	return findings, errors.Join(scanErrs...)
}

// ScanStaged scans only content currently staged in the Git index,
// decoupled from unstaged working-directory files.
func ScanStaged(dir string) ([]Finding, error) {
	repoRoot, err := gitutil.RepoRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("not a git repository: %w", err)
	}

	files, err := gitutil.StagedFiles(repoRoot)
	if err != nil {
		return nil, err
	}

	rules := DefaultRules()
	matcher := LoadIgnoreMatcher(repoRoot)
	var findings []Finding
	var scanErrs []error

	for _, relPath := range files {
		if matcher.Match(relPath) {
			continue
		}

		isSensitiveEnv := IsSensitiveEnvFile(relPath)
		if isSensitiveEnv {
			findings = append(findings, Finding{
				File:        relPath,
				Line:        0,
				RuleID:      "HYGIENE-STAGED-ENV-FILE",
				Description: "Sensitive environment file is staged for commit",
				Match:       relPath,
				Severity:    SeverityCritical,
				FixHint:     fmt.Sprintf("Unstage it with 'git rm --cached %s' and add it to .gitignore.", relPath),
			})
		}

		content, err := gitutil.StagedFileContent(repoRoot, relPath)
		if err != nil {
			scanErrs = append(scanErrs, err)
			continue
		}
		if len(content) == 0 {
			continue
		}
		if len(content) > maxFileSizeBytes {
			warnf("skipping staged file %s (%d bytes exceeds %d byte limit)", relPath, len(content), maxFileSizeBytes)
			continue
		}

		text, isBin := prepareTextContent(content)
		if isBin {
			continue
		}

		if isSensitiveEnv {
			envFindings, envErr := checkUnsafeEnvFlagsReader(bytes.NewReader(text), relPath)
			findings = append(findings, envFindings...)
			if envErr != nil {
				scanErrs = append(scanErrs, envErr)
			}
		}

		if IsDockerComposeFile(relPath) {
			dcFindings, dcErr := CheckDockerComposeReader(bytes.NewReader(text), relPath)
			findings = append(findings, dcFindings...)
			if dcErr != nil {
				scanErrs = append(scanErrs, dcErr)
			}
		}

		fileFindings, fErr := scanReader(bytes.NewReader(text), relPath, rules)
		findings = append(findings, fileFindings...)
		if fErr != nil {
			scanErrs = append(scanErrs, fErr)
		}
	}

	return findings, errors.Join(scanErrs...)
}

func scanReader(r io.Reader, displayPath string, rules []Rule) ([]Finding, error) {
	var findings []Finding
	sc := bufio.NewScanner(r)
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, 512*1024)

	lineNum := 0
	for sc.Scan() {
		lineNum++
		line := sc.Text()

		ignoreAll, ignoredRules := parseIgnoreDirective(line)
		if ignoreAll {
			continue
		}

		var matchedSecrets []string
		for _, rule := range rules {
			if ignoredRules[rule.ID] {
				continue
			}
			allMatches := rule.Pattern.FindAllStringSubmatch(line, -1)
			for _, m := range allMatches {
				if len(m) == 0 {
					continue
				}
				secret := m[0]
				if rule.SecretGroup > 0 && rule.SecretGroup < len(m) {
					secret = m[rule.SecretGroup]
				}
				if secret == "" {
					continue
				}
				if rule.ID == "OPENAI-API-KEY" && strings.HasPrefix(secret, "sk-ant-") {
					continue
				}
				findings = append(findings, Finding{
					File:        displayPath,
					Line:        lineNum,
					RuleID:      rule.ID,
					Description: rule.Description,
					Match:       Redact(secret),
					Severity:    rule.Severity,
					FixHint:     "Move this secret to an ignored .env file or secret manager and rotate the key.",
				})
				matchedSecrets = append(matchedSecrets, secret)
			}
		}

		if !ignoredRules["HIGH-ENTROPY-SECRET"] {
			for _, secret := range DetectHighEntropySecrets(line) {
				if isCoveredByRuleMatch(secret, matchedSecrets) {
					continue
				}
				findings = append(findings, Finding{
					File:        displayPath,
					Line:        lineNum,
					RuleID:      "HIGH-ENTROPY-SECRET",
					Description: "Potential hardcoded secret detected via high entropy",
					Match:       Redact(secret),
					Severity:    SeverityHigh,
					FixHint:     "Verify if this is a real secret; if safe, append '// envguard:ignore:HIGH-ENTROPY-SECRET' in a comment.",
				})
			}
		}
	}

	if err := sc.Err(); err != nil {
		return findings, fmt.Errorf("error scanning %s (line %d): %w", displayPath, lineNum+1, err)
	}
	return findings, nil
}

func isCoveredByRuleMatch(candidate string, matched []string) bool {
	for _, m := range matched {
		if m == candidate || strings.Contains(m, candidate) || strings.Contains(candidate, m) {
			return true
		}
	}
	return false
}

func shouldIgnoreRule(line, ruleID string) bool {
	ignoreAll, ignoredRules := parseIgnoreDirective(line)
	if ignoreAll {
		return true
	}
	return ignoredRules[strings.ToUpper(ruleID)]
}

// parseIgnoreDirective only accepts envguard:ignore inside an actual comment outside string literals.
// Supported forms:
//
//	# envguard:ignore
//	// envguard:ignore:RULE-ID,OTHER-RULE
//	/* envguard:ignore */
//	<!-- envguard:ignore -->
//	-- envguard:ignore
func parseIgnoreDirective(line string) (bool, map[string]bool) {
	inSingle := false
	inDouble := false
	inBacktick := false
	escaped := false

	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle && !inBacktick {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble && !inBacktick {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle && !inBacktick {
			inDouble = !inDouble
			continue
		}
		if ch == '`' && !inSingle && !inDouble {
			inBacktick = !inBacktick
			continue
		}
		if inSingle || inDouble || inBacktick {
			continue
		}

		// Line comment: # (must be at start or preceded by whitespace)
		if ch == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return matchIgnoreCommentBody(line[i+1:])
		}

		// Line comment: // (must not be part of scheme://)
		if ch == '/' && i+1 < len(line) && line[i+1] == '/' {
			if i == 0 || line[i-1] != ':' {
				return matchIgnoreCommentBody(line[i+2:])
			}
		}

		// Block comment: /* ... */
		if ch == '/' && i+1 < len(line) && line[i+1] == '*' {
			end := strings.Index(line[i+2:], "*/")
			if end != -1 {
				body := line[i+2 : i+2+end]
				if all, rules := matchIgnoreCommentBody(body); all || len(rules) > 0 {
					return all, rules
				}
				i = i + 2 + end + 1
				continue
			}
			return matchIgnoreCommentBody(line[i+2:])
		}

		// HTML/XML comment: <!-- ... -->
		if ch == '<' && strings.HasPrefix(line[i:], "<!--") {
			end := strings.Index(line[i+4:], "-->")
			if end != -1 {
				body := line[i+4 : i+4+end]
				if all, rules := matchIgnoreCommentBody(body); all || len(rules) > 0 {
					return all, rules
				}
				i = i + 4 + end + 2
				continue
			}
			return matchIgnoreCommentBody(line[i+4:])
		}

		// SQL comment: -- (preceded by start/whitespace, followed by whitespace)
		if ch == '-' && i+2 < len(line) && line[i+1] == '-' && (line[i+2] == ' ' || line[i+2] == '\t') {
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return matchIgnoreCommentBody(line[i+2:])
			}
		}
	}

	return false, nil
}

func matchIgnoreCommentBody(body string) (bool, map[string]bool) {
	trimmed := strings.TrimSpace(body)
	m := ignoreDirectivePattern.FindStringSubmatch(trimmed)
	if len(m) == 0 {
		return false, nil
	}
	if m[1] == "" {
		return true, nil
	}
	rules := make(map[string]bool)
	for _, part := range strings.Split(m[1], ",") {
		id := strings.ToUpper(strings.TrimSpace(part))
		if id != "" {
			rules[id] = true
		}
	}
	if len(rules) == 0 {
		return false, nil
	}
	return false, rules
}

// prepareTextContent decodes UTF-16 text (with or without BOM) to UTF-8 and
// reports whether the remaining raw data should be treated as binary.
func prepareTextContent(data []byte) ([]byte, bool) {
	if len(data) >= 2 {
		if data[0] == 0xFF && data[1] == 0xFE {
			return decodeUTF16(data[2:], binary.LittleEndian), false
		}
		if data[0] == 0xFE && data[1] == 0xFF {
			return decodeUTF16(data[2:], binary.BigEndian), false
		}
	}

	if order, ok := detectBOMlessUTF16(data); ok {
		return decodeUTF16(data, order), false
	}

	if isBinaryBytes(data) {
		return nil, true
	}
	return data, false
}

func decodeUTF16(b []byte, order binary.ByteOrder) []byte {
	n := len(b) / 2
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		u16[i] = order.Uint16(b[i*2 : i*2+2])
	}
	return []byte(string(utf16.Decode(u16)))
}

func detectBOMlessUTF16(data []byte) (binary.ByteOrder, bool) {
	if len(data) < 4 {
		return nil, false
	}
	limit := len(data)
	if limit > 512 {
		limit = 512
	}
	limit -= limit % 2
	if limit < 4 {
		return nil, false
	}

	pairs := limit / 2
	leMatches, beMatches := 0, 0
	evenNulls, oddNulls := 0, 0

	for i := 0; i < limit; i += 2 {
		b0, b1 := data[i], data[i+1]
		if b0 == 0 {
			evenNulls++
		}
		if b1 == 0 {
			oddNulls++
		}
		if isASCIIPrintableOrWS(b0) && b1 == 0 {
			leMatches++
		}
		if b0 == 0 && isASCIIPrintableOrWS(b1) {
			beMatches++
		}
	}

	if evenNulls == 0 && leMatches*10 >= pairs*8 {
		return binary.LittleEndian, true
	}
	if oddNulls == 0 && beMatches*10 >= pairs*8 {
		return binary.BigEndian, true
	}
	return nil, false
}

func isASCIIPrintableOrWS(b byte) bool {
	return (b >= 0x20 && b <= 0x7E) || b == '\n' || b == '\r' || b == '\t'
}

func isBinaryBytes(data []byte) bool {
	limit := len(data)
	if limit > 512 {
		limit = 512
	}
	return bytes.IndexByte(data[:limit], 0) != -1
}
