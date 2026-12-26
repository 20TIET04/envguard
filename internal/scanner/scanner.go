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
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/20TIET04/envguard/internal/gitutil"
)

var alwaysIgnoredDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	".venv":        true,
}

var nonRepoIgnoredDirs = map[string]bool{
	"dist":  true,
	"build": true,
}

func shouldSkipWalkDir(name string, isGitRepo bool) bool {
	if alwaysIgnoredDirs[name] {
		return true
	}
	if !isGitRepo && nonRepoIgnoredDirs[name] {
		return true
	}
	return false
}

const maxFileSizeBytes = 5 << 20

// WarningWriter receives non-fatal scan warnings (such as skipped oversized files).
var WarningWriter io.Writer = os.Stderr

var (
	ignoreDirectivePattern = regexp.MustCompile(`(?i)^envguard:ignore(?::([A-Za-z0-9_,-]+))?(?:\s+.*)?$`)
	yamlBlockScalarPattern = regexp.MustCompile(`(?::|^-)\s*[|>][+-]?\d*\s*$`)
)

type ScanOptions struct {
	NoIgnore bool
}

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

func isOversizedBinaryFile(fullPath string) (bool, error) {
	f, err := os.Open(fullPath)
	if err != nil {
		return false, err
	}
	defer f.Close()

	buf := make([]byte, 4096)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return false, err
	}
	_, isBin := prepareTextContent(buf[:n])
	return isBin, nil
}

func oversizedFileFinding(relPath string, size int64) Finding {
	return Finding{
		File:        relPath,
		Line:        0,
		RuleID:      "SCAN-FILE-TOO-LARGE",
		Description: fmt.Sprintf("Text file exceeds %d byte scan limit and was not scanned", maxFileSizeBytes),
		Match:       fmt.Sprintf("%d bytes", size),
		Severity:    SeverityHigh,
		FixHint:     "Review this large text file for secrets, split it, or add it explicitly to .envguardignore if safe.",
	}
}

func ScanDir(root string) ([]Finding, error) {
	return ScanDirWithOptions(root, ScanOptions{})
}

func ScanDirWithOptions(root string, opts ScanOptions) ([]Finding, error) {
	rules := DefaultRules()
	matcher := &IgnoreMatcher{}
	if !opts.NoIgnore {
		matcher = LoadIgnoreMatcher(root)
	}
	isRepo := gitutil.IsGitRepo(root)
	var findings []Finding
	var scanErrs []error

	hygieneFindings, hErr := checkConfigHygiene(root, matcher)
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
			if path != root {
				if shouldSkipWalkDir(d.Name(), isRepo) {
					return filepath.SkipDir
				}
				if _, statErr := os.Stat(filepath.Join(path, ".git")); statErr == nil {
					return filepath.SkipDir
				}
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
	if isRepo {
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
			isBin, err := isOversizedBinaryFile(e.fullPath)
			if err != nil {
				scanErrs = append(scanErrs, fmt.Errorf("failed to inspect %s: %w", e.relPath, err))
				continue
			}
			if isBin {
				continue
			}
			warnf("skipping %s (%d bytes exceeds %d byte limit)", e.relPath, e.size, maxFileSizeBytes)
			findings = append(findings, oversizedFileFinding(e.relPath, e.size))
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

func ScanStaged(dir string) ([]Finding, error) {
	return ScanStagedWithOptions(dir, ScanOptions{})
}

// ScanStagedWithOptions scans only content currently staged in the Git index,
// decoupled from unstaged working-directory files.
func ScanStagedWithOptions(dir string, opts ScanOptions) ([]Finding, error) {
	repoRoot, err := gitutil.RepoRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("not a git repository: %w", err)
	}

	files, err := gitutil.StagedFiles(repoRoot)
	if err != nil {
		return nil, err
	}

	rules := DefaultRules()
	matcher := &IgnoreMatcher{}
	if !opts.NoIgnore {
		var mErr error
		matcher, mErr = LoadStagedIgnoreMatcher(repoRoot)
		if mErr != nil {
			return nil, fmt.Errorf("failed to load staged .envguardignore: %w", mErr)
		}
	}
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
			sample := content
			if len(sample) > 4096 {
				sample = sample[:4096]
			}
			if _, isBin := prepareTextContent(sample); isBin {
				continue
			}
			warnf("skipping staged file %s (%d bytes exceeds %d byte limit)", relPath, len(content), maxFileSizeBytes)
			findings = append(findings, oversizedFileFinding(relPath, int64(len(content))))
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

func readAllLines(r io.Reader) ([]string, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	var lines []string
	for {
		line, err := br.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return lines, err
		}
		if line != "" {
			line = strings.TrimSuffix(line, "\n")
			line = strings.TrimSuffix(line, "\r")
			lines = append(lines, line)
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	return lines, nil
}

type commentStyles struct {
	hash           bool
	slashSlash     bool
	blockC         bool
	html           bool
	sqlDash        bool
	backtickEscape bool
	yamlBlocks     bool
	tripleQuotes   bool
	multilineBT    bool
}

func commentStylesForPath(displayPath string) commentStyles {
	base := strings.ToLower(filepath.Base(displayPath))
	ext := strings.ToLower(filepath.Ext(base))

	if base == "dockerfile" || base == "makefile" || strings.HasPrefix(base, ".env") {
		return commentStyles{hash: true}
	}

	switch ext {
	case ".json":
		return commentStyles{}
	case ".yml", ".yaml":
		return commentStyles{hash: true, yamlBlocks: true}
	case ".sh", ".bash", ".zsh", ".rb", ".ini", ".cfg", ".conf", ".pl", ".r", ".mk", ".properties", ".ps1", ".dockerfile":
		return commentStyles{hash: true}
	case ".py", ".toml":
		return commentStyles{hash: true, tripleQuotes: true}
	case ".go":
		return commentStyles{slashSlash: true, blockC: true, multilineBT: true}
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
		return commentStyles{slashSlash: true, blockC: true, backtickEscape: true, multilineBT: true}
	case ".java", ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".rs", ".zig", ".proto", ".jsonc":
		return commentStyles{slashSlash: true, blockC: true}
	case ".kt", ".kts", ".scala", ".groovy", ".swift", ".dart":
		return commentStyles{slashSlash: true, blockC: true, tripleQuotes: true}
	case ".php", ".tf", ".tfvars":
		return commentStyles{hash: true, slashSlash: true, blockC: true}
	case ".css", ".scss", ".less":
		return commentStyles{blockC: true}
	case ".sql", ".lua", ".hs", ".elm", ".ada", ".vhdl":
		return commentStyles{sqlDash: true, blockC: true}
	case ".html", ".htm", ".xml", ".svg", ".md", ".markdown", ".vue", ".svelte", ".xhtml":
		return commentStyles{html: true}
	default:
		// Generic text files: allow common comment forms, never POSIX "--".
		return commentStyles{hash: true, slashSlash: true, blockC: true, html: true, backtickEscape: true}
	}
}

func leadingSpaces(line string) int {
	n := 0
	for i := 0; i < len(line); i++ {
		if line[i] == ' ' {
			n++
		} else if line[i] == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func stripYAMLTrailingComment(line string) string {
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && inDouble {
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if !inSingle && !inDouble && ch == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

func startsYAMLBlockScalar(line string) bool {
	clean := strings.TrimSpace(stripYAMLTrailingComment(line))
	if clean == "" || strings.HasPrefix(clean, "#") {
		return false
	}
	return yamlBlockScalarPattern.MatchString(clean)
}

func updateTripleQuoteState(line, active string) (inStringForLine bool, nextActive string) {
	cur := active
	inLine := cur != ""
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(line); i++ {
		if cur != "" {
			if line[i] == '\\' {
				i++
				continue
			}
			if strings.HasPrefix(line[i:], cur) {
				cur = ""
				i += 2
			}
			continue
		}
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && (inSingle || inDouble) {
			escaped = true
			continue
		}
		if !inSingle && !inDouble && ch == '#' {
			break
		}
		if !inSingle && !inDouble && (strings.HasPrefix(line[i:], `"""`) || strings.HasPrefix(line[i:], `'''`)) {
			cur = line[i : i+3]
			i += 2
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		}
	}
	return inLine, cur
}

func updateBacktickState(line string, active bool, allowEscape bool) (startedInBacktick bool, nextActive bool) {
	cur := active
	started := cur
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if cur {
			if escaped {
				escaped = false
				continue
			}
			if allowEscape && ch == '\\' {
				escaped = true
				continue
			}
			if ch == '`' {
				cur = false
			}
			continue
		}
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && (inSingle || inDouble) {
			escaped = true
			continue
		}
		if !inSingle && !inDouble && ch == '/' && i+1 < len(line) && line[i+1] == '/' {
			break
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if ch == '`' && !inSingle && !inDouble {
			cur = true
		}
	}
	return started, cur
}

func privateKeyHashMaterial(lines []string, startIdx int, header string) string {
	var b strings.Builder
	b.WriteString(header)
	collected := 0
	for i := startIdx + 1; i < len(lines) && collected < 4; i++ {
		t := strings.TrimSpace(lines[i])
		if t == "" {
			continue
		}
		b.WriteByte('\n')
		b.WriteString(t)
		collected++
		if strings.Contains(t, "-----END ") {
			break
		}
	}
	return b.String()
}

func scanReader(r io.Reader, displayPath string, rules []Rule) ([]Finding, error) {
	lines, err := readAllLines(r)
	if err != nil {
		return nil, fmt.Errorf("error scanning %s: %w", displayPath, err)
	}

	styles := commentStylesForPath(displayPath)
	var findings []Finding

	inYAMLBlock := false
	yamlParentIndent := 0
	tripleQuote := ""
	inBacktick := false

	for idx, line := range lines {
		lineNum := idx + 1
		inMultilineString := false

		if styles.yamlBlocks {
			trimmed := strings.TrimSpace(line)
			if inYAMLBlock {
				if trimmed == "" || leadingSpaces(line) > yamlParentIndent {
					inMultilineString = true
				} else {
					inYAMLBlock = false
				}
			}
			if !inYAMLBlock && startsYAMLBlockScalar(line) {
				inYAMLBlock = true
				yamlParentIndent = leadingSpaces(line)
			}
		}

		if styles.tripleQuotes {
			var startedInTQ bool
			startedInTQ, tripleQuote = updateTripleQuoteState(line, tripleQuote)
			if startedInTQ {
				inMultilineString = true
			}
		}

		if styles.multilineBT {
			var startedInBT bool
			startedInBT, inBacktick = updateBacktickState(line, inBacktick, styles.backtickEscape)
			if startedInBT {
				inMultilineString = true
			}
		}

		var ignoreAll bool
		var ignoredRules map[string]bool
		if !inMultilineString {
			ignoreAll, ignoredRules = parseIgnoreDirectiveForLang(line, styles)
			if ignoreAll {
				continue
			}
		}

		var matchedSecrets []string
		for _, rule := range rules {
			if ignoredRules[rule.ID] {
				continue
			}
			allIdx := rule.Pattern.FindAllStringSubmatchIndex(line, -1)
			for _, loc := range allIdx {
				if len(loc) < 2 {
					continue
				}
				start, end := loc[0], loc[1]
				if rule.SecretGroup > 0 && rule.SecretGroup*2+1 < len(loc) {
					gs, ge := loc[rule.SecretGroup*2], loc[rule.SecretGroup*2+1]
					if gs >= 0 && ge >= gs {
						start, end = gs, ge
					}
				}
				if start < 0 || end <= start {
					continue
				}
				secret := line[start:end]

				switch rule.ID {
				case "OPENAI-API-KEY":
					if !isValidOpenAIKey(line, loc[0], secret) {
						continue
					}
				case "TWILIO-API-KEY":
					if !isValidTwilioKey(secret) {
						continue
					}
				case "AUTH-HEADER-SECRET":
					if !isValidAuthHeaderSecret(secret) {
						continue
					}
				case "DATABASE-URL-SECRET":
					if isTemplateDatabaseURL(secret) {
						continue
					}
				}

				hashInput := secret
				if rule.ID == "PRIVATE-KEY" {
					hashInput = privateKeyHashMaterial(lines, idx, secret)
				}

				findings = append(findings, Finding{
					File:        displayPath,
					Line:        lineNum,
					RuleID:      rule.ID,
					Description: rule.Description,
					Match:       Redact(secret),
					Severity:    rule.Severity,
					FixHint:     "Move this secret to an ignored .env file or secret manager and rotate the key.",
					secretHash:  hashSecret(hashInput),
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
					FixHint:     "Verify if this is a real secret; if safe, append an inline comment with 'envguard:ignore:HIGH-ENTROPY-SECRET'.",
					secretHash:  hashSecret(secret),
				})
			}
		}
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
	return shouldIgnoreRuleForPath(line, ruleID, "")
}

func shouldIgnoreRuleForPath(line, ruleID, displayPath string) bool {
	ignoreAll, ignoredRules := parseIgnoreDirectiveForLang(line, commentStylesForPath(displayPath))
	if ignoreAll {
		return true
	}
	return ignoredRules[strings.ToUpper(ruleID)]
}

func parseIgnoreDirective(line string) (bool, map[string]bool) {
	return parseIgnoreDirectiveForLang(line, commentStylesForPath(""))
}

func parseIgnoreDirectiveForLang(line string, styles commentStyles) (bool, map[string]bool) {
	if !styles.hash && !styles.slashSlash && !styles.blockC && !styles.html && !styles.sqlDash {
		return false, nil
	}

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
		if ch == '\\' && (inDouble || inSingle || (inBacktick && styles.backtickEscape)) {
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

		if styles.hash && ch == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return matchIgnoreCommentBody(line[i+1:])
		}

		if styles.slashSlash && ch == '/' && i+1 < len(line) && line[i+1] == '/' {
			if i == 0 || line[i-1] != ':' {
				return matchIgnoreCommentBody(line[i+2:])
			}
		}

		if styles.blockC && ch == '/' && i+1 < len(line) && line[i+1] == '*' {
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

		if styles.html && ch == '<' && strings.HasPrefix(line[i:], "<!--") {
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

		if styles.sqlDash && ch == '-' && i+2 < len(line) && line[i+1] == '-' && (line[i+2] == ' ' || line[i+2] == '\t') {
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

func prepareTextContent(data []byte) ([]byte, bool) {
	// Check 4-byte UTF-32 BOMs BEFORE 2-byte UTF-16 BOMs (FF FE 00 00 starts with FF FE).
	if len(data) >= 4 {
		if data[0] == 0xFF && data[1] == 0xFE && data[2] == 0x00 && data[3] == 0x00 {
			return decodeUTF32(data[4:], binary.LittleEndian), false
		}
		if data[0] == 0x00 && data[1] == 0x00 && data[2] == 0xFE && data[3] == 0xFF {
			return decodeUTF32(data[4:], binary.BigEndian), false
		}
	}

	// Strip UTF-8 BOM if present.
	if len(data) >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF {
		data = data[3:]
	}

	// Check 2-byte UTF-16 BOMs.
	if len(data) >= 2 {
		if data[0] == 0xFF && data[1] == 0xFE {
			return decodeUTF16(data[2:], binary.LittleEndian), false
		}
		if data[0] == 0xFE && data[1] == 0xFF {
			return decodeUTF16(data[2:], binary.BigEndian), false
		}
	}

	if order, ok := detectBOMlessUTF32(data); ok {
		return decodeUTF32(data, order), false
	}

	if order, ok := detectBOMlessUTF16(data); ok {
		return decodeUTF16(data, order), false
	}

	if isBinaryBytes(data) {
		return nil, true
	}

	// Replace any isolated smuggled NUL byte in otherwise printable text so regex matching continues.
	if bytes.IndexByte(data, 0) != -1 {
		cleaned := bytes.ReplaceAll(data, []byte{0}, []byte{' '})
		return cleaned, false
	}
	return data, false
}

func decodeUTF32(b []byte, order binary.ByteOrder) []byte {
	n := len(b) / 4
	var out bytes.Buffer
	out.Grow(n)
	for i := 0; i < n; i++ {
		cp := order.Uint32(b[i*4 : i*4+4])
		if cp <= unicode.MaxRune && !(cp >= 0xD800 && cp <= 0xDFFF) {
			out.WriteRune(rune(cp))
		} else {
			out.WriteRune(unicode.ReplacementChar)
		}
	}
	return out.Bytes()
}

func detectBOMlessUTF32(data []byte) (binary.ByteOrder, bool) {
	if len(data) < 8 {
		return nil, false
	}
	limit := len(data)
	if limit > 1024 {
		limit = 1024
	}
	limit -= limit % 4
	if limit < 8 {
		return nil, false
	}

	check := func(order binary.ByteOrder) bool {
		quads := limit / 4
		validText := 0
		highZero := 0
		for i := 0; i < limit; i += 4 {
			cp := order.Uint32(data[i : i+4])
			if cp == 0 || cp > unicode.MaxRune || (cp >= 0xD800 && cp <= 0xDFFF) {
				return false
			}
			if cp <= 0xFFFF {
				highZero++
			}
			r := rune(cp)
			if unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t' {
				validText++
			}
		}
		return highZero*10 >= quads*9 && validText*10 >= quads*8
	}

	if check(binary.LittleEndian) {
		return binary.LittleEndian, true
	}
	if check(binary.BigEndian) {
		return binary.BigEndian, true
	}
	return nil, false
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
	if limit > 1024 {
		limit = 1024
	}
	limit -= limit % 2
	if limit < 4 {
		return nil, false
	}

	pairs := limit / 2
	evenNulls, oddNulls := 0, 0
	for i := 0; i < limit; i += 2 {
		if data[i] == 0 {
			evenNulls++
		}
		if data[i+1] == 0 {
			oddNulls++
		}
	}

	isValidUTF16Text := func(order binary.ByteOrder) bool {
		u16 := make([]uint16, pairs)
		for i := 0; i < pairs; i++ {
			u16[i] = order.Uint16(data[i*2 : i*2+2])
			if u16[i] == 0 {
				return false
			}
		}
		runes := utf16.Decode(u16)
		if len(runes) == 0 {
			return false
		}
		valid := 0
		for _, r := range runes {
			if r != unicode.ReplacementChar && (unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t') {
				valid++
			}
		}
		return valid*100 >= len(runes)*85
	}

	if oddNulls >= pairs/5 && oddNulls > evenNulls*2 && isValidUTF16Text(binary.LittleEndian) {
		return binary.LittleEndian, true
	}
	if evenNulls >= pairs/5 && evenNulls > oddNulls*2 && isValidUTF16Text(binary.BigEndian) {
		return binary.BigEndian, true
	}
	return nil, false
}

func isBinaryBytes(data []byte) bool {
	limit := len(data)
	if limit > 4096 {
		limit = 4096
	}
	sample := data[:limit]
	if limit == 0 {
		return false
	}

	nullCount := bytes.Count(sample, []byte{0})
	if nullCount == 0 {
		return false
	}
	if nullCount >= 2 {
		return true
	}

	// Exactly one NUL byte in sample: treat as text if the rest is overwhelmingly valid printable text
	// (prevents single-NUL-byte smuggling bypasses while still rejecting true binary headers).
	controlCount := 0
	invalidUTF8 := 0
	for i := 0; i < len(sample); {
		b := sample[i]
		if b == 0 {
			controlCount++
			i++
			continue
		}
		if b < 0x80 {
			if (b < 0x20 && b != '\n' && b != '\r' && b != '\t' && b != '\f' && b != '\b') || b == 0x7F {
				controlCount++
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(sample[i:])
		if r == utf8.RuneError && size == 1 {
			invalidUTF8++
			i++
			continue
		}
		i += size
	}

	bad := controlCount + invalidUTF8
	return bad*20 > len(sample)
}
