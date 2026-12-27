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
	"github.com/20TIET04/envguard/internal/sanitize"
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
	yamlBlockScalarPattern = regexp.MustCompile(`(?::|^-)\s*(?:(?:![^\s]+|&[^\s]+)\s+)*[|>](?:[+-]\d*|\d+[+-]?)?\s*$`)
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
		msg := fmt.Sprintf(format, args...)
		fmt.Fprintf(WarningWriter, "warning: %s\n", sanitize.TerminalText(msg))
	}
}

var (
	errSymlinkFile    = errors.New("symlink file")
	errNotRegularFile = errors.New("not a regular file")
	errFileTooLarge   = errors.New("file exceeds maximum size limit")
)

func readRegularFileLimited(path string, maxBytes int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", errSymlinkFile, path)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", errNotRegularFile, path)
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return nil, fmt.Errorf("%w (%d > %d bytes): %s", errFileTooLarge, info.Size(), maxBytes, path)
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if fdInfo, statErr := f.Stat(); statErr != nil {
		return nil, statErr
	} else if !fdInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", errNotRegularFile, path)
	}

	if maxBytes <= 0 {
		return io.ReadAll(f)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w (> %d bytes): %s", errFileTooLarge, maxBytes, path)
	}
	return data, nil
}

func readFileSample(path string, maxLen int) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	buf := make([]byte, maxLen)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	return buf[:n], nil
}

func shouldSkipOversizedBinary(relPath string, sample []byte) bool {
	_, isBin := prepareTextContent(sample)
	if !isBin {
		return false
	}
	return !isTextExtensionPath(relPath) && !hasShebangPrefix(sample)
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

func scanFileContentWithRules(content []byte, relPath string, rules []Rule, opts ScanOptions, checkEnvFlags bool) ([]Finding, error) {
	text, skip := prepareTextContentForPath(content, relPath)
	if skip {
		return nil, nil
	}

	var findings []Finding
	var scanErrs []error

	if checkEnvFlags && IsSensitiveEnvFile(relPath) {
		envFindings, envErr := checkUnsafeEnvFlagsReaderWithOptions(bytes.NewReader(text), relPath, opts)
		findings = append(findings, envFindings...)
		if envErr != nil {
			scanErrs = append(scanErrs, envErr)
		}
	}
	if IsDockerComposeFile(relPath) {
		dcFindings, dcErr := CheckDockerComposeReaderWithOptions(bytes.NewReader(text), relPath, opts)
		findings = append(findings, dcFindings...)
		if dcErr != nil {
			scanErrs = append(scanErrs, dcErr)
		}
	}
	fileFindings, fErr := scanReaderWithOptions(bytes.NewReader(text), relPath, rules, opts)
	findings = append(findings, fileFindings...)
	if fErr != nil {
		scanErrs = append(scanErrs, fErr)
	}

	// Secondary NUL-stripped scan pass for text files that actually contain NUL bytes
	// to detect secrets split by smuggled NUL characters.
	if bytes.IndexByte(content, 0x00) != -1 && (isTextExtensionPath(relPath) || hasShebangPrefix(content)) {
		contentNoNUL := bytes.ReplaceAll(content, []byte{0}, nil)
		textNoNUL, skipNoNUL := prepareTextContentForPathSilent(contentNoNUL, relPath)
		if !skipNoNUL {
			type findingKey struct {
				ruleID string
				line   int
				match  string
			}
			seen := make(map[findingKey]bool, len(findings))
			for _, f := range findings {
				seen[findingKey{ruleID: f.RuleID, line: f.Line, match: f.Match}] = true
			}

			if checkEnvFlags && IsSensitiveEnvFile(relPath) {
				if envFindings, envErr := checkUnsafeEnvFlagsReaderWithOptions(bytes.NewReader(textNoNUL), relPath, opts); envErr == nil {
					for _, f := range envFindings {
						k := findingKey{ruleID: f.RuleID, line: f.Line, match: f.Match}
						if !seen[k] {
							seen[k] = true
							findings = append(findings, f)
						}
					}
				}
			}
			if IsDockerComposeFile(relPath) {
				if dcFindings, dcErr := CheckDockerComposeReaderWithOptions(bytes.NewReader(textNoNUL), relPath, opts); dcErr == nil {
					for _, f := range dcFindings {
						k := findingKey{ruleID: f.RuleID, line: f.Line, match: f.Match}
						if !seen[k] {
							seen[k] = true
							findings = append(findings, f)
						}
					}
				}
			}
			if fileFindingsNoNUL, fErr2 := scanReaderWithOptions(bytes.NewReader(textNoNUL), relPath, rules, opts); fErr2 == nil {
				for _, f := range fileFindingsNoNUL {
					k := findingKey{ruleID: f.RuleID, line: f.Line, match: f.Match}
					if !seen[k] {
						seen[k] = true
						findings = append(findings, f)
					}
				}
			}
		}
	}

	return findings, errors.Join(scanErrs...)
}

func ScanDir(root string) ([]Finding, error) {
	return ScanDirWithOptions(root, ScanOptions{})
}

func ScanDirWithOptions(root string, opts ScanOptions) ([]Finding, error) {
	cleanRoot := filepath.Clean(root)
	rootInfo, err := os.Lstat(cleanRoot)
	if err != nil {
		return nil, fmt.Errorf("failed to stat %s: %w", root, err)
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("security error: refusing to scan symlink root %s", root)
	}

	rules := DefaultRules()
	if !rootInfo.IsDir() {
		if !rootInfo.Mode().IsRegular() {
			return nil, fmt.Errorf("security error: cannot scan non-regular file %s", root)
		}
		displayName := filepath.Base(cleanRoot)
		if rootInfo.Size() == 0 {
			return nil, nil
		}
		if rootInfo.Size() > maxFileSizeBytes {
			sample, binErr := readFileSample(cleanRoot, 4096)
			if binErr != nil {
				return nil, fmt.Errorf("failed to inspect %s: %w", displayName, binErr)
			}
			if shouldSkipOversizedBinary(displayName, sample) {
				return nil, nil
			}
			warnf("skipping %s (%d bytes exceeds %d byte limit)", displayName, rootInfo.Size(), maxFileSizeBytes)
			return []Finding{oversizedFileFinding(displayName, rootInfo.Size())}, nil
		}

		content, readErr := readRegularFileLimited(cleanRoot, maxFileSizeBytes)
		if readErr != nil {
			if errors.Is(readErr, errFileTooLarge) {
				warnf("skipping %s (exceeds %d byte limit)", displayName, maxFileSizeBytes)
				return []Finding{oversizedFileFinding(displayName, rootInfo.Size())}, nil
			}
			return nil, fmt.Errorf("failed to read %s: %w", displayName, readErr)
		}

		return scanFileContentWithRules(content, displayName, rules, opts, IsSensitiveEnvFile(displayName))
	}

	matcher := &IgnoreMatcher{}
	if !opts.NoIgnore {
		matcher = LoadIgnoreMatcher(cleanRoot)
	}
	isRepo := gitutil.IsGitRepo(cleanRoot)
	var findings []Finding
	var scanErrs []error

	hygieneFindings, hErr := checkConfigHygiene(cleanRoot, matcher, opts)
	findings = append(findings, hygieneFindings...)
	if hErr != nil {
		scanErrs = append(scanErrs, hErr)
	}

	var entries []fileEntry
	var relPaths []string

	err = filepath.WalkDir(cleanRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		// Never follow symlinks (files or directories) so the scanner cannot
		// read outside the repository or bypass maxFileSizeBytes.
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}

		if d.IsDir() {
			if path != cleanRoot {
				if shouldSkipWalkDir(d.Name(), isRepo) {
					return filepath.SkipDir
				}
				if _, statErr := os.Lstat(filepath.Join(path, ".git")); statErr == nil {
					return filepath.SkipDir
				}
			}
			return nil
		}

		if !d.Type().IsRegular() {
			return nil
		}

		info, err := d.Info()
		if err != nil {
			return fmt.Errorf("failed to stat %s: %w", path, err)
		}
		if info.Size() == 0 {
			return nil
		}

		relPath, err := filepath.Rel(cleanRoot, path)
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
		ignored, ignErr = gitutil.IgnoredFiles(cleanRoot, relPaths)
		if ignErr != nil {
			scanErrs = append(scanErrs, ignErr)
		}
	}

	for _, e := range entries {
		if ignored[filepath.ToSlash(e.relPath)] || matcher.Match(e.relPath) {
			continue
		}

		if e.size > maxFileSizeBytes {
			sample, sErr := readFileSample(e.fullPath, 4096)
			if sErr != nil {
				scanErrs = append(scanErrs, fmt.Errorf("failed to inspect %s: %w", e.relPath, sErr))
				continue
			}
			if shouldSkipOversizedBinary(e.relPath, sample) {
				continue
			}
			warnf("skipping %s (%d bytes exceeds %d byte limit)", e.relPath, e.size, maxFileSizeBytes)
			findings = append(findings, oversizedFileFinding(e.relPath, e.size))
			continue
		}

		content, err := readRegularFileLimited(e.fullPath, maxFileSizeBytes)
		if err != nil {
			if errors.Is(err, errSymlinkFile) || errors.Is(err, errNotRegularFile) {
				continue
			}
			if errors.Is(err, errFileTooLarge) {
				warnf("skipping %s (%d bytes exceeds %d byte limit)", e.relPath, e.size, maxFileSizeBytes)
				findings = append(findings, oversizedFileFinding(e.relPath, e.size))
				continue
			}
			scanErrs = append(scanErrs, fmt.Errorf("failed to read %s: %w", e.relPath, err))
			continue
		}

		fileFindings, fErr := scanFileContentWithRules(content, e.relPath, rules, opts, false)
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

		size, err := gitutil.StagedFileSize(repoRoot, relPath)
		if err != nil {
			scanErrs = append(scanErrs, err)
			continue
		}
		if size == 0 {
			continue
		}
		if size > maxFileSizeBytes {
			sample, err := gitutil.StagedFileSample(repoRoot, relPath, 4096)
			if err != nil {
				scanErrs = append(scanErrs, err)
				continue
			}
			if shouldSkipOversizedBinary(relPath, sample) {
				continue
			}
			warnf("skipping staged file %s (%d bytes exceeds %d byte limit)", relPath, size, maxFileSizeBytes)
			findings = append(findings, oversizedFileFinding(relPath, size))
			continue
		}

		content, err := gitutil.StagedFileContent(repoRoot, relPath)
		if err != nil {
			scanErrs = append(scanErrs, err)
			continue
		}
		if len(content) == 0 {
			continue
		}

		fileFindings, fErr := scanFileContentWithRules(content, relPath, rules, opts, isSensitiveEnv)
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
	hash                bool
	slashSlash          bool
	blockC              bool
	html                bool
	sqlDash             bool
	backtickEscape      bool
	singleQuoteNoEscape bool
	yamlBlocks          bool
	yamlQuotes          bool
	tripleQuotes        bool
	multilineBT         bool
	heredoc             bool
}

func isDockerfileName(base, ext string) bool {
	for _, name := range []string{"dockerfile", "containerfile"} {
		if base == name || strings.HasPrefix(base, name+".") || ext == "."+name {
			return true
		}
	}
	return false
}

func commentStylesForPath(displayPath string) commentStyles {
	base := strings.ToLower(filepath.Base(displayPath))
	ext := strings.ToLower(filepath.Ext(base))

	// Dockerfile, Dockerfile.prod, app.dockerfile, Containerfile: '#' comments only,
	// plus BuildKit heredocs (RUN <<EOF ... EOF).
	if isDockerfileName(base, ext) {
		return commentStyles{hash: true, heredoc: true}
	}
	// Makefile, .env, .env.local, app.env, prod.env: '#' comments only.
	if base == "makefile" || strings.HasPrefix(base, ".env") || ext == ".env" {
		return commentStyles{hash: true}
	}

	switch ext {
	case ".json":
		return commentStyles{}
	case ".yml", ".yaml":
		return commentStyles{hash: true, yamlBlocks: true, yamlQuotes: true}
	case ".sh", ".bash", ".zsh":
		return commentStyles{hash: true, heredoc: true, singleQuoteNoEscape: true}
	case ".rb", ".ini", ".cfg", ".conf", ".pl", ".r", ".mk", ".properties", ".ps1":
		return commentStyles{hash: true}
	case ".txt":
		// Plain text has no comment syntax of its own; only accept '#' so that
		// "// envguard:ignore" cannot silently drop findings from text files.
		return commentStyles{hash: true}
	case ".py", ".toml":
		return commentStyles{hash: true, tripleQuotes: true}
	case ".go":
		return commentStyles{slashSlash: true, blockC: true, multilineBT: true}
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
		return commentStyles{slashSlash: true, blockC: true, backtickEscape: true, multilineBT: true}
	case ".java":
		// Java 15+ text blocks use """ ... """.
		return commentStyles{slashSlash: true, blockC: true, tripleQuotes: true}
	case ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".rs", ".zig", ".proto", ".jsonc":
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

// findTripleQuoteClose returns the index of the closing triple quote q in line
// starting at from (honouring backslash escapes), or -1 if it is not closed.
func findTripleQuoteClose(line string, from int, q string) int {
	for i := from; i < len(line); i++ {
		if line[i] == '\\' {
			i++
			continue
		}
		if strings.HasPrefix(line[i:], q) {
			return i
		}
	}
	return -1
}

func updateTripleQuoteStateForLang(line, active string, inBlockComment bool, styles commentStyles) (inStringForLine bool, nextActive string, nextBlockComment bool) {
	cur := active
	block := inBlockComment
	inLine := cur != ""
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(line); i++ {
		if block {
			end := strings.Index(line[i:], "*/")
			if end == -1 {
				return inLine, cur, true
			}
			block = false
			i = i + end + 1
			continue
		}
		if cur != "" {
			end := findTripleQuoteClose(line, i, cur)
			if end == -1 {
				return inLine, cur, false
			}
			cur = ""
			i = end + 2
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
		if !inSingle && !inDouble {
			if styles.hash && ch == '#' {
				break
			}
			if styles.slashSlash && ch == '/' && i+1 < len(line) && line[i+1] == '/' {
				break
			}
			if styles.blockC && ch == '/' && i+1 < len(line) && line[i+1] == '*' {
				end := strings.Index(line[i+2:], "*/")
				if end == -1 {
					return inLine, cur, true
				}
				i = i + 2 + end + 1
				continue
			}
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
	return inLine, cur, block
}

func updateBacktickState(line string, active bool, inBlockComment bool, styles commentStyles) (startedInBacktick bool, nextActive bool, nextBlockComment bool) {
	cur := active
	block := inBlockComment
	started := cur
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(line); i++ {
		if block {
			end := strings.Index(line[i:], "*/")
			if end == -1 {
				return started, cur, true
			}
			block = false
			i = i + end + 1
			continue
		}
		ch := line[i]
		if cur {
			if escaped {
				escaped = false
				continue
			}
			if styles.backtickEscape && ch == '\\' {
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
		if !inSingle && !inDouble {
			if styles.slashSlash && ch == '/' && i+1 < len(line) && line[i+1] == '/' {
				break
			}
			if styles.blockC && ch == '/' && i+1 < len(line) && line[i+1] == '*' {
				end := strings.Index(line[i+2:], "*/")
				if end == -1 {
					return started, cur, true
				}
				i = i + 2 + end + 1
				continue
			}
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if ch == '`' && !inSingle && !inDouble {
			cur = true
		}
	}
	return started, cur, block
}

// heredocSpec describes a pending shell heredoc terminator.
type heredocSpec struct {
	delim     string
	stripTabs bool // "<<-" strips leading tabs from body and terminator lines
}

func isHeredocWordChar(c byte) bool {
	return c == '_' || c == '-' || c == '.' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

// parseHeredocDelimiter parses the delimiter word following "<<" or "<<-"
// starting at index i. Supports EOF, 1EOF, 'EOF', "EOF" and \EOF forms.
func parseHeredocDelimiter(line string, i int) (delim string, next int, ok bool) {
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= len(line) {
		return "", i, false
	}
	switch q := line[i]; q {
	case '\'', '"':
		end := strings.IndexByte(line[i+1:], q)
		if end <= 0 {
			return "", i, false
		}
		return line[i+1 : i+1+end], i + 1 + end + 1, true
	case '\\':
		i++
	}
	start := i
	if i >= len(line) || !(line[i] == '_' || (line[i] >= 'A' && line[i] <= 'Z') || (line[i] >= 'a' && line[i] <= 'z') || (line[i] >= '0' && line[i] <= '9')) {
		return "", i, false
	}
	for i < len(line) && isHeredocWordChar(line[i]) {
		i++
	}
	return line[start:i], i, true
}

// findHeredocStarts returns the heredocs opened on a shell (or Dockerfile)
// line, in order: <<EOF, <<-EOF, <<'EOF', <<"EOF", <<\EOF. Here-strings
// (<<<), quoted text, comments and arithmetic shifts ($(( a << b ))) are skipped.
func findHeredocStarts(line string) []heredocSpec {
	var specs []heredocSpec
	inSingle, inDouble, escaped := false, false, false
	arithDepth := 0
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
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
		if inSingle || inDouble {
			continue
		}
		if ch == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			break
		}
		if strings.HasPrefix(line[i:], "((") {
			arithDepth++
			i++
			continue
		}
		if strings.HasPrefix(line[i:], "))") && arithDepth > 0 {
			arithDepth--
			i++
			continue
		}
		if ch != '<' || !strings.HasPrefix(line[i:], "<<") {
			continue
		}
		if strings.HasPrefix(line[i:], "<<<") {
			i += 2
			continue
		}
		if arithDepth > 0 {
			i++
			continue
		}
		j := i + 2
		stripTabs := false
		if j < len(line) && line[j] == '-' {
			stripTabs = true
			j++
		}
		delim, next, ok := parseHeredocDelimiter(line, j)
		if !ok {
			i++
			continue
		}
		specs = append(specs, heredocSpec{delim: delim, stripTabs: stripTabs})
		i = next - 1
	}
	return specs
}

// yamlQuoteCanStart reports whether a quote at position i begins a YAML quoted
// scalar (rather than being a literal character inside a plain scalar such as
// "it's"). Quotes start scalars at the beginning of a line or after ':', '-',
// '[', '{', ',', '?', optionally preceded by tags (!!str) or anchors (&a).
func yamlQuoteCanStart(line string, i int) bool {
	j := i - 1
	for skippedTokens := 0; ; skippedTokens++ {
		for j >= 0 && (line[j] == ' ' || line[j] == '\t') {
			j--
		}
		if j < 0 {
			return true
		}
		switch line[j] {
		case ':', '[', '{', ',', '?':
			return true
		case '-':
			return j == 0 || line[j-1] == ' ' || line[j-1] == '\t'
		}
		if skippedTokens >= 2 {
			return false
		}
		k := j
		for k >= 0 && line[k] != ' ' && line[k] != '\t' {
			k--
		}
		if k+1 > j || (line[k+1] != '!' && line[k+1] != '&') {
			return false
		}
		j = k
	}
}

// updateYAMLQuoteState tracks YAML double-quoted ("..." with backslash escapes)
// and single-quoted ('...' with ” escapes) scalars that span multiple lines.
// active is the currently open quote character (0 if none).
func updateYAMLQuoteState(line string, active byte) (startedInQuote bool, next byte) {
	started := active != 0
	cur := active
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if cur != 0 {
			if cur == '"' && ch == '\\' {
				i++
				continue
			}
			if ch == cur {
				if cur == '\'' && i+1 < len(line) && line[i+1] == '\'' {
					i++
					continue
				}
				cur = 0
			}
			continue
		}
		if ch == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			break
		}
		if (ch == '"' || ch == '\'') && yamlQuoteCanStart(line, i) {
			cur = ch
		}
	}
	return started, cur
}

type yamlMultilineState struct {
	inBlock      bool
	parentIndent int
	quote        byte
}

func (s *yamlMultilineState) nextLine(line string, trackQuotes bool) (inMultilineString bool) {
	if s.quote != 0 {
		// Continuation of a multi-line quoted scalar ("..." or '...').
		_, s.quote = updateYAMLQuoteState(line, s.quote)
		return true
	}
	trimmed := strings.TrimSpace(line)
	if s.inBlock {
		if trimmed == "" || leadingSpaces(line) > s.parentIndent {
			return true
		}
		s.inBlock = false
	}
	if startsYAMLBlockScalar(line) {
		s.inBlock = true
		s.parentIndent = leadingSpaces(line)
	} else if trackQuotes {
		_, s.quote = updateYAMLQuoteState(line, 0)
	}
	return false
}

func isKeyArmorHeaderLine(line string) bool {
	colon := strings.IndexByte(line, ':')
	if colon <= 0 {
		return false
	}
	for i := 0; i < colon; i++ {
		c := line[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

func privateKeyHashMaterial(lines []string, startIdx int, header string) string {
	var b strings.Builder
	b.WriteString(header)
	bodyCollected := 0
	for i := startIdx + 1; i < len(lines) && i <= startIdx+32 && bodyCollected < 4; i++ {
		t := strings.TrimSpace(lines[i])
		if t == "" {
			continue
		}
		b.WriteByte('\n')
		b.WriteString(t)
		if strings.Contains(t, "-----END ") {
			break
		}
		if !isKeyArmorHeaderLine(t) {
			bodyCollected++
		}
	}
	return b.String()
}

func scanReader(r io.Reader, displayPath string, rules []Rule) ([]Finding, error) {
	return scanReaderWithOptions(r, displayPath, rules, ScanOptions{})
}

func scanReaderWithOptions(r io.Reader, displayPath string, rules []Rule, opts ScanOptions) ([]Finding, error) {
	lines, err := readAllLines(r)
	if err != nil {
		return nil, fmt.Errorf("error scanning %s: %w", displayPath, err)
	}

	styles := commentStylesForPath(displayPath)
	var findings []Finding

	var yamlState yamlMultilineState
	tripleQuote := ""
	inBacktick := false
	inBlockComment := false
	var pendingHeredocs []heredocSpec

	for idx, line := range lines {
		lineNum := idx + 1
		inMultilineString := false

		if styles.yamlBlocks {
			if yamlState.nextLine(line, styles.yamlQuotes) {
				inMultilineString = true
			}
		}

		if styles.heredoc {
			if len(pendingHeredocs) > 0 {
				// Heredoc body (or its terminator): never treat as a comment.
				inMultilineString = true
				h := pendingHeredocs[0]
				candidate := line
				if h.stripTabs {
					candidate = strings.TrimLeft(candidate, "\t")
				}
				if candidate == h.delim {
					pendingHeredocs = pendingHeredocs[1:]
				}
			} else {
				pendingHeredocs = findHeredocStarts(line)
			}
		}

		if styles.tripleQuotes {
			var startedInTQ bool
			startedInTQ, tripleQuote, inBlockComment = updateTripleQuoteStateForLang(line, tripleQuote, inBlockComment, styles)
			if startedInTQ {
				inMultilineString = true
			}
		}

		if styles.multilineBT {
			var startedInBT bool
			startedInBT, inBacktick, inBlockComment = updateBacktickState(line, inBacktick, inBlockComment, styles)
			if startedInBT {
				inMultilineString = true
			}
		}

		var ignoreAll bool
		var ignoredRules map[string]bool
		if !opts.NoIgnore && !inMultilineString {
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

func shouldIgnoreRuleForPath(line, ruleID, displayPath string) bool {
	ignoreAll, ignoredRules := parseIgnoreDirectiveForLang(line, commentStylesForPath(displayPath))
	if ignoreAll {
		return true
	}
	return ignoredRules[strings.ToUpper(ruleID)]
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
		if ch == '\\' && (inDouble || (inSingle && !styles.singleQuoteNoEscape) || (inBacktick && styles.backtickEscape)) {
			escaped = true
			continue
		}
		if styles.tripleQuotes && !inSingle && !inDouble && !inBacktick &&
			(strings.HasPrefix(line[i:], `"""`) || strings.HasPrefix(line[i:], `'''`)) {
			q := line[i : i+3]
			end := findTripleQuoteClose(line, i+3, q)
			if end == -1 {
				// Unterminated on this line: the remainder is string content.
				return false, nil
			}
			i = end + 2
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

	// Reject known binary formats before running BOM-less UTF-32/UTF-16 heuristics.
	if hasBinarySignature(data) {
		return nil, true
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

	// Replace any isolated smuggled NUL bytes in otherwise printable text so regex matching continues.
	if bytes.IndexByte(data, 0) != -1 {
		cleaned := bytes.ReplaceAll(data, []byte{0}, []byte{' '})
		return cleaned, false
	}
	return data, false
}

var textFileExtensions = map[string]bool{
	".txt":        true,
	".env":        true,
	".js":         true,
	".ts":         true,
	".jsx":        true,
	".tsx":        true,
	".mjs":        true,
	".cjs":        true,
	".py":         true,
	".go":         true,
	".yml":        true,
	".yaml":       true,
	".json":       true,
	".jsonc":      true,
	".sh":         true,
	".bash":       true,
	".zsh":        true,
	".rb":         true,
	".php":        true,
	".java":       true,
	".conf":       true,
	".cfg":        true,
	".ini":        true,
	".toml":       true,
	".tf":         true,
	".tfvars":     true,
	".hcl":        true,
	".xml":        true,
	".sql":        true,
	".properties": true,
	".asc":        true,
	".pem":        true,
	".key":        true,
	".md":         true,
	".markdown":   true,
	".html":       true,
	".htm":        true,
	".css":        true,
	".scss":       true,
	".less":       true,
	".c":          true,
	".h":          true,
	".cc":         true,
	".cpp":        true,
	".hpp":        true,
	".cs":         true,
	".rs":         true,
	".kt":         true,
	".kts":        true,
	".swift":      true,
	".scala":      true,
	".groovy":     true,
	".dart":       true,
	".lua":        true,
	".pl":         true,
	".r":          true,
	".ps1":        true,
	".bat":        true,
	".cmd":        true,
	".mk":         true,
	".vue":        true,
	".svelte":     true,
	".proto":      true,
	".graphql":    true,
	".gql":        true,
	".csv":        true,
	".tsv":        true,
	".log":        true,
	".gradle":     true,
	".tfstate":    true,
	".j2":         true,
	".jinja2":     true,
	".bak":        true,
	".nix":        true,
	".dist":       true,
	".npmrc":      true,
	".netrc":      true,
	".pypirc":     true,
}

func isTextExtensionPath(relPath string) bool {
	base := strings.ToLower(filepath.Base(relPath))
	ext := strings.ToLower(filepath.Ext(base))
	if strings.HasPrefix(base, ".env") || isDockerfileName(base, ext) || IsDockerComposeFile(relPath) {
		return true
	}
	switch base {
	case "makefile", "gnumakefile", "jenkinsfile", "vagrantfile", "procfile", "gemfile", "rakefile",
		"build.gradle", ".npmrc", ".netrc", ".pypirc", "terraform.tfstate",
		"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa":
		return true
	}
	return textFileExtensions[ext]
}

// hasShebangPrefix checks if the content begins with "#!" after ignoring any leading NUL bytes.
func hasShebangPrefix(sample []byte) bool {
	i := 0
	for i < len(sample) && sample[i] == 0x00 {
		i++
	}
	return bytes.HasPrefix(sample[i:], []byte("#!"))
}

// extractPrintableText strips NUL bytes and non-printable binary sequences from
// a text-extension file (such as NUL-padded or polyglot files) while preserving
// newlines and printable UTF-8 segments for secret scanning.
func extractPrintableText(data []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(data))
	lastSep := true
	for i := 0; i < len(data); {
		b := data[i]
		if b == 0 {
			if !lastSep {
				out.WriteByte(' ')
				lastSep = true
			}
			i++
			continue
		}
		if b == '\n' || b == '\r' || b == '\t' {
			out.WriteByte(b)
			lastSep = true
			i++
			continue
		}
		if b >= 0x20 && b < 0x7F {
			out.WriteByte(b)
			lastSep = (b == ' ')
			i++
			continue
		}
		if b < 0x80 {
			if !lastSep {
				out.WriteByte(' ')
				lastSep = true
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(data[i:])
		if r == utf8.RuneError && size == 1 {
			if !lastSep {
				out.WriteByte(' ')
				lastSep = true
			}
			i++
			continue
		}
		if unicode.IsPrint(r) {
			out.Write(data[i : i+size])
			lastSep = unicode.IsSpace(r)
		} else if !lastSep {
			out.WriteByte(' ')
			lastSep = true
		}
		i += size
	}
	return out.Bytes()
}

func prepareTextContentForPathSilent(data []byte, relPath string) ([]byte, bool) {
	text, isBin := prepareTextContent(data)
	if !isBin {
		return text, false
	}
	if !isTextExtensionPath(relPath) && !hasShebangPrefix(data) {
		return nil, true
	}
	return extractPrintableText(data), false
}

func prepareTextContentForPath(data []byte, relPath string) ([]byte, bool) {
	text, isBin := prepareTextContent(data)
	if !isBin {
		return text, false
	}
	if !isTextExtensionPath(relPath) && !hasShebangPrefix(data) {
		return nil, true
	}
	warnf("binary/NUL bytes detected in text-extension file %s; scanning extracted printable text", relPath)
	return extractPrintableText(data), false
}

var knownBinarySignatures = [][]byte{
	{0x89, 'P', 'N', 'G'},                            // PNG
	{0xFF, 0xD8, 0xFF},                               // JPEG
	{'G', 'I', 'F', '8', '7', 'a'},                   // GIF87a
	{'G', 'I', 'F', '8', '9', 'a'},                   // GIF89a
	{'P', 'K', 0x03, 0x04},                           // ZIP / JAR / OOXML
	{'P', 'K', 0x05, 0x06},                           // ZIP empty archive
	{'P', 'K', 0x07, 0x08},                           // ZIP spanned archive
	{0x1F, 0x8B, 0x08},                               // GZIP
	{0xFD, '7', 'z', 'X', 'Z', 0x00},                 // XZ
	{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C},               // 7-Zip
	{0x28, 0xB5, 0x2F, 0xFD},                         // Zstandard
	{'R', 'a', 'r', '!', 0x1A, 0x07},                 // RAR
	{0x7F, 'E', 'L', 'F'},                            // ELF executable
	{0x00, 'a', 's', 'm'},                            // WebAssembly
	{0xCA, 0xFE, 0xBA, 0xBE},                         // Java class / Mach-O fat
	{0xFE, 0xED, 0xFA, 0xCE},                         // Mach-O 32-bit BE
	{0xFE, 0xED, 0xFA, 0xCF},                         // Mach-O 64-bit BE
	{0xCE, 0xFA, 0xED, 0xFE},                         // Mach-O 32-bit LE
	{0xCF, 0xFA, 0xED, 0xFE},                         // Mach-O 64-bit LE
	[]byte("SQLite format 3\x00"),                    // SQLite DB
	{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}, // OLE2 / legacy Office
	{0x00, 0x00, 0x01, 0x00},                         // ICO
}

func hasBinarySignature(data []byte) bool {
	for _, sig := range knownBinarySignatures {
		if bytes.HasPrefix(data, sig) {
			return true
		}
	}
	if len(data) >= 12 && bytes.HasPrefix(data, []byte("RIFF")) {
		fourCC := data[8:12]
		if bytes.Equal(fourCC, []byte("WEBP")) || bytes.Equal(fourCC, []byte("WAVE")) || bytes.Equal(fourCC, []byte("AVI ")) {
			return true
		}
	}
	return false
}

// trimIncompleteTrailingUTF8 trims an incomplete trailing UTF-8 sequence when
// sample was truncated from a larger byte slice.
func trimIncompleteTrailingUTF8(sample []byte, truncated bool) []byte {
	if !truncated || len(sample) == 0 {
		return sample
	}
	start := len(sample) - 1
	for i := 0; i < 3 && start > 0 && (sample[start]&0xC0) == 0x80; i++ {
		start--
	}
	if !utf8.FullRune(sample[start:]) {
		return sample[:start]
	}
	return sample
}

// analyzeUTF8Sample counts NUL bytes, non-NUL binary control bytes, and invalid
// UTF-8 bytes in sample.
func analyzeUTF8Sample(sample []byte) (nullCount, controlCount, invalidUTF8 int) {
	for i := 0; i < len(sample); {
		b := sample[i]
		if b == 0 {
			nullCount++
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
	return nullCount, controlCount, invalidUTF8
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

func top2And3Sum(freq *[256]int) (top2, top3 int) {
	var a, b, c int
	for _, n := range freq {
		if n >= a {
			c = b
			b = a
			a = n
		} else if n >= b {
			c = b
			b = n
		} else if n > c {
			c = n
		}
	}
	return a + b, a + b + c
}

func isUTF16TextRune(r rune) bool {
	if unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsSpace(r) || unicode.IsPunct(r) || unicode.IsMark(r) {
		return true
	}
	// Common ASCII config/code symbols (e.g. '=', '+', '$', '<', '>', '|', '`', '~', '^').
	return r >= 0x20 && r <= 0x7E
}

// isCommonUTF16TextRune reports whether r belongs to common human-readable text
// (ASCII printable/whitespace, CJK/Han/Hiragana/Katakana/Hangul and CJK/fullwidth
// punctuation, or major alphabetic scripts) while rejecting unassigned code
// points, surrogates, private-use areas, rare/archaic blocks, and random
// non-ASCII symbols produced by binary data or byte-swapped UTF-16.
func isCommonUTF16TextRune(r rune) bool {
	if r == '\n' || r == '\r' || r == '\t' {
		return true
	}
	if r >= 0x20 && r <= 0x7E {
		return true
	}
	if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
		return false
	}
	if (r >= 0xD800 && r <= 0xF8FF) || (r >= 0xFFF0 && r <= 0xFFFF) {
		return false
	}
	if (r >= 0x4E00 && r <= 0x9FFF) ||
		(r >= 0x3000 && r <= 0x30FF) ||
		(r >= 0xAC00 && r <= 0xD7A3) ||
		(r >= 0xFF01 && r <= 0xFF60) ||
		(r >= 0xFFE0 && r <= 0xFFE6) {
		return true
	}
	if unicode.In(r,
		unicode.Latin,
		unicode.Arabic,
		unicode.Cyrillic,
		unicode.Hebrew,
		unicode.Greek,
		unicode.Devanagari,
		unicode.Thai,
		unicode.Bengali,
		unicode.Armenian,
		unicode.Georgian,
	) {
		return true
	}
	if (r >= 0x2010 && r <= 0x2027) || (r >= 0x2030 && r <= 0x205E) {
		return true
	}
	return false
}

func hasReadableText(sample []byte) bool {
	for i := 0; i < len(sample); {
		b := sample[i]
		if b == 0 {
			i++
			continue
		}
		if b < 0x80 {
			if b > 0x20 && b < 0x7F {
				return true
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(sample[i:])
		if r != utf8.RuneError && unicode.IsPrint(r) && !unicode.IsSpace(r) {
			return true
		}
		i += size
	}
	return false
}

func detectBOMlessUTF16(data []byte) (binary.ByteOrder, bool) {
	if len(data) < 4 {
		return nil, false
	}
	rawLimit := len(data)
	truncated := false
	if rawLimit > 1024 {
		rawLimit = 1024
		truncated = true
	}
	utf8Sample := trimIncompleteTrailingUTF8(data[:rawLimit], truncated)
	if len(utf8Sample) > 0 {
		nullCount, controlCount, invalidUTF8 := analyzeUTF8Sample(utf8Sample)
		// Readable UTF-8 (including short clean UTF-8 with smuggled NULs up to 35%)
		// must not be misinterpreted as UTF-16. Note: pure ASCII UTF-16 has ~50%
		// NUL bytes, and non-ASCII UTF-16 has control or invalid UTF-8 bytes.
		if (nullCount+controlCount+invalidUTF8)*10 <= len(utf8Sample) {
			return nil, false
		}
		if controlCount == 0 && invalidUTF8 == 0 && hasReadableText(utf8Sample) && nullCount*100 <= len(utf8Sample)*35 {
			return nil, false
		}
	}

	limit := rawLimit - (rawLimit % 2)
	if limit < 4 {
		return nil, false
	}

	pairs := limit / 2
	evenNulls, oddNulls := 0, 0
	var evenFreq, oddFreq [256]int
	for i := 0; i < limit; i += 2 {
		e, o := data[i], data[i+1]
		evenFreq[e]++
		oddFreq[o]++
		if e == 0 {
			evenNulls++
		}
		if o == 0 {
			oddNulls++
		}
	}

	evalUTF16 := func(order binary.ByteOrder) (printablePct, textPct, commonPct int, ok bool) {
		u16 := make([]uint16, pairs)
		for i := 0; i < pairs; i++ {
			u16[i] = order.Uint16(data[i*2 : i*2+2])
			if u16[i] == 0 {
				return 0, 0, 0, false
			}
		}
		runes := utf16.Decode(u16)
		if len(runes) == 0 {
			return 0, 0, 0, false
		}
		printable, textRunes, commonRunes := 0, 0, 0
		for _, r := range runes {
			if r == unicode.ReplacementChar {
				continue
			}
			if unicode.IsPrint(r) || r == '\n' || r == '\r' || r == '\t' {
				printable++
				if isUTF16TextRune(r) {
					textRunes++
				}
				if isCommonUTF16TextRune(r) {
					commonRunes++
				}
			}
		}
		printablePct = printable * 100 / len(runes)
		textPct = textRunes * 100 / len(runes)
		commonPct = commonRunes * 100 / len(runes)
		return printablePct, textPct, commonPct, printablePct >= 85
	}

	// Path 1: Classic ASCII/mixed UTF-16 where the high-byte lane has >= 20% NULs.
	if oddNulls >= pairs/5 && oddNulls > evenNulls*2 {
		if _, _, _, ok := evalUTF16(binary.LittleEndian); ok {
			return binary.LittleEndian, true
		}
	}
	if evenNulls >= pairs/5 && evenNulls > oddNulls*2 {
		if _, _, _, ok := evalUTF16(binary.BigEndian); ok {
			return binary.BigEndian, true
		}
	}

	// Paths 2 & 3: Non-Latin BOM-less UTF-16 where NUL bytes are scarce.
	// Only consider even-sized inputs without binary signatures that already
	// failed the UTF-8 readability check above.
	if len(data)%2 != 0 || pairs < 6 || hasBinarySignature(data) {
		return nil, false
	}

	evenTop2, evenTop3 := top2And3Sum(&evenFreq)
	oddTop2, oddTop3 := top2And3Sum(&oddFreq)

	type candidate struct {
		order        binary.ByteOrder
		ok           bool
		margin       int
		highNulls    int
		printablePct int
		textPct      int
		commonPct    int
	}

	// Path 2: Narrow-page non-Latin BMP scripts (e.g. Arabic 0x06, Cyrillic 0x04,
	// Hebrew 0x05, Greek 0x03) whose high-byte lane concentrates in 1-3 pages.
	scoreOrder := func(order binary.ByteOrder, highTop2, highTop3, lowTop2, highNulls int) candidate {
		if highTop2*100 < pairs*65 || highTop3*100 < pairs*75 || highTop2 < lowTop2 {
			return candidate{order: order}
		}
		printablePct, textPct, commonPct, ok := evalUTF16(order)
		if !ok || printablePct < 90 || textPct < 80 {
			return candidate{order: order}
		}
		return candidate{
			order:        order,
			ok:           true,
			margin:       highTop2 - lowTop2,
			highNulls:    highNulls,
			printablePct: printablePct,
			textPct:      textPct,
			commonPct:    commonPct,
		}
	}

	le := scoreOrder(binary.LittleEndian, oddTop2, oddTop3, evenTop2, oddNulls)
	be := scoreOrder(binary.BigEndian, evenTop2, evenTop3, oddTop2, evenNulls)

	if le.ok && !be.ok {
		return binary.LittleEndian, true
	}
	if be.ok && !le.ok {
		return binary.BigEndian, true
	}
	if le.ok && be.ok {
		if le.margin != be.margin {
			if le.margin > be.margin {
				return binary.LittleEndian, true
			}
			return binary.BigEndian, true
		}
		if le.highNulls != be.highNulls {
			if le.highNulls > be.highNulls {
				return binary.LittleEndian, true
			}
			return binary.BigEndian, true
		}
		if le.textPct != be.textPct {
			if le.textPct > be.textPct {
				return binary.LittleEndian, true
			}
			return binary.BigEndian, true
		}
	}

	// Path 3: Broad-page BOM-less UTF-16 (e.g. CJK/Han spanning 0x4E-0x9F or
	// Hangul 0xAC-0xD7) evaluated directly by decoded readability, preferring
	// the byte order with higher common-text and printable ratios.
	scoreBroad := func(order binary.ByteOrder, highNulls int) candidate {
		printablePct, textPct, commonPct, ok := evalUTF16(order)
		if !ok || printablePct < 95 || textPct < 90 || commonPct < 90 {
			return candidate{order: order}
		}
		return candidate{
			order:        order,
			ok:           true,
			highNulls:    highNulls,
			printablePct: printablePct,
			textPct:      textPct,
			commonPct:    commonPct,
		}
	}

	leBroad := scoreBroad(binary.LittleEndian, oddNulls)
	beBroad := scoreBroad(binary.BigEndian, evenNulls)

	if leBroad.ok && !beBroad.ok {
		return binary.LittleEndian, true
	}
	if beBroad.ok && !leBroad.ok {
		return binary.BigEndian, true
	}
	if leBroad.ok && beBroad.ok {
		if leBroad.commonPct != beBroad.commonPct {
			if leBroad.commonPct > beBroad.commonPct {
				return binary.LittleEndian, true
			}
			return binary.BigEndian, true
		}
		if leBroad.printablePct != beBroad.printablePct {
			if leBroad.printablePct > beBroad.printablePct {
				return binary.LittleEndian, true
			}
			return binary.BigEndian, true
		}
		if leBroad.highNulls != beBroad.highNulls {
			if leBroad.highNulls > beBroad.highNulls {
				return binary.LittleEndian, true
			}
			return binary.BigEndian, true
		}
		if leBroad.textPct != beBroad.textPct {
			if leBroad.textPct > beBroad.textPct {
				return binary.LittleEndian, true
			}
			return binary.BigEndian, true
		}
	}
	return nil, false
}

func isBinaryBytes(data []byte) bool {
	limit := len(data)
	truncated := false
	if limit > 4096 {
		limit = 4096
		truncated = true
	}
	if limit == 0 {
		return false
	}
	sample := data[:limit]
	if hasBinarySignature(sample) {
		return true
	}

	sample = trimIncompleteTrailingUTF8(sample, truncated)
	if len(sample) == 0 {
		return false
	}

	nullCount, controlCount, invalidUTF8 := analyzeUTF8Sample(sample)
	if nullCount == 0 {
		return false
	}

	// When there is no binary signature and every non-NUL byte is clean readable
	// UTF-8 text, allow up to 35% NUL bytes as long as actual readable text is
	// present so short files padded with several NULs still get scanned.
	if controlCount == 0 && invalidUTF8 == 0 {
		return !hasReadableText(sample) || nullCount*100 > len(sample)*35
	}

	// Reject if non-NUL binary indicators (control chars + invalid UTF-8) exceed 5%
	// or if total invalid/control/NUL bytes exceed 10% of the sample.
	if (controlCount+invalidUTF8)*20 > len(sample) {
		return true
	}
	bad := nullCount + controlCount + invalidUTF8
	return bad*10 > len(sample)
}
