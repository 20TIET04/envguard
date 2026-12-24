package scanner

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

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

type fileEntry struct {
	fullPath string
	relPath  string
}

func ScanDir(root string) ([]Finding, error) {
	rules := DefaultRules()
	matcher := LoadIgnoreMatcher(root)
	var findings []Finding

	findings = append(findings, CheckConfigHygiene(root)...)

	var entries []fileEntry
	var relPaths []string

	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if d.IsDir() {
			if ignoredDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}

		info, err := d.Info()
		if err != nil || info.Size() == 0 || info.Size() > maxFileSizeBytes {
			return nil
		}

		relPath, err := filepath.Rel(root, path)
		if err != nil {
			relPath = path
		}

		entries = append(entries, fileEntry{fullPath: path, relPath: relPath})
		relPaths = append(relPaths, relPath)
		return nil
	})
	if err != nil {
		return findings, err
	}

	ignored := map[string]bool{}
	if gitutil.IsGitRepo(root) {
		ignored = gitutil.IgnoredFiles(root, relPaths)
	}

	for _, e := range entries {
		if ignored[filepath.ToSlash(e.relPath)] || matcher.Match(e.relPath) {
			continue
		}
		if isBinaryFile(e.fullPath) {
			continue
		}

		if IsDockerComposeFile(e.relPath) {
			findings = append(findings, CheckDockerComposeFile(e.fullPath, e.relPath)...)
		}

		fileFindings, err := scanFile(e.fullPath, e.relPath, rules)
		if err != nil {
			continue
		}
		findings = append(findings, fileFindings...)
	}

	return findings, nil
}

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

	for _, relPath := range files {
		if matcher.Match(relPath) {
			continue
		}

		if IsSensitiveEnvFile(relPath) {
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
		if err != nil || len(content) == 0 || len(content) > maxFileSizeBytes {
			continue
		}
		if isBinaryBytes(content) {
			continue
		}

		if IsDockerComposeFile(relPath) {
			findings = append(findings, CheckDockerComposeReader(bytes.NewReader(content), relPath)...)
		}

		fileFindings, err := scanReader(bytes.NewReader(content), relPath, rules)
		if err != nil {
			continue
		}
		findings = append(findings, fileFindings...)
	}

	return findings, nil
}

func scanFile(fullPath, displayPath string, rules []Rule) ([]Finding, error) {
	f, err := os.Open(fullPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return scanReader(f, displayPath, rules)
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

		if strings.Contains(line, "envguard:ignore") {
			continue
		}

		matchedByRule := false
		for _, rule := range rules {
			if match := rule.Pattern.FindString(line); match != "" {
				if rule.ID == "OPENAI-API-KEY" && strings.HasPrefix(match, "sk-ant-") {
					continue
				}
				findings = append(findings, Finding{
					File:        displayPath,
					Line:        lineNum,
					RuleID:      rule.ID,
					Description: rule.Description,
					Match:       Redact(match),
					Severity:    rule.Severity,
					FixHint:     "Move this secret to an ignored .env file or secret manager and rotate the key.",
				})
				matchedByRule = true
			}
		}

		if !matchedByRule {
			if secret, ok := DetectHighEntropySecret(line); ok {
				findings = append(findings, Finding{
					File:        displayPath,
					Line:        lineNum,
					RuleID:      "HIGH-ENTROPY-SECRET",
					Description: "Potential hardcoded secret detected via high entropy",
					Match:       Redact(secret),
					Severity:    SeverityHigh,
					FixHint:     "Verify if this is a real secret; if safe, append '// envguard:ignore' to the line.",
				})
			}
		}
	}

	return findings, sc.Err()
}

func isBinaryFile(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return true
	}
	defer f.Close()

	chunk := make([]byte, 512)
	n, err := f.Read(chunk)
	if err != nil && n == 0 {
		return true
	}
	return isBinaryBytes(chunk[:n])
}

func isBinaryBytes(data []byte) bool {
	limit := len(data)
	if limit > 512 {
		limit = 512
	}
	return bytes.IndexByte(data[:limit], 0) != -1
}
