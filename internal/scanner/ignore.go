package scanner

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/20TIET04/envguard/internal/gitutil"
)

const (
	// maxIgnoreLineBytes bounds a single .envguardignore line to the same 5 MiB
	// limit enforced for the entire file, preventing bufio.Scanner's default 64 KiB
	// token cap from silently truncating subsequent ignore rules.
	maxIgnoreLineBytes = maxFileSizeBytes
	// maxIgnorePatterns bounds the number of active patterns loaded from
	// .envguardignore to prevent CPU/memory DoS during O(files * patterns) matching.
	maxIgnorePatterns = 10_000
)

type IgnoreMatcher struct {
	patterns   []string
	pathPrefix string
}

func (m *IgnoreMatcher) withPathPrefix(prefix string) *IgnoreMatcher {
	if m == nil {
		return &IgnoreMatcher{}
	}
	clean := strings.Trim(strings.TrimPrefix(filepath.ToSlash(prefix), "./"), "/")
	if clean == "" || clean == "." {
		return m
	}
	return &IgnoreMatcher{
		patterns:   m.patterns,
		pathPrefix: clean,
	}
}

func loadIgnoreDataWithWarn(data []byte, readErr error, ignorePath string, sink *warnSink) (*IgnoreMatcher, error) {
	if readErr != nil {
		if os.IsNotExist(readErr) || errors.Is(readErr, errSymlinkFile) {
			return &IgnoreMatcher{}, nil
		}
		if errors.Is(readErr, errFileTooLarge) {
			sink.warnf("ignoring %s (exceeds %d byte limit)", ignorePath, maxFileSizeBytes)
			return &IgnoreMatcher{}, nil
		}
		return nil, fmt.Errorf("failed to load %s: %w", ignorePath, readErr)
	}
	return LoadIgnoreMatcherFromReader(bytes.NewReader(data))
}

func LoadIgnoreMatcher(root string) (*IgnoreMatcher, error) {
	return loadIgnoreMatcherWithWarn(root, newWarnSink(nil))
}

func loadIgnoreMatcherWithWarn(root string, sink *warnSink) (*IgnoreMatcher, error) {
	ignorePath := filepath.Join(root, ".envguardignore")
	data, err := readRegularFileLimited(ignorePath, maxFileSizeBytes)
	return loadIgnoreDataWithWarn(data, err, ignorePath, sink)
}

func LoadIgnoreMatcherInRoot(rootFS *os.Root, displayRoot string) (*IgnoreMatcher, error) {
	return loadIgnoreMatcherInRootWithWarn(rootFS, displayRoot, newWarnSink(nil))
}

func loadIgnoreMatcherInRootWithWarn(rootFS *os.Root, displayRoot string, sink *warnSink) (*IgnoreMatcher, error) {
	ignorePath := filepath.Join(displayRoot, ".envguardignore")
	data, err := readRegularFileLimitedInRoot(rootFS, ".envguardignore", maxFileSizeBytes)
	return loadIgnoreDataWithWarn(data, err, ignorePath, sink)
}

func computeRepoSubPrefix(repoRoot, cleanRoot string) string {
	if repoRoot == "" || SameDirectory(repoRoot, cleanRoot) {
		return ""
	}
	absClean, err := filepath.Abs(cleanRoot)
	if err != nil {
		return ""
	}
	absRepo, err := filepath.Abs(repoRoot)
	if err != nil {
		return ""
	}
	if rel, rErr := filepath.Rel(absRepo, absClean); rErr == nil && rel != "." && rel != "" && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return filepath.ToSlash(rel)
	}
	realRepo, rErr1 := filepath.EvalSymlinks(absRepo)
	realClean, rErr2 := filepath.EvalSymlinks(absClean)
	if rErr1 == nil && rErr2 == nil {
		if rel, rErr := filepath.Rel(realRepo, realClean); rErr == nil && rel != "." && rel != "" && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return filepath.ToSlash(rel)
		}
	}
	return ""
}

func loadDirIgnoreMatcher(cleanRoot string, rootFS *os.Root, isRepo bool, repoRoot string, sink *warnSink) (*IgnoreMatcher, error) {
	if !isRepo || repoRoot == "" || SameDirectory(repoRoot, cleanRoot) {
		return loadIgnoreMatcherInRootWithWarn(rootFS, cleanRoot, sink)
	}
	repoFS, err := os.OpenRoot(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("failed to open repository root %s for .envguardignore: %w", repoRoot, err)
	}
	defer repoFS.Close()
	m, mErr := loadIgnoreMatcherInRootWithWarn(repoFS, repoRoot, sink)
	if mErr != nil {
		return nil, mErr
	}
	return m.withPathPrefix(computeRepoSubPrefix(repoRoot, cleanRoot)), nil
}

func LoadStagedIgnoreMatcher(repoRoot string) (*IgnoreMatcher, error) {
	data, exists, err := gitutil.IndexFileContent(repoRoot, ".envguardignore")
	if err != nil {
		return nil, err
	}
	if !exists {
		return &IgnoreMatcher{}, nil
	}
	return LoadIgnoreMatcherFromReader(bytes.NewReader(data))
}

func LoadIgnoreMatcherFromReader(r io.Reader) (*IgnoreMatcher, error) {
	m := &IgnoreMatcher{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), maxIgnoreLineBytes)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(m.patterns) >= maxIgnorePatterns {
			return nil, fmt.Errorf(".envguardignore pattern count exceeds limit (%d)", maxIgnorePatterns)
		}
		line = strings.TrimPrefix(filepath.ToSlash(line), "./")
		m.patterns = append(m.patterns, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("failed to parse .envguardignore: %w", err)
	}
	return m, nil
}

func hasGlobMeta(p string) bool {
	return strings.ContainsAny(p, "*?[")
}

// Match reports whether relPath is ignored.
// Sensitive .env files are protected from broad wildcard/directory patterns and
// are only ignored if matched by an explicit literal filename or path.
func (m *IgnoreMatcher) Match(relPath string) bool {
	if m == nil || len(m.patterns) == 0 {
		return false
	}
	rel := strings.TrimPrefix(filepath.ToSlash(relPath), "./")
	if m.pathPrefix != "" {
		rel = m.pathPrefix + "/" + rel
	}
	base := path.Base(rel)

	if IsSensitiveEnvFile(rel) {
		for _, p := range m.patterns {
			if strings.HasSuffix(p, "/") || hasGlobMeta(p) {
				continue
			}
			if rel == p || (!strings.Contains(p, "/") && base == p) {
				return true
			}
		}
		return false
	}

	segments := strings.Split(rel, "/")
	for _, p := range m.patterns {
		if strings.HasSuffix(p, "/") {
			dir := strings.TrimSuffix(p, "/")
			if rel == dir || strings.HasPrefix(rel, dir+"/") {
				return true
			}
			continue
		}

		if rel == p || strings.HasPrefix(rel, p+"/") {
			return true
		}

		if ok, _ := path.Match(p, rel); ok {
			return true
		}

		if !strings.Contains(p, "/") {
			if ok, _ := path.Match(p, base); ok {
				return true
			}
			for _, seg := range segments {
				if ok, _ := path.Match(p, seg); ok {
					return true
				}
			}
		}
	}
	return false
}
