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
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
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

const (
	maxFileSizeBytes      = 5 << 20
	defaultMaxScanWorkers = 8
	maxScanWorkers        = 32
)

// WarningWriter is the legacy fallback writer used when ScanOptions.WarnWriter
// or HistoryOptions.WarnWriter is nil (defaults to os.Stderr). New callers
// should set ScanOptions.WarnWriter or HistoryOptions.WarnWriter directly so
// concurrent scans never share mutable global state.
var WarningWriter io.Writer = os.Stderr

var legacyWarningMu sync.Mutex

// warnSink serializes per-line warning writes so parallel workers never
// interleave output or race on an underlying io.Writer.
type warnSink struct {
	mu *sync.Mutex
	w  io.Writer
}

func newWarnSink(w io.Writer) *warnSink {
	if w != nil {
		return &warnSink{mu: &sync.Mutex{}, w: w}
	}
	legacyWarningMu.Lock()
	fallback := WarningWriter
	legacyWarningMu.Unlock()
	if fallback == nil {
		return &warnSink{}
	}
	return &warnSink{mu: &legacyWarningMu, w: fallback}
}

func (s *warnSink) warnf(format string, args ...any) {
	if s == nil || s.w == nil {
		return
	}
	msg := "warning: " + sanitize.TerminalText(fmt.Sprintf(format, args...)) + "\n"
	s.mu.Lock()
	_, _ = io.WriteString(s.w, msg)
	s.mu.Unlock()
}

var (
	ignoreDirectivePattern = regexp.MustCompile(`(?i)^envguard:ignore(?::([A-Za-z0-9_,-]+))?(?:\s+.*)?$`)
	yamlBlockScalarPattern = regexp.MustCompile(`(?::|^(?:-\s+)*-)\s*(?:(?:![^\s]+|&[^\s]+)\s+)*[|>](?:[+-]\d*|\d+[+-]?)?\s*$`)
)

type ScanOptions struct {
	NoIgnore bool
	// WarnWriter receives non-fatal scan warnings. When nil, falls back to
	// the deprecated package-level WarningWriter (default os.Stderr).
	WarnWriter io.Writer
	// Workers controls bounded scanning concurrency:
	//   0 = auto default min(runtime.GOMAXPROCS(0), 8)
	//   1 = serial execution
	//  >0 = bounded worker count (clamped to maxScanWorkers = 32)
	//  <0 = invalid (returns an error)
	Workers int
}

func resolveWorkerCount(requested int) (int, error) {
	if requested < 0 {
		return 0, fmt.Errorf("invalid workers count %d: must be >= 0", requested)
	}
	if requested == 0 {
		n := runtime.GOMAXPROCS(0)
		if n < 1 {
			n = 1
		}
		if n > defaultMaxScanWorkers {
			n = defaultMaxScanWorkers
		}
		return n, nil
	}
	if requested > maxScanWorkers {
		return maxScanWorkers, nil
	}
	return requested, nil
}

// sortFindings applies a strict deterministic total order across all Finding
// fields so parallel and serial scans emit identical stdout, JSON, SARIF,
// partialFingerprints, and baseline results.
func sortFindings(findings []Finding) {
	if len(findings) <= 1 {
		return
	}
	sort.Slice(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		aFile, bFile := filepath.ToSlash(a.File), filepath.ToSlash(b.File)
		if aFile != bFile {
			return aFile < bFile
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		aRank, bRank := SeverityRank(a.Severity), SeverityRank(b.Severity)
		if aRank != bRank {
			return aRank > bRank
		}
		if a.Severity != b.Severity {
			return a.Severity < b.Severity
		}
		if a.Commit != b.Commit {
			return a.Commit < b.Commit
		}
		if a.Match != b.Match {
			return a.Match < b.Match
		}
		if a.secretHash != b.secretHash {
			return a.secretHash < b.secretHash
		}
		if a.Description != b.Description {
			return a.Description < b.Description
		}
		return a.FixHint < b.FixHint
	})
}

type fileEntry struct {
	relPath  string
	relSlash string
	size     int64
}

var (
	errSymlinkFile    = errors.New("symlink file")
	errNotRegularFile = errors.New("not a regular file")
	errFileTooLarge   = errors.New("file exceeds maximum size limit")
)

func readRegularFileLimited(path string, maxBytes int64) ([]byte, error) {
	if err := rejectSymlinkAncestors(path); err != nil {
		return nil, err
	}
	cleanPath := filepath.Clean(path)
	parentDir := filepath.Dir(cleanPath)
	parentRoot, err := os.OpenRoot(parentDir)
	if err != nil {
		return nil, err
	}
	defer parentRoot.Close()
	return readRegularFileLimitedInRoot(parentRoot, filepath.Base(cleanPath), maxBytes)
}

func readFileSample(path string, maxLen int) ([]byte, error) {
	if err := rejectSymlinkAncestors(path); err != nil {
		return nil, err
	}
	cleanPath := filepath.Clean(path)
	parentDir := filepath.Dir(cleanPath)
	parentRoot, err := os.OpenRoot(parentDir)
	if err != nil {
		return nil, err
	}
	defer parentRoot.Close()
	return readFileSampleInRoot(parentRoot, filepath.Base(cleanPath), maxLen)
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
		File:        filepath.ToSlash(relPath),
		Line:        0,
		RuleID:      "SCAN-FILE-TOO-LARGE",
		Description: fmt.Sprintf("Text file exceeds %d byte scan limit and was not scanned", maxFileSizeBytes),
		Match:       fmt.Sprintf("%d bytes", size),
		Severity:    SeverityHigh,
		FixHint:     "Review this large text file for secrets, split it, or add it explicitly to .envguardignore if safe.",
	}
}

func scanFileContentWithRules(content []byte, relPath string, rules []Rule, opts ScanOptions, checkEnvFlags bool) ([]Finding, error) {
	findings, _, _, err := scanFileContentInternal(content, relPath, rules, opts, checkEnvFlags, newWarnSink(opts.WarnWriter), false)
	return findings, err
}

func scanFileContentInternal(
	content []byte,
	relPath string,
	rules []Rule,
	opts ScanOptions,
	checkEnvFlags bool,
	sink *warnSink,
	wantEnvKeys bool,
) ([]Finding, map[string]bool, bool, error) {
	relPath = filepath.ToSlash(relPath)
	text, skip := prepareTextContentForPathWithWarn(content, relPath, sink)
	if skip {
		return nil, nil, false, nil
	}

	var findings []Finding
	var scanErrs []error
	var envKeys map[string]bool
	var envKeysOK bool

	if wantEnvKeys {
		parsedKeys, keyErr := parseEnvKeysFromText(text)
		if keyErr != nil {
			scanErrs = append(scanErrs, fmt.Errorf("failed to parse %s for env drift check: %w", relPath, keyErr))
		} else {
			envKeys = parsedKeys
			envKeysOK = true
		}
	}

	if checkEnvFlags && IsSensitiveEnvFile(relPath) {
		envFindings, envErr := checkUnsafeEnvFlagsReaderWithOptions(bytes.NewReader(text), relPath, opts)
		findings = append(findings, envFindings...)
		if envErr != nil {
			scanErrs = append(scanErrs, envErr)
		}
	}
	if IsDockerComposeFile(relPath) {
		dcFindings, dcErr := checkDockerComposeReaderWithSink(bytes.NewReader(text), relPath, opts, sink)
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
				envFindings, envErr := checkUnsafeEnvFlagsReaderWithOptions(bytes.NewReader(textNoNUL), relPath, opts)
				for _, f := range envFindings {
					k := findingKey{ruleID: f.RuleID, line: f.Line, match: f.Match}
					if !seen[k] {
						seen[k] = true
						findings = append(findings, f)
					}
				}
				if envErr != nil {
					scanErrs = append(scanErrs, envErr)
				}
			}
			if IsDockerComposeFile(relPath) {
				dcFindings, dcErr := checkDockerComposeReaderWithSink(bytes.NewReader(textNoNUL), relPath, opts, sink)
				for _, f := range dcFindings {
					k := findingKey{ruleID: f.RuleID, line: f.Line, match: f.Match}
					if !seen[k] {
						seen[k] = true
						findings = append(findings, f)
					}
				}
				if dcErr != nil {
					scanErrs = append(scanErrs, dcErr)
				}
			}
			fileFindingsNoNUL, fErr2 := scanReaderWithOptions(bytes.NewReader(textNoNUL), relPath, rules, opts)
			for _, f := range fileFindingsNoNUL {
				k := findingKey{ruleID: f.RuleID, line: f.Line, match: f.Match}
				if !seen[k] {
					seen[k] = true
					findings = append(findings, f)
				}
			}
			if fErr2 != nil {
				scanErrs = append(scanErrs, fErr2)
			}
		}
	}

	return findings, envKeys, envKeysOK, errors.Join(scanErrs...)
}

func ScanDir(root string) ([]Finding, error) {
	return ScanDirWithOptions(root, ScanOptions{})
}

type envKeyScanResult struct {
	keys   map[string]bool
	skip   bool
	failed bool
}

type dirDriftPair struct {
	envRel      string
	relDir      string
	exampleFile string
	exampleRel  string
}

type dirScanJob struct {
	entry         fileEntry
	checkEnvFlags bool
	wantEnvKeys   bool
}

func ScanDirWithOptions(root string, opts ScanOptions) ([]Finding, error) {
	workers, err := resolveWorkerCount(opts.Workers)
	if err != nil {
		return nil, err
	}
	sink := newWarnSink(opts.WarnWriter)

	rootInfo, err := rejectSymlinkTarget(root, false)
	if err != nil {
		return nil, err
	}
	cleanRoot := filepath.Clean(root)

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
			sink.warnf("skipping %s (%d bytes exceeds %d byte limit)", displayName, rootInfo.Size(), maxFileSizeBytes)
			return []Finding{oversizedFileFinding(displayName, rootInfo.Size())}, nil
		}

		content, readErr := readRegularFileLimited(cleanRoot, maxFileSizeBytes)
		if readErr != nil {
			if errors.Is(readErr, errFileTooLarge) {
				sink.warnf("skipping %s (exceeds %d byte limit)", displayName, maxFileSizeBytes)
				return []Finding{oversizedFileFinding(displayName, rootInfo.Size())}, nil
			}
			return nil, fmt.Errorf("failed to read %s: %w", displayName, readErr)
		}

		findings, _, _, scanErr := scanFileContentInternal(content, displayName, rules, opts, IsSensitiveEnvFile(displayName), sink, false)
		sortFindings(findings)
		return findings, scanErr
	}

	dotGitInsp, err := discoverDotGit(cleanRoot)
	if err != nil {
		return nil, err
	}

	rootFS, err := os.OpenRoot(cleanRoot)
	if err != nil {
		return nil, fmt.Errorf("failed to open scan root %s: %w", root, err)
	}
	defer rootFS.Close()

	isRepo, repoRoot, repoErr := resolveVerifiedGitRepo(cleanRoot, dotGitInsp)
	if repoErr != nil {
		return nil, repoErr
	}

	var findings []Finding
	var scanErrs []error

	matcher := &IgnoreMatcher{}
	if !opts.NoIgnore {
		var mErr error
		matcher, mErr = loadDirIgnoreMatcher(cleanRoot, rootFS, isRepo, repoRoot, sink)
		if mErr != nil {
			scanErrs = append(scanErrs, mErr)
			matcher = &IgnoreMatcher{}
		}
	}

	// Single WalkDir traversal collecting both regular scannable entries and
	// sensitive env files (including 0-byte .env files for hygiene checks).
	var entries []fileEntry
	var envRelPaths []string
	var gitCheckPaths []string
	seenGitCheck := make(map[string]bool)
	var skippedTrackedDirs []string

	walkErr := filepath.WalkDir(cleanRoot, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		// Never follow symlinks (files or directories) so the scanner cannot
		// read outside the repository or bypass maxFileSizeBytes.
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}

		if d.IsDir() {
			if p != cleanRoot {
				relDir, relErr := filepath.Rel(cleanRoot, p)
				if relErr != nil {
					return relErr
				}
				if shouldSkipWalkDir(d.Name(), isRepo) {
					if isRepo && isTrackedFallbackDir(d.Name()) {
						hasGit, gErr := hasNestedGitInRoot(rootFS, relDir)
						if gErr != nil {
							return gErr
						}
						if !hasGit {
							skippedTrackedDirs = append(skippedTrackedDirs, filepath.ToSlash(relDir))
						}
					}
					return filepath.SkipDir
				}
				hasGit, gErr := hasNestedGitInRoot(rootFS, relDir)
				if gErr != nil {
					return gErr
				}
				if hasGit {
					return filepath.SkipDir
				}
			}
			return nil
		}

		if !d.Type().IsRegular() {
			return nil
		}

		relPath, err := filepath.Rel(cleanRoot, p)
		if err != nil {
			relPath = p
		}
		relSlash := filepath.ToSlash(relPath)

		if IsSensitiveEnvFile(relPath) && !matcher.Match(relPath) {
			envRelPaths = append(envRelPaths, relSlash)
			if isRepo && !seenGitCheck[relSlash] {
				seenGitCheck[relSlash] = true
				gitCheckPaths = append(gitCheckPaths, relSlash)
			}
		}

		info, err := d.Info()
		if err != nil {
			return fmt.Errorf("failed to stat %s: %w", p, err)
		}
		if info.Size() == 0 {
			return nil
		}

		entries = append(entries, fileEntry{
			relPath:  relPath,
			relSlash: relSlash,
			size:     info.Size(),
		})
		if isRepo && !seenGitCheck[relSlash] {
			seenGitCheck[relSlash] = true
			gitCheckPaths = append(gitCheckPaths, relSlash)
		}
		return nil
	})
	if walkErr != nil {
		scanErrs = append(scanErrs, walkErr)
	}
	if isRepo && len(skippedTrackedDirs) > 0 {
		trackedFiles, tErrs := collectTrackedFilesInSkippedDirs(cleanRoot, rootFS, skippedTrackedDirs)
		scanErrs = append(scanErrs, tErrs...)
		for _, tf := range trackedFiles {
			if IsSensitiveEnvFile(tf.relPath) && !matcher.Match(tf.relPath) {
				envRelPaths = append(envRelPaths, tf.relSlash)
				if !seenGitCheck[tf.relSlash] {
					seenGitCheck[tf.relSlash] = true
					gitCheckPaths = append(gitCheckPaths, tf.relSlash)
				}
			}
			if tf.size == 0 {
				continue
			}
			entries = append(entries, fileEntry(tf))
			if !seenGitCheck[tf.relSlash] {
				seenGitCheck[tf.relSlash] = true
				gitCheckPaths = append(gitCheckPaths, tf.relSlash)
			}
		}
	}

	sort.Strings(envRelPaths)

	ignored := map[string]bool{}
	trackedMap := map[string]bool{}
	ignoredNoIndexMap := map[string]bool{}
	ignoredNoIndexKnown := false
	var giCache *gitignoreCache

	if isRepo {
		disableExcludesFile := opts.NoIgnore || (dotGitInsp != nil && dotGitInsp.hasLocalExcludesFile)
		if len(gitCheckPaths) > 0 {
			var ignErr error
			if disableExcludesFile {
				ignored, ignErr = gitutil.IgnoredFilesWithoutExcludesFile(cleanRoot, gitCheckPaths)
			} else {
				ignored, ignErr = gitutil.IgnoredFiles(cleanRoot, gitCheckPaths)
			}
			if ignErr != nil {
				scanErrs = append(scanErrs, ignErr)
			}
		}
		var unignoredEnvs []string
		for _, rel := range envRelPaths {
			if !ignored[rel] {
				unignoredEnvs = append(unignoredEnvs, rel)
			}
		}
		if len(unignoredEnvs) > 0 {
			if tm, tErr := gitutil.TrackedFiles(cleanRoot, unignoredEnvs); tErr != nil {
				scanErrs = append(scanErrs, tErr)
			} else {
				trackedMap = tm
			}
			var nm map[string]bool
			var nErr error
			if disableExcludesFile {
				nm, nErr = gitutil.IgnoredFilesNoIndexWithoutExcludesFile(cleanRoot, unignoredEnvs)
			} else {
				nm, nErr = ignoredFilesNoIndex(cleanRoot, unignoredEnvs)
			}
			if nErr != nil {
				scanErrs = append(scanErrs, nErr)
			} else {
				ignoredNoIndexMap = nm
				ignoredNoIndexKnown = true
			}
		}
	} else {
		giCache = newGitignoreCache(rootFS, cleanRoot)
	}

	// Evaluate .env gitignore status, emit HYGIENE-ENV-NOT-IGNORED, record
	// explicit checkEnvFlags ownership, and discover .env/.env.example drift pairs.
	checkEnvFlagsFor := make(map[string]bool, len(envRelPaths))
	driftNeeded := make(map[string]bool)
	var driftPairs []dirDriftPair

	for _, rel := range envRelPaths {
		ok, lstatErr := isRegularNonSymlinkInRoot(rootFS, rel)
		if lstatErr != nil {
			if !os.IsNotExist(lstatErr) {
				scanErrs = append(scanErrs, fmt.Errorf("failed to stat %s: %w", rel, lstatErr))
			}
			continue
		}
		if !ok {
			continue
		}

		var envIgnored bool
		if isRepo {
			envIgnored = ignored[rel]
		} else {
			envIgnored = giCache.isIgnored(rel)
		}

		if !envIgnored {
			findings = append(findings, buildEnvNotIgnoredFinding(rel, isRepo, trackedMap[rel], ignoredNoIndexKnown, ignoredNoIndexMap[rel]))
			checkEnvFlagsFor[rel] = true
		}

		if strings.ToLower(path.Base(rel)) == ".env" {
			relDir := path.Dir(rel)
			exampleFile, exErr := findEnvExampleInRoot(rootFS, relDir)
			if exErr != nil {
				scanErrs = append(scanErrs, exErr)
			} else if exampleFile != "" {
				exampleRel := exampleFile
				if relDir != "." && relDir != "" {
					exampleRel = path.Join(relDir, exampleFile)
				}
				driftPairs = append(driftPairs, dirDriftPair{
					envRel:      rel,
					relDir:      relDir,
					exampleFile: exampleFile,
					exampleRel:  exampleRel,
				})
				driftNeeded[rel] = true
				driftNeeded[exampleRel] = true
			}
		}
	}

	jobs := make([]dirScanJob, 0, len(entries))
	dispatchedPaths := make(map[string]bool, len(entries))
	for _, e := range entries {
		if ignored[e.relSlash] || matcher.Match(e.relPath) {
			continue
		}
		dispatchedPaths[e.relSlash] = true
		jobs = append(jobs, dirScanJob{
			entry:         e,
			checkEnvFlags: checkEnvFlagsFor[e.relSlash],
			wantEnvKeys:   driftNeeded[e.relSlash],
		})
	}

	var mu sync.Mutex
	envKeyResults := make(map[string]envKeyScanResult, len(driftNeeded))

	processJob := func(j dirScanJob) {
		e := j.entry
		if e.size > maxFileSizeBytes {
			sample, sErr := readFileSampleInRoot(rootFS, e.relPath, 4096)
			if sErr != nil {
				if errors.Is(sErr, errSymlinkFile) || errors.Is(sErr, errNotRegularFile) {
					if j.wantEnvKeys {
						mu.Lock()
						envKeyResults[e.relSlash] = envKeyScanResult{skip: true}
						mu.Unlock()
					}
					return
				}
				mu.Lock()
				scanErrs = append(scanErrs, fmt.Errorf("failed to inspect %s: %w", e.relPath, sErr))
				if j.wantEnvKeys {
					envKeyResults[e.relSlash] = envKeyScanResult{failed: true}
				}
				mu.Unlock()
				return
			}
			if j.wantEnvKeys {
				mu.Lock()
				envKeyResults[e.relSlash] = envKeyScanResult{skip: true}
				mu.Unlock()
			}
			if shouldSkipOversizedBinary(e.relSlash, sample) {
				return
			}
			sink.warnf("skipping %s (%d bytes exceeds %d byte limit)", e.relSlash, e.size, maxFileSizeBytes)
			mu.Lock()
			findings = append(findings, oversizedFileFinding(e.relSlash, e.size))
			mu.Unlock()
			return
		}

		content, readErr := readRegularFileLimitedInRoot(rootFS, e.relPath, maxFileSizeBytes)
		if readErr != nil {
			if errors.Is(readErr, errSymlinkFile) || errors.Is(readErr, errNotRegularFile) {
				if j.wantEnvKeys {
					mu.Lock()
					envKeyResults[e.relSlash] = envKeyScanResult{skip: true}
					mu.Unlock()
				}
				return
			}
			if errors.Is(readErr, errFileTooLarge) {
				sink.warnf("skipping %s (%d bytes exceeds %d byte limit)", e.relSlash, e.size, maxFileSizeBytes)
				mu.Lock()
				findings = append(findings, oversizedFileFinding(e.relSlash, e.size))
				if j.wantEnvKeys {
					envKeyResults[e.relSlash] = envKeyScanResult{skip: true}
				}
				mu.Unlock()
				return
			}
			mu.Lock()
			scanErrs = append(scanErrs, fmt.Errorf("failed to read %s: %w", e.relSlash, readErr))
			if j.wantEnvKeys {
				envKeyResults[e.relSlash] = envKeyScanResult{failed: true}
			}
			mu.Unlock()
			return
		}

		fileFindings, envKeys, envKeysOK, fErr := scanFileContentInternal(content, e.relSlash, rules, opts, j.checkEnvFlags, sink, j.wantEnvKeys)
		if len(fileFindings) > 0 || fErr != nil || j.wantEnvKeys {
			mu.Lock()
			findings = append(findings, fileFindings...)
			if fErr != nil {
				scanErrs = append(scanErrs, fErr)
			}
			if j.wantEnvKeys {
				if envKeysOK {
					envKeyResults[e.relSlash] = envKeyScanResult{keys: envKeys}
				} else if fErr != nil {
					envKeyResults[e.relSlash] = envKeyScanResult{failed: true}
				} else {
					envKeyResults[e.relSlash] = envKeyScanResult{skip: true}
				}
			}
			mu.Unlock()
		}
	}

	if workers == 1 || len(jobs) <= 1 {
		for _, j := range jobs {
			processJob(j)
		}
	} else {
		poolSize := workers
		if len(jobs) < poolSize {
			poolSize = len(jobs)
		}
		jobCh := make(chan dirScanJob)
		var wg sync.WaitGroup
		wg.Add(poolSize)
		for i := 0; i < poolSize; i++ {
			go func() {
				defer wg.Done()
				for j := range jobCh {
					processJob(j)
				}
			}()
		}
		for _, j := range jobs {
			jobCh <- j
		}
		close(jobCh)
		wg.Wait()
	}

	// Evaluate .env vs .env.example drift reusing keys parsed during the single
	// scan pass; only files skipped from scanning (e.g. .gitignore-d .env in a
	// Git repo, 0-byte files, or .envguardignore-d .env.example) are read here.
	loadDriftKeys := func(rel string) (map[string]bool, bool, error) {
		if dispatchedPaths[rel] {
			res := envKeyResults[rel]
			if res.failed || res.skip {
				return nil, false, nil
			}
			return res.keys, true, nil
		}
		keys, err := parseEnvKeysInRoot(rootFS, rel, sink)
		if err != nil {
			if isSkippableEnvDriftErr(err) {
				return nil, false, nil
			}
			return nil, false, fmt.Errorf("failed to parse %s for env drift check: %w", rel, err)
		}
		return keys, true, nil
	}

	for _, dp := range driftPairs {
		envKeys, envOK, envErr := loadDriftKeys(dp.envRel)
		if envErr != nil {
			scanErrs = append(scanErrs, envErr)
			continue
		}
		if !envOK {
			continue
		}
		exampleKeys, exOK, exErr := loadDriftKeys(dp.exampleRel)
		if exErr != nil {
			scanErrs = append(scanErrs, exErr)
			continue
		}
		if !exOK {
			continue
		}
		findings = append(findings, buildEnvDriftFinding(dp.relDir, dp.exampleFile, envKeys, exampleKeys)...)
	}

	sortFindings(findings)
	return findings, errors.Join(scanErrs...)
}

func ScanStaged(dir string) ([]Finding, error) {
	return ScanStagedWithOptions(dir, ScanOptions{})
}

type stagedTarget struct {
	relPath        string
	isSensitiveEnv bool
}

type stagedBlobJob struct {
	content []byte
	targets []stagedTarget
}

func resolveVerifiedGitRepo(cleanRoot string, dotGitInsp *dotGitInspection) (bool, string, error) {
	if err := validateGitConfigForScan(dotGitInsp); err != nil {
		return false, "", err
	}
	isRepo := gitutil.IsGitRepo(cleanRoot)
	if !isRepo {
		if dotGitInsp != nil && (dotGitInsp.atTargetDir || !isPathWithinDir(cleanRoot, dotGitInsp.cleanGitDir)) {
			return false, "", fmt.Errorf("security error: .git entry exists at %s but git does not recognize %s as a work tree (possible core.worktree redirection or tampered .git)", dotGitInsp.parentDir, cleanRoot)
		}
		return false, "", nil
	}

	repoRoot, err := gitutil.RepoRoot(cleanRoot)
	if err != nil {
		return false, "", fmt.Errorf("failed to resolve git repository root for %s: %w", cleanRoot, err)
	}
	if _, err := rejectSymlinkTarget(repoRoot, false); err != nil {
		return false, "", err
	}
	if err := rejectSymlinkDotGit(repoRoot); err != nil {
		return false, "", err
	}
	if err := validateRepoRootAgainstDotGit(repoRoot, dotGitInsp); err != nil {
		return false, "", err
	}
	return true, repoRoot, nil
}

// ScanStagedWithOptions scans only content currently staged in the Git index,
// decoupled from unstaged working-directory files.
func ScanStagedWithOptions(dir string, opts ScanOptions) ([]Finding, error) {
	workers, err := resolveWorkerCount(opts.Workers)
	if err != nil {
		return nil, err
	}
	sink := newWarnSink(opts.WarnWriter)

	if _, err := rejectSymlinkTarget(dir, false); err != nil {
		return nil, err
	}
	cleanDir := filepath.Clean(dir)
	dotGitInsp, err := discoverDotGit(cleanDir)
	if err != nil {
		return nil, err
	}
	if err := validateGitConfigForScan(dotGitInsp); err != nil {
		return nil, err
	}
	repoRoot, err := gitutil.RepoRoot(cleanDir)
	if err != nil {
		return nil, fmt.Errorf("not a git repository: %w", err)
	}
	if _, err := rejectSymlinkTarget(repoRoot, false); err != nil {
		return nil, err
	}
	if err := rejectSymlinkDotGit(repoRoot); err != nil {
		return nil, err
	}
	if err := validateRepoRootAgainstDotGit(repoRoot, dotGitInsp); err != nil {
		return nil, err
	}

	entries, err := gitutil.StagedEntries(repoRoot)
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

	targetsBySHA := make(map[string][]stagedTarget, len(entries))
	uniqueSHAs := make([]string, 0, len(entries))

	for _, entry := range entries {
		relPath := entry.Path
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

		if entry.BlobSHA == "" || strings.Trim(entry.BlobSHA, "0") == "" {
			scanErrs = append(scanErrs, fmt.Errorf("missing staged blob SHA for %s", relPath))
			continue
		}
		if _, seen := targetsBySHA[entry.BlobSHA]; !seen {
			uniqueSHAs = append(uniqueSHAs, entry.BlobSHA)
		}
		targetsBySHA[entry.BlobSHA] = append(targetsBySHA[entry.BlobSHA], stagedTarget{
			relPath:        relPath,
			isSensitiveEnv: isSensitiveEnv,
		})
	}

	if len(uniqueSHAs) == 0 {
		sortFindings(findings)
		return findings, errors.Join(scanErrs...)
	}

	// Single batched metadata check (`git cat-file --batch-check`) to verify
	// object types and skip 0-byte blobs before streaming blob contents.
	metaInfos, checkErr := gitutil.CheckObjectsBatch(repoRoot, uniqueSHAs)
	if checkErr != nil {
		scanErrs = append(scanErrs, checkErr)
	}

	readSHAs := make([]string, 0, len(metaInfos))
	for _, info := range metaInfos {
		if info.Missing || info.Spec == "" {
			continue
		}
		if info.Type != "blob" {
			scanErrs = append(scanErrs, fmt.Errorf("unexpected staged git object type %q for %s", info.Type, info.Spec))
			continue
		}
		if info.Size == 0 {
			continue
		}
		readSHAs = append(readSHAs, info.Spec)
	}

	if len(readSHAs) > 0 {
		var mu sync.Mutex
		processBlob := func(j stagedBlobJob) {
			var localFindings []Finding
			var localErrs []error
			for _, t := range j.targets {
				tf, _, _, fErr := scanFileContentInternal(j.content, t.relPath, rules, opts, t.isSensitiveEnv, sink, false)
				localFindings = append(localFindings, tf...)
				if fErr != nil {
					localErrs = append(localErrs, fErr)
				}
			}
			if len(localFindings) > 0 || len(localErrs) > 0 {
				mu.Lock()
				findings = append(findings, localFindings...)
				scanErrs = append(scanErrs, localErrs...)
				mu.Unlock()
			}
		}

		usePool := workers > 1 && len(readSHAs) > 1
		var jobCh chan stagedBlobJob
		var wg sync.WaitGroup
		if usePool {
			poolSize := workers
			if len(readSHAs) < poolSize {
				poolSize = len(readSHAs)
			}
			jobCh = make(chan stagedBlobJob)
			wg.Add(poolSize)
			for i := 0; i < poolSize; i++ {
				go func() {
					defer wg.Done()
					for j := range jobCh {
						processBlob(j)
					}
				}()
			}
		}

		batchErr := gitutil.ReadBlobsBatch(repoRoot, readSHAs, func(sha string, size int64, r io.Reader) error {
			targets := targetsBySHA[sha]
			if size == 0 || len(targets) == 0 {
				return nil
			}
			if size > maxFileSizeBytes {
				sample := make([]byte, 4096)
				n, readErr := io.ReadFull(r, sample)
				if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
					return fmt.Errorf("failed to sample staged file %s: %w", targets[0].relPath, readErr)
				}
				var oversizedFindings []Finding
				for _, t := range targets {
					if shouldSkipOversizedBinary(t.relPath, sample[:n]) {
						continue
					}
					sink.warnf("skipping staged file %s (%d bytes exceeds %d byte limit)", t.relPath, size, maxFileSizeBytes)
					oversizedFindings = append(oversizedFindings, oversizedFileFinding(t.relPath, size))
				}
				if len(oversizedFindings) > 0 {
					mu.Lock()
					findings = append(findings, oversizedFindings...)
					mu.Unlock()
				}
				return nil
			}

			content := make([]byte, size)
			if _, readErr := io.ReadFull(r, content); readErr != nil {
				return fmt.Errorf("failed to read staged file %s: %w", targets[0].relPath, readErr)
			}
			job := stagedBlobJob{content: content, targets: targets}
			if usePool {
				jobCh <- job
			} else {
				processBlob(job)
			}
			return nil
		})

		if usePool {
			close(jobCh)
			wg.Wait()
		}
		if batchErr != nil {
			scanErrs = append(scanErrs, batchErr)
		}
	}

	sortFindings(findings)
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
			if inSingle {
				if i+1 < len(line) && line[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			} else if yamlQuoteCanStart(line, i) {
				inSingle = true
			}
			continue
		}
		if ch == '"' && !inSingle {
			if inDouble {
				inDouble = false
			} else if yamlQuoteCanStart(line, i) {
				inDouble = true
			}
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
	inSingle, inANSICSingle, inDouble, escaped := false, false, false, false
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
		if !inSingle && !inANSICSingle && !inDouble && ch == '$' {
			j := i
			for j < len(line) && line[j] == '$' {
				j++
			}
			if j < len(line) && line[j] == '\'' {
				if (j-i)%2 == 1 {
					inANSICSingle = true
				} else {
					inSingle = true
				}
				i = j
				continue
			}
			i = j - 1
			continue
		}
		if ch == '\'' && !inDouble {
			if inANSICSingle {
				inANSICSingle = false
			} else {
				inSingle = !inSingle
			}
			continue
		}
		if ch == '"' && !inSingle && !inANSICSingle {
			inDouble = !inDouble
			continue
		}
		if inSingle || inANSICSingle || inDouble {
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
	displayPath = filepath.ToSlash(displayPath)
	lines, err := readAllLines(r)
	if err != nil {
		return nil, fmt.Errorf("error scanning %s: %w", displayPath, err)
	}

	styles := commentStylesForPath(displayPath)
	var findings []Finding

	var yamlState yamlMultilineState
	var lexState multilineLexerState
	var pendingHeredocs []heredocSpec

	for idx, line := range lines {
		lineNum := idx + 1
		inYAMLOrHeredoc := false

		if styles.yamlBlocks {
			if yamlState.nextLine(line, styles.yamlQuotes) {
				inYAMLOrHeredoc = true
			}
		}

		if styles.heredoc {
			if len(pendingHeredocs) > 0 {
				// Heredoc body (or its terminator): never treat as a comment.
				inYAMLOrHeredoc = true
				h := pendingHeredocs[0]
				candidate := line
				if h.stripTabs {
					candidate = strings.TrimLeft(candidate, "\t")
				}
				if candidate == h.delim {
					pendingHeredocs = pendingHeredocs[1:]
				}
			} else if !lexState.inStringAtLineStart() {
				pendingHeredocs = findHeredocStarts(line)
			}
		}

		var ignoreAll bool
		var ignoredRules map[string]bool
		if !inYAMLOrHeredoc {
			dirAll, dirRules := scanLineIgnoreWithState(line, styles, &lexState)
			if !opts.NoIgnore {
				ignoreAll, ignoredRules = dirAll, dirRules
				if ignoreAll {
					continue
				}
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
				case "LINEAR-API-KEY", "PLANETSCALE-TOKEN", "SUPABASE-TOKEN", "GROQ-API-KEY", "DOPPLER-TOKEN", "GRAFANA-TOKEN":
					if !isValidPrefixedProviderToken(secret) {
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
	base := strings.ToLower(filepath.Base(filepath.ToSlash(relPath)))
	ext := strings.ToLower(filepath.Ext(base))
	if isNonEnvCodeExtension(ext) || isEnvOrEnvrcFileName(base) || strings.HasPrefix(base, ".env") || isDockerfileName(base, ext) || IsDockerComposeFile(relPath) {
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
	return prepareTextContentForPathWithWarn(data, relPath, newWarnSink(nil))
}

func prepareTextContentForPathWithWarn(data []byte, relPath string, sink *warnSink) ([]byte, bool) {
	text, isBin := prepareTextContent(data)
	if !isBin {
		return text, false
	}
	if !isTextExtensionPath(relPath) && !hasShebangPrefix(data) {
		return nil, true
	}
	sink.warnf("binary/NUL bytes detected in text-extension file %s; scanning extracted printable text", relPath)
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
