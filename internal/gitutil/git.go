package gitutil

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const maxGitStderrBytes = 64 * 1024

// limitedBuffer captures up to max bytes and discards any excess so a chatty
// git subprocess can never block on stderr or exhaust memory.
type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func newStderrBuffer() *limitedBuffer {
	return &limitedBuffer{max: maxGitStderrBytes}
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	rem := l.max - l.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			p = p[:rem]
		}
		_, _ = l.buf.Write(p)
	}
	return origLen, nil
}

func (l *limitedBuffer) String() string {
	return l.buf.String()
}

func withHardenedGitEnv(base []string) []string {
	overrides := map[string]string{
		"GIT_TERMINAL_PROMPT":    "0",
		"GIT_NO_REPLACE_OBJECTS": "1",
		"GIT_NO_LAZY_FETCH":      "1",
		"GIT_GRAFT_FILE":         os.DevNull,
	}
	env := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if ok {
			keyCheck := k
			if runtime.GOOS == "windows" {
				keyCheck = strings.ToUpper(k)
			}
			if _, drop := overrides[keyCheck]; drop {
				continue
			}
		}
		env = append(env, kv)
	}
	env = append(env,
		"GIT_TERMINAL_PROMPT=0",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_GRAFT_FILE="+os.DevNull,
	)
	return env
}

// gitCommand constructs a hardened git invocation that disables repository
// fsmonitor hooks, replace objects, grafts, lazy fetches, external diff/pager
// helpers, optional index locks, and interactive terminal prompts.
func gitCommand(dir string, args ...string) *exec.Cmd {
	fullArgs := make([]string, 0, 11+len(args))
	fullArgs = append(fullArgs,
		"--no-pager",
		"--no-optional-locks",
		"--no-replace-objects",
		"-c", "core.fsmonitor=false",
		"-c", "core.pager=cat",
		"-c", "diff.external=",
		"-C", dir,
	)
	fullArgs = append(fullArgs, args...)
	cmd := exec.Command("git", fullArgs...)
	cmd.Env = withHardenedGitEnv(os.Environ())
	return cmd
}

func IsGitRepo(dir string) bool {
	cmd := gitCommand(dir, "rev-parse", "--is-inside-work-tree")
	cmd.Stderr = newStderrBuffer()
	out, err := cmd.Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

func RepoRoot(dir string) (string, error) {
	cmd := gitCommand(dir, "rev-parse", "--show-toplevel")
	stderr := newStderrBuffer()
	cmd.Stderr = stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed to find git root: %w", err)
	}
	raw := strings.TrimSpace(string(out))
	if raw == "" {
		return "", fmt.Errorf("failed to find git root: empty output")
	}
	p := filepath.FromSlash(raw)
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	absP, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("failed to resolve git root: %w", err)
	}
	return canonicalizeExistingShortPath(absP), nil
}

// CommonDir returns the absolute canonical path to the repository's common Git
// directory (git rev-parse --path-format=absolute --git-common-dir), supporting
// linked git worktrees and normalizing Windows 8.3 short paths consistently.
func CommonDir(dir string) (string, error) {
	cmd := gitCommand(dir, "rev-parse", "--path-format=absolute", "--git-common-dir")
	cmd.Stderr = newStderrBuffer()
	out, err := cmd.Output()
	if err != nil {
		fallback := gitCommand(dir, "rev-parse", "--git-common-dir")
		fallback.Stderr = newStderrBuffer()
		out, err = fallback.Output()
		if err != nil {
			return "", fmt.Errorf("failed to locate git common directory: %w", err)
		}
	}
	p := filepath.FromSlash(strings.TrimSpace(string(out)))
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	absP, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("failed to resolve git common directory: %w", err)
	}
	return canonicalizeExistingShortPath(absP), nil
}

func resolveRawHooksPath(dir, hooksPath string) string {
	hooksPath = strings.TrimSpace(hooksPath)
	if strings.HasPrefix(hooksPath, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			hooksPath = filepath.Join(home, filepath.FromSlash(hooksPath[2:]))
		}
	}
	p := filepath.FromSlash(hooksPath)
	if !filepath.IsAbs(p) {
		base := dir
		if root, err := RepoRoot(dir); err == nil && root != "" {
			base = root
		} else if base == "" || base == "." {
			if wd, wdErr := os.Getwd(); wdErr == nil {
				base = wd
			}
		} else if !filepath.IsAbs(base) {
			if absBase, absErr := filepath.Abs(base); absErr == nil {
				base = absBase
			}
		}
		base = strings.TrimRight(base, `/\`)
		if base != "" {
			// Concatenate without filepath.Clean so raw intermediate components
			// (such as symdir/..) remain visible to os.Lstat validation.
			p = base + string(filepath.Separator) + p
		} else {
			p = filepath.Join(dir, p)
		}
	}
	return p
}

// UnhonoredIncludeIfHooksPathError indicates that envguard's canonicalized
// [includeIf] fallback matched a core.hooksPath value that Git itself does not
// honor (so `git rev-parse --git-path hooks` points to a different directory).
type UnhonoredIncludeIfHooksPathError struct {
	ConfiguredHooksPath string
	FallbackHooksDir    string
	GitHooksDir         string
}

func (e *UnhonoredIncludeIfHooksPathError) Error() string {
	return fmt.Sprintf(
		"refusing to install hook: [includeIf] configures core.hooksPath=%q (%s), but Git itself does not honor that [includeIf] pattern and resolves hooks to %s; update the [includeIf] pattern to the canonical real path or set core.hooksPath locally with 'git config --local core.hooksPath <dir>'",
		e.ConfiguredHooksPath, e.FallbackHooksDir, e.GitHooksDir,
	)
}

func normalizeHooksDirForComparison(p string) string {
	p = filepath.FromSlash(strings.TrimSpace(p))
	if p == "" {
		return ""
	}
	if !filepath.IsAbs(p) {
		if wd, err := os.Getwd(); err == nil && wd != "" {
			if strings.HasSuffix(wd, string(filepath.Separator)) || strings.HasSuffix(wd, "/") {
				p = wd + p
			} else {
				p = wd + string(filepath.Separator) + p
			}
		} else if absP, err := filepath.Abs(p); err == nil && absP != "" {
			p = absP
		}
	}
	return canonicalizeIncludeIfPath(p)
}

func sameCanonicalHooksDir(a, b string) bool {
	normA := normalizeHooksDirForComparison(a)
	normB := normalizeHooksDirForComparison(b)
	if normA == "" || normB == "" {
		return false
	}
	if runtime.GOOS == "windows" {
		if strings.EqualFold(normA, normB) {
			return true
		}
	} else if normA == normB {
		return true
	}
	if infoA, errA := os.Stat(normA); errA == nil {
		if infoB, errB := os.Stat(normB); errB == nil && os.SameFile(infoA, infoB) {
			return true
		}
	}
	return false
}

func gitRevParseHooksDir(dir string) (string, error) {
	cmd := gitCommand(dir, "rev-parse", "--git-path", "hooks")
	cmd.Stderr = newStderrBuffer()
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed to locate git hooks directory: %w", err)
	}
	p := strings.TrimSpace(string(out))
	if p == "" || strings.TrimRight(p, `/\`) == "." {
		return "", fmt.Errorf("git hooks directory resolved to an empty or current-directory path (%q); core.hooksPath must not be empty", p)
	}
	if !filepath.IsAbs(p) {
		base := dir
		if base == "" || base == "." {
			if wd, wdErr := os.Getwd(); wdErr == nil {
				base = wd
			}
		} else if !filepath.IsAbs(base) {
			if absBase, absErr := filepath.Abs(base); absErr == nil {
				base = absBase
			}
		}
		base = strings.TrimRight(base, `/\`)
		if base != "" {
			// Concatenate without filepath.Clean so raw intermediate components
			// (such as symdir/..) remain visible to os.Lstat validation.
			p = base + string(filepath.Separator) + p
		} else {
			p = filepath.Join(dir, p)
		}
	}
	return p, nil
}

func HooksDir(dir string) (string, error) {
	eff, hasEff := EffectiveHooksPath(dir)
	if hasEff && strings.TrimSpace(eff) == "" {
		return "", fmt.Errorf("core.hooksPath is configured to an empty path")
	}
	gitHooksDir, err := gitRevParseHooksDir(dir)
	if err != nil {
		return "", err
	}
	if hasEff {
		if _, hasDirect := directEffectiveHooksPath(dir); !hasDirect {
			fallbackDir := resolveRawHooksPath(dir, eff)
			if !sameCanonicalHooksDir(fallbackDir, gitHooksDir) {
				return "", &UnhonoredIncludeIfHooksPathError{
					ConfiguredHooksPath: eff,
					FallbackHooksDir:    fallbackDir,
					GitHooksDir:         gitHooksDir,
				}
			}
			return fallbackDir, nil
		}
	}
	return gitHooksDir, nil
}

func directEffectiveHooksPath(dir string) (string, bool) {
	cmd := gitCommand(dir, "config", "--includes", "--get", "core.hooksPath")
	cmd.Stderr = newStderrBuffer()
	out, err := cmd.Output()
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(out)), true
}

// EffectiveHooksPath returns the effective core.hooksPath across environment,
// worktree, local, global, system, and [include]/[includeIf] scopes if configured.
// An explicit empty setting (core.hooksPath = "") returns ("", true).
func EffectiveHooksPath(dir string) (string, bool) {
	if v, ok := directEffectiveHooksPath(dir); ok {
		return v, true
	}
	if v, ok := resolveLocalIncludeIfHooksPath(dir); ok {
		return v, true
	}
	return resolveGlobalIncludeIfHooksPath(dir)
}

// LocalHooksPath returns the local (or worktree-scoped) core.hooksPath if set in repository config,
// honoring [include] and [includeIf] directives. An explicit empty value returns ("", true).
func LocalHooksPath(dir string) (string, bool) {
	wtCmd := gitCommand(dir, "config", "--includes", "--worktree", "--get", "core.hooksPath")
	wtCmd.Stderr = newStderrBuffer()
	if out, err := wtCmd.Output(); err == nil {
		return strings.TrimSpace(string(out)), true
	}
	cmd := gitCommand(dir, "config", "--includes", "--local", "--get", "core.hooksPath")
	cmd.Stderr = newStderrBuffer()
	out, err := cmd.Output()
	if err == nil {
		return strings.TrimSpace(string(out)), true
	}
	return resolveLocalIncludeIfHooksPath(dir)
}

// GlobalHooksPath returns the global or system core.hooksPath if it is active (not overridden locally),
// honoring [include] and [includeIf] directives. An explicit empty value returns ("", true).
func GlobalHooksPath(dir string) (string, bool) {
	if _, hasLocal := LocalHooksPath(dir); hasLocal {
		return "", false
	}
	globalCmd := gitCommand(dir, "config", "--includes", "--global", "--get", "core.hooksPath")
	globalCmd.Stderr = newStderrBuffer()
	if out, err := globalCmd.Output(); err == nil {
		return strings.TrimSpace(string(out)), true
	}
	systemCmd := gitCommand(dir, "config", "--includes", "--system", "--get", "core.hooksPath")
	systemCmd.Stderr = newStderrBuffer()
	if out, err := systemCmd.Output(); err == nil {
		return strings.TrimSpace(string(out)), true
	}
	return resolveGlobalIncludeIfHooksPath(dir)
}

// StagedEntry describes a staged file path and its Git index blob SHA.
type StagedEntry struct {
	Path    string
	BlobSHA string
}

// StagedEntries lists staged files (A, C, M, R, T) along with their full Git
// blob SHAs, explicitly skipping git submodules (mode 160000).
func StagedEntries(repoRoot string) ([]StagedEntry, error) {
	cmd := gitCommand(repoRoot, "diff", "--cached", "--raw", "--no-renames", "--no-abbrev", "--no-ext-diff", "--no-textconv", "--diff-filter=ACMRT", "-z")
	var stdout bytes.Buffer
	stderr := newStderrBuffer()
	cmd.Stdout = &stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("failed to list staged files: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}

	tokens := bytes.Split(stdout.Bytes(), []byte{0})
	var entries []StagedEntry
	for i := 0; i < len(tokens); {
		meta := string(tokens[i])
		if meta == "" {
			i++
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) < 5 {
			i++
			continue
		}
		dstMode := fields[1]
		dstSHA := fields[3]
		status := fields[4]

		var filePath string
		if strings.HasPrefix(status, "R") || strings.HasPrefix(status, "C") {
			if i+2 >= len(tokens) {
				break
			}
			filePath = string(tokens[i+2])
			i += 3
		} else {
			if i+1 >= len(tokens) {
				break
			}
			filePath = string(tokens[i+1])
			i += 2
		}

		// Explicitly skip git submodules (gitlink mode 160000)
		if dstMode == "160000" {
			continue
		}
		if filePath != "" {
			entries = append(entries, StagedEntry{
				Path:    filePath,
				BlobSHA: dstSHA,
			})
		}
	}
	return entries, nil
}

// StagedFiles lists staged file paths (A, C, M, R, T), explicitly skipping git submodules (mode 160000).
func StagedFiles(repoRoot string) ([]string, error) {
	entries, err := StagedEntries(repoRoot)
	if err != nil {
		return nil, err
	}
	files := make([]string, 0, len(entries))
	for _, e := range entries {
		files = append(files, e.Path)
	}
	return files, nil
}

// BatchObjectInfo describes metadata returned by `git cat-file --batch-check`.
type BatchObjectInfo struct {
	Spec    string
	SHA     string
	Type    string
	Size    int64
	Missing bool
}

func validateBatchSpec(spec string) error {
	if spec == "" {
		return fmt.Errorf("empty git object spec")
	}
	if strings.ContainsAny(spec, "\r\n\x00") {
		return fmt.Errorf("invalid control character in git object spec %q", spec)
	}
	return nil
}

// CheckObjectsBatch inspects the type and uncompressed size of each requested
// Git object spec (blob SHA or :0:<path>) using a single `git cat-file --batch-check`
// subprocess with concurrent stdin writing and fail-closed early-abort cleanup.
func CheckObjectsBatch(repoRoot string, specs []string) ([]BatchObjectInfo, error) {
	if len(specs) == 0 {
		return nil, nil
	}
	for _, spec := range specs {
		if err := validateBatchSpec(spec); err != nil {
			return nil, err
		}
	}

	cmd := gitCommand(repoRoot, "cat-file", "--batch-check")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to open cat-file --batch-check stdin: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return nil, fmt.Errorf("failed to open cat-file --batch-check stdout: %w", err)
	}
	stderr := newStderrBuffer()
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		_ = stdout.Close()
		return nil, fmt.Errorf("failed to start git cat-file --batch-check: %w", err)
	}

	writeErrCh := make(chan error, 1)
	go func() {
		bw := bufio.NewWriter(stdin)
		for _, spec := range specs {
			if _, err := bw.WriteString(spec + "\n"); err != nil {
				_ = stdin.Close()
				writeErrCh <- err
				return
			}
		}
		flushErr := bw.Flush()
		closeErr := stdin.Close()
		if flushErr != nil {
			writeErrCh <- flushErr
			return
		}
		writeErrCh <- closeErr
	}()

	br := bufio.NewReaderSize(stdout, 64*1024)
	results := make([]BatchObjectInfo, len(specs))
	var objErrs []error
	var readErr error
	completed := 0

	for i, spec := range specs {
		header, err := br.ReadString('\n')
		if err != nil {
			readErr = fmt.Errorf("failed reading cat-file --batch-check header for %s: %w", spec, err)
			break
		}
		trimmed := strings.TrimRight(header, "\r\n")
		if trimmed == spec+" missing" {
			results[i] = BatchObjectInfo{Spec: spec, Missing: true}
			objErrs = append(objErrs, fmt.Errorf("missing git object %s", spec))
			completed++
			continue
		}
		if trimmed == spec+" ambiguous" {
			results[i] = BatchObjectInfo{Spec: spec, Missing: true}
			objErrs = append(objErrs, fmt.Errorf("ambiguous git object %s", spec))
			completed++
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) != 3 {
			readErr = fmt.Errorf("unexpected cat-file --batch-check header for %s: %q", spec, trimmed)
			break
		}
		size, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || size < 0 {
			readErr = fmt.Errorf("invalid object size in cat-file --batch-check header %q", trimmed)
			break
		}
		results[i] = BatchObjectInfo{
			Spec: spec,
			SHA:  fields[0],
			Type: fields[1],
			Size: size,
		}
		completed++
	}

	earlyAbort := readErr != nil || completed < len(specs)
	if earlyAbort {
		_ = stdout.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	}

	writeErr := <-writeErrCh
	waitErr := cmd.Wait()

	var allErrs []error
	allErrs = append(allErrs, objErrs...)
	if readErr != nil {
		allErrs = append(allErrs, readErr)
	}
	if !earlyAbort && writeErr != nil && !errors.Is(writeErr, io.ErrClosedPipe) {
		allErrs = append(allErrs, fmt.Errorf("failed writing to cat-file --batch-check: %w", writeErr))
	}
	if !earlyAbort && waitErr != nil {
		allErrs = append(allErrs, fmt.Errorf("git cat-file --batch-check failed: %w (%s)", waitErr, strings.TrimSpace(stderr.String())))
	}
	return results, errors.Join(allErrs...)
}

const maxIndexFileSizeBytes = 5 << 20

// StagedFileSize returns the uncompressed blob size in bytes for a staged file
// in the Git index without loading its content into memory.
func StagedFileSize(repoRoot, relPath string) (int64, error) {
	spec := ":0:" + filepath.ToSlash(relPath)
	cmd := gitCommand(repoRoot, "cat-file", "-s", spec)
	var stdout bytes.Buffer
	stderr := newStderrBuffer()
	cmd.Stdout = &stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return 0, fmt.Errorf("failed to determine staged size for %s: %w (%s)", relPath, err, strings.TrimSpace(stderr.String()))
	}
	size, err := strconv.ParseInt(strings.TrimSpace(stdout.String()), 10, 64)
	if err != nil || size < 0 {
		return 0, fmt.Errorf("invalid staged size for %s: %q", relPath, strings.TrimSpace(stdout.String()))
	}
	return size, nil
}

// StagedFileSample reads at most maxBytes from the staged blob without buffering
// the full object in memory, cleanly terminating the git subprocess when truncated.
func StagedFileSample(repoRoot, relPath string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, nil
	}
	spec := ":0:" + filepath.ToSlash(relPath)
	cmd := gitCommand(repoRoot, "cat-file", "blob", spec)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to open pipe for staged sample %s: %w", relPath, err)
	}
	stderr := newStderrBuffer()
	cmd.Stderr = stderr

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("failed to start git cat-file for %s: %w", relPath, err)
	}

	// Read up to maxBytes+1 so we can distinguish clean EOF from truncation.
	buf, readErr := io.ReadAll(io.LimitReader(stdout, maxBytes+1))
	_ = stdout.Close()

	if readErr != nil {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return nil, fmt.Errorf("failed to sample staged content for %s: %w", relPath, readErr)
	}

	truncated := int64(len(buf)) > maxBytes
	if truncated {
		buf = buf[:maxBytes]
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		return buf, nil
	}

	if waitErr := cmd.Wait(); waitErr != nil {
		return nil, fmt.Errorf("failed to sample staged content for %s: %w (%s)", relPath, waitErr, strings.TrimSpace(stderr.String()))
	}
	return buf, nil
}

func StagedFileContent(repoRoot, relPath string) ([]byte, error) {
	cmd := gitCommand(repoRoot, "cat-file", "blob", ":0:"+filepath.ToSlash(relPath))
	var stdout bytes.Buffer
	stderr := newStderrBuffer()
	cmd.Stdout = &stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("failed to read staged content for %s: %w (%s)", relPath, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// IndexFileContent reads relPath from the Git index (stage 0) if present.
// Returns (nil, false, nil) when the file is not tracked or staged in the index.
func IndexFileContent(repoRoot, relPath string) ([]byte, bool, error) {
	target := strings.TrimPrefix(filepath.ToSlash(relPath), "./")
	lsCmd := gitCommand(repoRoot, "--literal-pathspecs", "ls-files", "--stage", "-z", "--", target)
	var lsOut bytes.Buffer
	lsStderr := newStderrBuffer()
	lsCmd.Stdout = &lsOut
	lsCmd.Stderr = lsStderr
	if err := lsCmd.Run(); err != nil {
		return nil, false, fmt.Errorf("failed to inspect index entry %s: %w (%s)", relPath, err, strings.TrimSpace(lsStderr.String()))
	}

	hasStageZero := false
	for _, entry := range bytes.Split(lsOut.Bytes(), []byte{0}) {
		if len(entry) == 0 {
			continue
		}
		meta, entryPath, ok := bytes.Cut(entry, []byte{'\t'})
		if !ok {
			continue
		}
		fields := strings.Fields(string(meta))
		if len(fields) < 3 {
			continue
		}
		if fields[2] == "0" && string(entryPath) == target {
			hasStageZero = true
			break
		}
	}
	if !hasStageZero {
		return nil, false, nil
	}

	size, err := StagedFileSize(repoRoot, relPath)
	if err != nil {
		return nil, true, err
	}
	if size > maxIndexFileSizeBytes {
		return nil, true, fmt.Errorf("staged index file %s (%d bytes) exceeds %d byte limit", relPath, size, maxIndexFileSizeBytes)
	}
	data, err := StagedFileContent(repoRoot, relPath)
	if err != nil {
		return nil, true, err
	}
	return data, true, nil
}

func IgnoredFiles(dir string, relPaths []string) (map[string]bool, error) {
	return checkIgnoredFiles(dir, relPaths, false, false)
}

func IgnoredFilesWithoutExcludesFile(dir string, relPaths []string) (map[string]bool, error) {
	return checkIgnoredFiles(dir, relPaths, false, true)
}

// IgnoredFilesNoIndex checks .gitignore rules without excluding already-tracked
// files, allowing callers to tell if a tracked file is already listed in .gitignore.
func IgnoredFilesNoIndex(dir string, relPaths []string) (map[string]bool, error) {
	return checkIgnoredFiles(dir, relPaths, true, false)
}

func IgnoredFilesNoIndexWithoutExcludesFile(dir string, relPaths []string) (map[string]bool, error) {
	return checkIgnoredFiles(dir, relPaths, true, true)
}

func checkIgnoredFiles(dir string, relPaths []string, noIndex, disableExcludesFile bool) (map[string]bool, error) {
	ignored := make(map[string]bool)
	if len(relPaths) == 0 {
		return ignored, nil
	}

	normalized := make([]string, len(relPaths))
	for i, p := range relPaths {
		normalized[i] = filepath.ToSlash(p)
	}

	var args []string
	if disableExcludesFile {
		args = append(args, "-c", "core.excludesFile=")
	}
	args = append(args, "check-ignore")
	if noIndex {
		args = append(args, "--no-index")
	}
	args = append(args, "--stdin", "-z")
	cmd := gitCommand(dir, args...)
	cmd.Stdin = strings.NewReader(strings.Join(normalized, "\x00") + "\x00")
	var stdout bytes.Buffer
	stderr := newStderrBuffer()
	cmd.Stdout = &stdout
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		// git check-ignore exits with 1 when none of the paths are ignored
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
			return ignored, nil
		}
		return nil, fmt.Errorf("git check-ignore failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}

	for _, entry := range bytes.Split(stdout.Bytes(), []byte{0}) {
		if len(entry) > 0 {
			ignored[string(entry)] = true
		}
	}
	return ignored, nil
}

// TrackedFiles reports which of relPaths are currently tracked in the Git index.
func TrackedFiles(dir string, relPaths []string) (map[string]bool, error) {
	tracked := make(map[string]bool)
	if len(relPaths) == 0 {
		return tracked, nil
	}

	const batchSize = 200
	for start := 0; start < len(relPaths); start += batchSize {
		end := start + batchSize
		if end > len(relPaths) {
			end = len(relPaths)
		}
		args := make([]string, 0, 4+(end-start))
		args = append(args, "--literal-pathspecs", "ls-files", "-z", "--")
		for _, p := range relPaths[start:end] {
			args = append(args, filepath.ToSlash(p))
		}
		cmd := gitCommand(dir, args...)
		var stdout bytes.Buffer
		stderr := newStderrBuffer()
		cmd.Stdout = &stdout
		cmd.Stderr = stderr
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("git ls-files failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
		}
		for _, entry := range bytes.Split(stdout.Bytes(), []byte{0}) {
			if len(entry) > 0 {
				tracked[string(entry)] = true
			}
		}
	}
	return tracked, nil
}

// IsIgnoreCase reports whether git core.ignorecase is enabled for dir.
func IsIgnoreCase(dir string) bool {
	cmd := gitCommand(dir, "config", "--bool", "--get", "core.ignorecase")
	cmd.Stderr = newStderrBuffer()
	out, err := cmd.Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

// TrackedFilesInDirs reports all index-tracked file paths under relDirs.
func TrackedFilesInDirs(dir string, relDirs []string) (map[string]bool, error) {
	tracked := make(map[string]bool)
	if len(relDirs) == 0 {
		return tracked, nil
	}

	prefixes := make([]string, 0, len(relDirs))
	for _, d := range relDirs {
		clean := strings.TrimSuffix(filepath.ToSlash(d), "/")
		if clean == "" || clean == "." {
			continue
		}
		prefixes = append(prefixes, clean)
	}
	if len(prefixes) == 0 {
		return tracked, nil
	}

	if IsIgnoreCase(dir) {
		cmd := gitCommand(dir, "--literal-pathspecs", "ls-files", "-z")
		var stdout bytes.Buffer
		stderr := newStderrBuffer()
		cmd.Stdout = &stdout
		cmd.Stderr = stderr
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("git ls-files failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
		}
		for _, entry := range bytes.Split(stdout.Bytes(), []byte{0}) {
			if len(entry) == 0 {
				continue
			}
			s := string(entry)
			for _, p := range prefixes {
				if len(s) > len(p) && s[len(p)] == '/' && strings.EqualFold(s[:len(p)], p) {
					tracked[s] = true
					break
				}
			}
		}
		return tracked, nil
	}

	const batchSize = 200
	for start := 0; start < len(prefixes); start += batchSize {
		end := start + batchSize
		if end > len(prefixes) {
			end = len(prefixes)
		}
		args := make([]string, 0, 4+(end-start))
		args = append(args, "--literal-pathspecs", "ls-files", "-z", "--")
		for _, clean := range prefixes[start:end] {
			args = append(args, clean+"/")
		}
		cmd := gitCommand(dir, args...)
		var stdout bytes.Buffer
		stderr := newStderrBuffer()
		cmd.Stdout = &stdout
		cmd.Stderr = stderr
		if err := cmd.Run(); err != nil {
			return nil, fmt.Errorf("git ls-files failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
		}
		for _, entry := range bytes.Split(stdout.Bytes(), []byte{0}) {
			if len(entry) > 0 {
				tracked[string(entry)] = true
			}
		}
	}
	return tracked, nil
}
