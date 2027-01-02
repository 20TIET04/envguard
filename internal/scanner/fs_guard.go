package scanner

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"
)

// RawPathPrefixes splits rawPath left-to-right WITHOUT calling filepath.Clean,
// preserving intermediate ".." and symlink directory components so callers can
// inspect every traversed prefix with os.Lstat before any ".." collapsing.
func RawPathPrefixes(rawPath string) []string {
	if rawPath == "" {
		return []string{""}
	}
	vol := filepath.VolumeName(rawPath)
	rest := rawPath[len(vol):]
	rooted := len(rest) > 0 && (rest[0] == '/' || os.IsPathSeparator(rest[0]))

	var segs []string
	start := 0
	for i := 0; i <= len(rest); i++ {
		if i == len(rest) || rest[i] == '/' || os.IsPathSeparator(rest[i]) {
			seg := rest[start:i]
			start = i + 1
			if seg == "" || seg == "." {
				continue
			}
			segs = append(segs, seg)
		}
	}

	sep := string(filepath.Separator)
	if len(segs) == 0 {
		if rooted {
			return []string{vol + sep}
		}
		if vol != "" {
			return []string{vol + "."}
		}
		return []string{"."}
	}

	prefixes := make([]string, 0, len(segs)+1)
	cur := vol
	if rooted {
		cur = vol + sep
		prefixes = append(prefixes, cur)
	}
	for _, seg := range segs {
		switch {
		case cur == "":
			cur = seg
		case !rooted && vol != "" && cur == vol:
			cur += seg
		case strings.HasSuffix(cur, sep):
			cur += seg
		default:
			cur += sep + seg
		}
		prefixes = append(prefixes, cur)
	}
	return prefixes
}

// IsAllowedSystemSymlinkAncestor permits only canonical macOS system root symlinks
// (/tmp -> private/tmp, /var -> private/var, /etc -> private/etc) when traversed
// as a non-final ancestor. Environment variables ($TMPDIR, $HOME) are never trusted.
func IsAllowedSystemSymlinkAncestor(comp string, isFinal bool) bool {
	return isAllowedDarwinSystemSymlink(runtime.GOOS, comp, isFinal, os.Readlink)
}

func isAllowedDarwinSystemSymlink(goos, comp string, isFinal bool, readlink func(string) (string, error)) bool {
	if isFinal || goos != "darwin" {
		return false
	}
	var wantRel, wantAbs string
	switch comp {
	case "/tmp":
		wantRel, wantAbs = "private/tmp", "/private/tmp"
	case "/var":
		wantRel, wantAbs = "private/var", "/private/var"
	case "/etc":
		wantRel, wantAbs = "private/etc", "/private/etc"
	default:
		return false
	}
	dest, err := readlink(comp)
	if err != nil {
		return false
	}
	dest = strings.TrimRight(dest, "/")
	return dest == wantRel || dest == wantAbs
}

func rejectRawSymlinkComponents(target string, allowMissingFinal bool) (os.FileInfo, error) {
	prefixes := RawPathPrefixes(target)
	var finalInfo os.FileInfo

	for idx, comp := range prefixes {
		isFinal := idx == len(prefixes)-1
		info, err := os.Lstat(comp)
		if err != nil {
			if os.IsNotExist(err) && allowMissingFinal && isFinal {
				return nil, nil
			}
			return nil, fmt.Errorf("failed to stat %s: %w", target, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if IsAllowedSystemSymlinkAncestor(comp, isFinal) {
				continue
			}
			if isFinal {
				return nil, fmt.Errorf("security error: refusing to scan symlink root %s", target)
			}
			return nil, fmt.Errorf("security error: refusing to traverse symlinked path component %s in %s", comp, target)
		}
		if !isFinal && !info.IsDir() {
			return nil, fmt.Errorf("failed to stat %s: component %s is not a directory", target, comp)
		}
		if isFinal {
			finalInfo = info
		}
	}
	return finalInfo, nil
}

// rejectSymlinkPWD rejects relative target resolution (such as "cd symrepo && envguard scan .")
// when $PWD is an absolute path pointing to the same directory as "." via an unallowed symlink.
func rejectSymlinkPWD() error {
	pwd := os.Getenv("PWD")
	if pwd == "" || !filepath.IsAbs(pwd) {
		return nil
	}
	dotInfo, err := os.Stat(".")
	if err != nil {
		return nil
	}
	pwdInfo, err := os.Stat(pwd)
	if err != nil || !os.SameFile(dotInfo, pwdInfo) {
		return nil
	}
	_, err = rejectRawSymlinkComponents(pwd, false)
	return err
}

const maxGitControlFileBytes = 8192

// joinRawPath resolves target relative to baseDir WITHOUT calling filepath.Clean,
// preserving intermediate ".." and symlink components for left-to-right os.Lstat validation.
func joinRawPath(baseDir, target string) string {
	target = filepath.FromSlash(target)
	if filepath.IsAbs(target) {
		return target
	}
	if baseDir == "" || baseDir == "." {
		return target
	}
	sep := string(filepath.Separator)
	if strings.HasSuffix(baseDir, sep) || (os.PathSeparator != '/' && strings.HasSuffix(baseDir, "/")) {
		return baseDir + target
	}
	return baseDir + sep + target
}

func readBoundedGitControlLine(parentCleanDir, fileName, displayPath string) (string, os.FileInfo, error) {
	parentRoot, err := os.OpenRoot(parentCleanDir)
	if err != nil {
		return "", nil, fmt.Errorf("failed to open parent directory for %s: %w", displayPath, err)
	}
	defer parentRoot.Close()

	info, err := parentRoot.Lstat(fileName)
	if err != nil {
		return "", nil, fmt.Errorf("failed to inspect %s: %w", displayPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", nil, fmt.Errorf("security error: refusing to use symlinked %s", displayPath)
	}
	if !info.Mode().IsRegular() {
		return "", nil, fmt.Errorf("security error: refusing to use non-regular %s", displayPath)
	}
	if info.Size() > maxGitControlFileBytes {
		return "", nil, fmt.Errorf("security error: %s exceeds %d byte limit (%d bytes)", displayPath, maxGitControlFileBytes, info.Size())
	}

	data, err := readRegularFileLimitedInRoot(parentRoot, fileName, maxGitControlFileBytes)
	if err != nil {
		return "", nil, fmt.Errorf("security error: failed to read %s: %w", displayPath, err)
	}
	if bytes.IndexByte(data, 0x00) != -1 || !utf8.Valid(data) {
		return "", nil, fmt.Errorf("security error: invalid or binary git control file at %s", displayPath)
	}

	line := strings.TrimSuffix(string(data), "\n")
	line = strings.TrimSuffix(line, "\r")
	if strings.ContainsAny(line, "\r\n") {
		return "", nil, fmt.Errorf("security error: invalid multiline git control file at %s", displayPath)
	}
	return line, info, nil
}

type dotGitInspection struct {
	parentDir            string
	atTargetDir          bool
	isRegularFile        bool
	dotGitInfo           os.FileInfo
	rawGitDir            string
	cleanGitDir          string
	gitDirInfo           os.FileInfo
	hasCommonDir         bool
	cleanCommonDir       string
	commonDirInfo        os.FileInfo
	hasLocalExcludesFile bool
}

func validateCommondirIfPresent(rawGitDir string) (string, os.FileInfo, bool, error) {
	cleanGitDir := filepath.Clean(rawGitDir)
	commondirDisplay := joinRawPath(rawGitDir, "commondir")

	gitRoot, err := os.OpenRoot(cleanGitDir)
	if err != nil {
		return "", nil, false, fmt.Errorf("failed to open gitdir %s: %w", rawGitDir, err)
	}
	_, lstatErr := gitRoot.Lstat("commondir")
	_ = gitRoot.Close()
	if lstatErr != nil {
		if os.IsNotExist(lstatErr) {
			return "", nil, false, nil
		}
		return "", nil, false, fmt.Errorf("failed to inspect %s: %w", commondirDisplay, lstatErr)
	}

	line, _, err := readBoundedGitControlLine(cleanGitDir, "commondir", commondirDisplay)
	if err != nil {
		return "", nil, false, err
	}
	if strings.TrimSpace(line) == "" {
		return "", nil, false, fmt.Errorf("security error: empty commondir file at %s", commondirDisplay)
	}

	rawCommonDir := joinRawPath(rawGitDir, line)
	commonInfo, err := rejectSymlinkTarget(rawCommonDir, false)
	if err != nil {
		return "", nil, false, fmt.Errorf("invalid commondir in %s: %w", commondirDisplay, err)
	}
	if commonInfo == nil || !commonInfo.IsDir() {
		return "", nil, false, fmt.Errorf("security error: commondir target %s is not a directory", rawCommonDir)
	}
	return filepath.Clean(rawCommonDir), commonInfo, true, nil
}

func inspectDotGitEntry(dir string) (*dotGitInspection, error) {
	gitPath := joinRawPath(dir, ".git")
	info, err := os.Lstat(gitPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to inspect %s: %w", gitPath, err)
	}
	absParent, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve parent directory for %s: %w", gitPath, err)
	}
	absParent = filepath.Clean(absParent)
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("security error: refusing to use symlinked .git at %s", gitPath)
	}
	if info.IsDir() {
		cleanCommon, commonInfo, hasCommon, err := validateCommondirIfPresent(gitPath)
		if err != nil {
			return nil, err
		}
		return &dotGitInspection{
			parentDir:      absParent,
			isRegularFile:  false,
			dotGitInfo:     info,
			rawGitDir:      gitPath,
			cleanGitDir:    filepath.Clean(gitPath),
			gitDirInfo:     info,
			hasCommonDir:   hasCommon,
			cleanCommonDir: cleanCommon,
			commonDirInfo:  commonInfo,
		}, nil
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("security error: refusing to use non-regular .git at %s", gitPath)
	}

	line, dotGitInfo, err := readBoundedGitControlLine(filepath.Clean(dir), ".git", gitPath)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(line, "gitdir:") {
		return nil, fmt.Errorf("security error: invalid .git file at %s (missing gitdir: header)", gitPath)
	}
	rawTarget := strings.TrimLeft(line[len("gitdir:"):], " \t")
	if rawTarget == "" {
		return nil, fmt.Errorf("security error: empty gitdir target in %s", gitPath)
	}

	rawGitDir := joinRawPath(dir, rawTarget)
	gitDirInfo, err := rejectSymlinkTarget(rawGitDir, false)
	if err != nil {
		return nil, fmt.Errorf("invalid gitdir target in %s: %w", gitPath, err)
	}
	if gitDirInfo == nil || !gitDirInfo.IsDir() {
		return nil, fmt.Errorf("security error: gitdir target %s in %s is not a directory", rawGitDir, gitPath)
	}

	cleanCommon, commonInfo, hasCommon, err := validateCommondirIfPresent(rawGitDir)
	if err != nil {
		return nil, err
	}

	return &dotGitInspection{
		parentDir:      absParent,
		isRegularFile:  true,
		dotGitInfo:     dotGitInfo,
		rawGitDir:      rawGitDir,
		cleanGitDir:    filepath.Clean(rawGitDir),
		gitDirInfo:     gitDirInfo,
		hasCommonDir:   hasCommon,
		cleanCommonDir: cleanCommon,
		commonDirInfo:  commonInfo,
	}, nil
}

// discoverDotGit inspects dir and its ancestors for a .git entry, returning the
// validated dotGitInspection for the nearest discovered .git entry (or nil if none).
func discoverDotGit(dir string) (*dotGitInspection, error) {
	insp, err := inspectDotGitEntry(dir)
	if err != nil {
		return nil, err
	}
	if insp != nil {
		insp.atTargetDir = true
		return insp, nil
	}

	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	cur := filepath.Dir(absDir)
	for {
		insp, err := inspectDotGitEntry(cur)
		if err != nil {
			return nil, err
		}
		if insp != nil {
			insp.atTargetDir = false
			return insp, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil, nil
}

// rejectSymlinkDotGit rejects symlinked .git entries as well as malformed,
// oversized, binary, or symlink-traversing regular .git gitdir/commondir files
// in dir or its nearest git-root ancestor.
func rejectSymlinkDotGit(dir string) error {
	_, err := discoverDotGit(dir)
	return err
}

// ValidateDotGit validates dir against raw symlink traversal and validates any
// .git directory or regular gitdir:/commondir file in dir or its nearest ancestor.
func ValidateDotGit(dir string) error {
	_, _, err := DiscoverDotGitParent(dir)
	return err
}

// DiscoverDotGitParent validates dir against raw symlink traversal and locates
// the physical parent directory of the nearest .git entry (if any).
func DiscoverDotGitParent(dir string) (string, bool, error) {
	info, err := rejectSymlinkTarget(dir, false)
	if err != nil {
		return "", false, err
	}
	if info == nil || !info.IsDir() {
		return "", false, nil
	}
	insp, err := discoverDotGit(dir)
	if err != nil {
		return "", false, err
	}
	if insp == nil {
		return "", false, nil
	}
	return insp.parentDir, true, nil
}

// RejectSymlinkOutputPath rejects symlinked output paths (including symlinked
// parent components) and non-regular existing targets (FIFOs, devices, dirs).
func RejectSymlinkOutputPath(target string) error {
	info, err := rejectSymlinkTarget(target, true)
	if err != nil {
		return err
	}
	if info != nil && !info.Mode().IsRegular() {
		return fmt.Errorf("security error: refusing to write to non-regular file %s", target)
	}
	return nil
}

// SameDirectory reports whether paths a and b refer to the same existing directory.
func SameDirectory(a, b string) bool {
	infoA, errA := os.Stat(a)
	if errA != nil || !infoA.IsDir() {
		return false
	}
	infoB, errB := os.Stat(b)
	if errB != nil || !infoB.IsDir() {
		return false
	}
	return os.SameFile(infoA, infoB)
}

func isPathWithinDir(p, dir string) bool {
	absP, err := filepath.Abs(p)
	if err != nil {
		return false
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(absDir, absP)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func validateRepoRootAgainstDotGit(repoRoot string, insp *dotGitInspection) error {
	if insp == nil {
		return nil
	}
	if !SameDirectory(repoRoot, insp.parentDir) {
		return fmt.Errorf("security error: git repository root %s does not match .git parent directory %s (untrusted core.worktree redirection)", repoRoot, insp.parentDir)
	}
	return nil
}

// VerifiedWorktreeCommonDir verifies that repoRoot is a genuine linked git worktree:
//   - <repoRoot>/.git is a regular non-symlink file whose raw gitdir: and commondir
//     traverse no symlinks;
//   - <gitdir>/gitdir exists as a regular non-symlink file whose raw target resolves
//     without symlinks and matches <repoRoot>/.git via os.SameFile; and
//   - <gitdir> resides directly under <commondir>/worktrees/<name>.
//
// Returns ("", false, nil) when repoRoot is not a linked worktree (e.g. a normal
// repository, submodule, or unlinked external gitdir:), or an error on tampering/symlinks.
func VerifiedWorktreeCommonDir(repoRoot string) (string, bool, error) {
	if _, err := rejectSymlinkTarget(repoRoot, false); err != nil {
		return "", false, err
	}
	insp, err := inspectDotGitEntry(repoRoot)
	if err != nil {
		return "", false, err
	}
	if insp == nil || !insp.isRegularFile {
		return "", false, nil
	}

	backlinkDisplay := joinRawPath(insp.rawGitDir, "gitdir")
	gitRoot, err := os.OpenRoot(insp.cleanGitDir)
	if err != nil {
		return "", false, fmt.Errorf("failed to open gitdir %s: %w", insp.rawGitDir, err)
	}
	_, lstatErr := gitRoot.Lstat("gitdir")
	_ = gitRoot.Close()
	if lstatErr != nil {
		if os.IsNotExist(lstatErr) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("failed to inspect %s: %w", backlinkDisplay, lstatErr)
	}

	backlinkLine, _, err := readBoundedGitControlLine(insp.cleanGitDir, "gitdir", backlinkDisplay)
	if err != nil {
		return "", false, err
	}
	if strings.TrimSpace(backlinkLine) == "" {
		return "", false, fmt.Errorf("security error: empty worktree gitdir backlink at %s", backlinkDisplay)
	}

	rawBacklink := joinRawPath(insp.rawGitDir, backlinkLine)
	backlinkInfo, err := rejectSymlinkTarget(rawBacklink, false)
	if err != nil {
		return "", false, fmt.Errorf("invalid worktree gitdir backlink in %s: %w", backlinkDisplay, err)
	}
	if backlinkInfo == nil || !backlinkInfo.Mode().IsRegular() {
		return "", false, nil
	}
	if !os.SameFile(insp.dotGitInfo, backlinkInfo) {
		return "", false, nil
	}

	if !insp.hasCommonDir || insp.commonDirInfo == nil {
		return "", false, nil
	}
	worktreesDir := filepath.Dir(insp.cleanGitDir)
	if !strings.EqualFold(filepath.Base(worktreesDir), "worktrees") {
		return "", false, nil
	}
	parentCommonInfo, err := os.Lstat(filepath.Dir(worktreesDir))
	if err != nil || !os.SameFile(parentCommonInfo, insp.commonDirInfo) {
		return "", false, nil
	}

	return insp.cleanCommonDir, true, nil
}

// rejectSymlinkTarget inspects every raw component of target left-to-right with
// os.Lstat BEFORE any filepath.Clean / ".." collapsing, rejecting both symlink
// roots and intermediate symlink directories.
func rejectSymlinkTarget(target string, allowMissingFinal bool) (os.FileInfo, error) {
	if !filepath.IsAbs(target) {
		if err := rejectSymlinkPWD(); err != nil {
			return nil, err
		}
	}
	return rejectRawSymlinkComponents(target, allowMissingFinal)
}

// rejectSymlinkAncestors inspects every non-final raw component of target
// left-to-right with os.Lstat BEFORE any filepath.Clean / ".." collapsing
// (plus $PWD for relative paths), leaving final leaf symlink classification
// (errSymlinkFile) to confined os.Root Lstat helpers.
func rejectSymlinkAncestors(target string) error {
	if !filepath.IsAbs(target) {
		if err := rejectSymlinkPWD(); err != nil {
			return err
		}
	}
	prefixes := RawPathPrefixes(target)
	for idx := 0; idx < len(prefixes)-1; idx++ {
		comp := prefixes[idx]
		info, err := os.Lstat(comp)
		if err != nil {
			return fmt.Errorf("failed to stat %s: %w", target, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if IsAllowedSystemSymlinkAncestor(comp, false) {
				continue
			}
			return fmt.Errorf("security error: refusing to traverse symlinked path component %s in %s", comp, target)
		}
		if !info.IsDir() {
			return fmt.Errorf("failed to stat %s: component %s is not a directory", target, comp)
		}
	}
	return nil
}

func isRegularNonSymlinkInRoot(rootFS *os.Root, relPath string) (bool, error) {
	osRel := filepath.FromSlash(relPath)
	info, err := rootFS.Lstat(osRel)
	if err != nil {
		return false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, nil
	}
	return true, nil
}

func readRegularFileLimitedInRoot(rootFS *os.Root, relPath string, maxBytes int64) ([]byte, error) {
	osRel := filepath.FromSlash(relPath)
	info, err := rootFS.Lstat(osRel)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", errSymlinkFile, relPath)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", errNotRegularFile, relPath)
	}
	if maxBytes > 0 && info.Size() > maxBytes {
		return nil, fmt.Errorf("%w (%d > %d bytes): %s", errFileTooLarge, info.Size(), maxBytes, relPath)
	}

	f, err := rootFS.Open(osRel)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if fdInfo, statErr := f.Stat(); statErr != nil {
		return nil, statErr
	} else if !fdInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", errNotRegularFile, relPath)
	}

	if maxBytes <= 0 {
		return io.ReadAll(f)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w (> %d bytes): %s", errFileTooLarge, maxBytes, relPath)
	}
	return data, nil
}

func readFileSampleInRoot(rootFS *os.Root, relPath string, maxLen int) ([]byte, error) {
	osRel := filepath.FromSlash(relPath)
	info, err := rootFS.Lstat(osRel)
	if err != nil {
		return nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", errSymlinkFile, relPath)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", errNotRegularFile, relPath)
	}

	f, err := rootFS.Open(osRel)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if fdInfo, statErr := f.Stat(); statErr != nil {
		return nil, statErr
	} else if !fdInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s", errNotRegularFile, relPath)
	}

	buf := make([]byte, maxLen)
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, err
	}
	return buf[:n], nil
}
