package scanner

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

// rejectSymlinkDotGit rejects a directory whose .git entry is a symbolic link,
// while preserving regular .git files used by git worktrees and submodules.
func rejectSymlinkDotGit(dir string) error {
	gitPath := filepath.Join(dir, ".git")
	info, err := os.Lstat(gitPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("failed to inspect %s: %w", gitPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("security error: refusing to use symlinked .git at %s", gitPath)
	}
	return nil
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
