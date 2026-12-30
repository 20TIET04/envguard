package scanner

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/20TIET04/envguard/internal/gitutil"
)

var trackedFallbackDirs = map[string]bool{
	"node_modules": true,
	"vendor":       true,
	".venv":        true,
}

func isTrackedFallbackDir(name string) bool {
	return trackedFallbackDirs[name]
}

type trackedFileMeta struct {
	fullPath string
	relPath  string
	relSlash string
	size     int64
}

func hasNestedGitInRoot(rootFS *os.Root, relDir string) (bool, error) {
	_, err := rootFS.Lstat(filepath.Join(relDir, ".git"))
	if err == nil {
		return true, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return false, err
}

func isValidRelativeTrackedPath(relSlash string) bool {
	if relSlash == "" || strings.HasPrefix(relSlash, "/") {
		return false
	}
	if os.PathSeparator == '\\' && strings.ContainsRune(relSlash, '\\') {
		return false
	}
	clean := path.Clean(relSlash)
	return clean == relSlash && clean != "." && clean != ".." && !strings.HasPrefix(clean, "../")
}

func hasSymlinkOrNestedGitInParents(rootFS *os.Root, relSlash string, dirCache map[string]bool) (bool, error) {
	parent := path.Dir(relSlash)
	if parent == "." || parent == "" {
		return false, nil
	}
	cur := ""
	for _, part := range strings.Split(parent, "/") {
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		if skip, ok := dirCache[cur]; ok {
			if skip {
				return true, nil
			}
			continue
		}
		osDir := filepath.FromSlash(cur)
		info, err := rootFS.Lstat(osDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				dirCache[cur] = true
				return true, nil
			}
			return false, err
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			dirCache[cur] = true
			return true, nil
		}
		hasGit, gErr := hasNestedGitInRoot(rootFS, osDir)
		if gErr != nil {
			return false, gErr
		}
		dirCache[cur] = hasGit
		if hasGit {
			return true, nil
		}
	}
	return false, nil
}

func isUnderSkippedDir(relSlash string, prefixes []string, ignoreCase bool) bool {
	for _, p := range prefixes {
		if ignoreCase {
			if len(relSlash) > len(p) && relSlash[len(p)] == '/' && strings.EqualFold(relSlash[:len(p)], p) {
				return true
			}
			continue
		}
		if strings.HasPrefix(relSlash, p+"/") {
			return true
		}
	}
	return false
}

func collectTrackedFilesInSkippedDirs(cleanRoot string, rootFS *os.Root, skippedDirs []string) ([]trackedFileMeta, []error) {
	if len(skippedDirs) == 0 {
		return nil, nil
	}
	seenPrefix := make(map[string]bool, len(skippedDirs))
	prefixes := make([]string, 0, len(skippedDirs))
	for _, d := range skippedDirs {
		c := strings.TrimSuffix(filepath.ToSlash(d), "/")
		if !isValidRelativeTrackedPath(c) || seenPrefix[c] {
			continue
		}
		seenPrefix[c] = true
		prefixes = append(prefixes, c)
	}
	if len(prefixes) == 0 {
		return nil, nil
	}
	sort.Strings(prefixes)

	ignoreCase := gitutil.IsIgnoreCase(cleanRoot)
	trackedSet, err := gitutil.TrackedFilesInDirs(cleanRoot, prefixes)
	if err != nil {
		return nil, []error{err}
	}
	if len(trackedSet) == 0 {
		return nil, nil
	}

	paths := make([]string, 0, len(trackedSet))
	for p := range trackedSet {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	dirCache := make(map[string]bool)
	var out []trackedFileMeta
	var errs []error
	for _, relSlash := range paths {
		if !isValidRelativeTrackedPath(relSlash) || !isUnderSkippedDir(relSlash, prefixes, ignoreCase) {
			continue
		}
		skipParent, pErr := hasSymlinkOrNestedGitInParents(rootFS, relSlash, dirCache)
		if pErr != nil {
			errs = append(errs, fmt.Errorf("failed to inspect parent of %s: %w", relSlash, pErr))
			continue
		}
		if skipParent {
			continue
		}
		relPath := filepath.FromSlash(relSlash)
		info, sErr := rootFS.Lstat(relPath)
		if sErr != nil {
			if errors.Is(sErr, os.ErrNotExist) {
				continue
			}
			errs = append(errs, fmt.Errorf("failed to stat %s: %w", relPath, sErr))
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			continue
		}
		out = append(out, trackedFileMeta{
			fullPath: filepath.Join(cleanRoot, relPath),
			relPath:  relPath,
			relSlash: relSlash,
			size:     info.Size(),
		})
	}
	return out, errs
}
