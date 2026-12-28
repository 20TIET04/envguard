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

func scanPathAncestors(p string) []string {
	clean := filepath.Clean(p)
	if clean == "." || clean == string(filepath.Separator) {
		return []string{clean}
	}
	var chain []string
	cur := clean
	for {
		chain = append(chain, cur)
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
		chain[i], chain[j] = chain[j], chain[i]
	}
	return chain
}

// isAncestorOrEqual reports whether base is equal to or a directory ancestor of child.
func isAncestorOrEqual(base, child string) bool {
	cleanBase := filepath.Clean(base)
	cleanChild := filepath.Clean(child)
	rel, err := filepath.Rel(cleanBase, cleanChild)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// isAllowedSystemSymlinkAncestor permits OS-level system mount symlinks (such as
// macOS /tmp -> /private/tmp, /var -> /private/var, or immutable Linux /home -> /var/home)
// strictly above the user's home directory or system temp root, never for a scan target itself.
func isAllowedSystemSymlinkAncestor(comp string) bool {
	cleanComp := filepath.Clean(comp)
	if runtime.GOOS == "darwin" && (cleanComp == "/tmp" || cleanComp == "/var" || cleanComp == "/etc") {
		return true
	}
	if tmp := os.TempDir(); tmp != "" && isAncestorOrEqual(cleanComp, tmp) {
		return true
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		homeParent := filepath.Dir(filepath.Clean(home))
		if homeParent != "" && isAncestorOrEqual(cleanComp, homeParent) {
			return true
		}
	}
	return false
}

// rejectSymlinkTarget inspects every ancestor component and the final target
// component with os.Lstat, rejecting both symlink roots and intermediate
// symlink directories. If allowMissingFinal is true, a non-existent final
// target is allowed as long as all existing ancestor components are regular
// directories and not symlinks.
func rejectSymlinkTarget(target string, allowMissingFinal bool) (os.FileInfo, error) {
	cleanTarget := filepath.Clean(target)
	ancestors := scanPathAncestors(cleanTarget)
	var finalInfo os.FileInfo

	for idx, comp := range ancestors {
		isFinal := idx == len(ancestors)-1
		info, err := os.Lstat(comp)
		if err != nil {
			if os.IsNotExist(err) && allowMissingFinal {
				return nil, nil
			}
			return nil, fmt.Errorf("failed to stat %s: %w", target, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if !isFinal && isAllowedSystemSymlinkAncestor(comp) {
				continue
			}
			if isFinal {
				return nil, fmt.Errorf("security error: refusing to scan symlink root %s", target)
			}
			return nil, fmt.Errorf("security error: refusing to traverse symlinked path component %s in %s", comp, target)
		}
		if isFinal {
			finalInfo = info
		}
	}
	return finalInfo, nil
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
