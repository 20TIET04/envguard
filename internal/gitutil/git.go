package gitutil

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

func IsGitRepo(dir string) bool {
	cmd := exec.Command("git", "-C", dir, "rev-parse", "--is-inside-work-tree")
	out, err := cmd.Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

func RepoRoot(dir string) (string, error) {
	cmd := exec.Command("git", "-C", dir, "rev-parse", "--show-toplevel")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed to find git root: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

func HooksDir(dir string) (string, error) {
	cmd := exec.Command("git", "-C", dir, "rev-parse", "--git-path", "hooks")
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed to locate git hooks directory: %w", err)
	}
	p := strings.TrimSpace(string(out))
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	return p, nil
}

// LocalHooksPath returns the local core.hooksPath if set in repository config.
func LocalHooksPath(dir string) (string, bool) {
	cmd := exec.Command("git", "-C", dir, "config", "--local", "--get", "core.hooksPath")
	out, err := cmd.Output()
	if err != nil {
		return "", false
	}
	p := strings.TrimSpace(string(out))
	if p == "" {
		return "", false
	}
	return p, true
}

// GlobalHooksPath returns the global or system core.hooksPath if it is active (not overridden locally).
func GlobalHooksPath(dir string) (string, bool) {
	localCmd := exec.Command("git", "-C", dir, "config", "--local", "--get", "core.hooksPath")
	if out, err := localCmd.Output(); err == nil && strings.TrimSpace(string(out)) != "" {
		return "", false
	}
	globalCmd := exec.Command("git", "-C", dir, "config", "--global", "--get", "core.hooksPath")
	if out, err := globalCmd.Output(); err == nil {
		p := strings.TrimSpace(string(out))
		if p != "" {
			return p, true
		}
	}
	systemCmd := exec.Command("git", "-C", dir, "config", "--system", "--get", "core.hooksPath")
	if out, err := systemCmd.Output(); err == nil {
		p := strings.TrimSpace(string(out))
		if p != "" {
			return p, true
		}
	}
	return "", false
}

// StagedFiles lists staged file paths (A, C, M, R, T), explicitly skipping git submodules (mode 160000).
func StagedFiles(repoRoot string) ([]string, error) {
	cmd := exec.Command("git", "-C", repoRoot, "diff", "--cached", "--raw", "--no-renames", "--diff-filter=ACMRT", "-z")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("failed to list staged files: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}

	tokens := bytes.Split(stdout.Bytes(), []byte{0})
	var files []string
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
			files = append(files, filePath)
		}
	}
	return files, nil
}

const maxIndexFileSizeBytes = 5 << 20

// StagedFileSize returns the uncompressed blob size in bytes for a staged file
// in the Git index without loading its content into memory.
func StagedFileSize(repoRoot, relPath string) (int64, error) {
	spec := ":0:" + filepath.ToSlash(relPath)
	cmd := exec.Command("git", "-C", repoRoot, "cat-file", "-s", spec)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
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
	cmd := exec.Command("git", "-C", repoRoot, "cat-file", "blob", spec)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to open pipe for staged sample %s: %w", relPath, err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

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
	cmd := exec.Command("git", "-C", repoRoot, "show", ":0:"+filepath.ToSlash(relPath))
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("failed to read staged content for %s: %w (%s)", relPath, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// IndexFileContent reads relPath from the Git index (stage 0) if present.
// Returns (nil, false, nil) when the file is not tracked or staged in the index.
func IndexFileContent(repoRoot, relPath string) ([]byte, bool, error) {
	spec := ":0:" + filepath.ToSlash(relPath)
	check := exec.Command("git", "-C", repoRoot, "cat-file", "-e", spec)
	if err := check.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("failed to check index entry %s: %w", relPath, err)
	}
	size, err := StagedFileSize(repoRoot, relPath)
	if err != nil {
		return nil, false, err
	}
	if size > maxIndexFileSizeBytes {
		return nil, true, fmt.Errorf("staged index file %s (%d bytes) exceeds %d byte limit", relPath, size, maxIndexFileSizeBytes)
	}
	data, err := StagedFileContent(repoRoot, relPath)
	if err != nil {
		return nil, false, err
	}
	return data, true, nil
}

func IgnoredFiles(dir string, relPaths []string) (map[string]bool, error) {
	return checkIgnoredFiles(dir, relPaths, false)
}

// IgnoredFilesNoIndex checks .gitignore rules without excluding already-tracked
// files, allowing callers to tell if a tracked file is already listed in .gitignore.
func IgnoredFilesNoIndex(dir string, relPaths []string) (map[string]bool, error) {
	return checkIgnoredFiles(dir, relPaths, true)
}

func checkIgnoredFiles(dir string, relPaths []string, noIndex bool) (map[string]bool, error) {
	ignored := make(map[string]bool)
	if len(relPaths) == 0 {
		return ignored, nil
	}

	normalized := make([]string, len(relPaths))
	for i, p := range relPaths {
		normalized[i] = filepath.ToSlash(p)
	}

	args := []string{"-C", dir, "check-ignore"}
	if noIndex {
		args = append(args, "--no-index")
	}
	args = append(args, "--stdin", "-z")
	cmd := exec.Command("git", args...)
	cmd.Stdin = strings.NewReader(strings.Join(normalized, "\x00") + "\x00")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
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
		args := make([]string, 0, 5+(end-start))
		args = append(args, "-C", dir, "--literal-pathspecs", "ls-files", "-z", "--")
		for _, p := range relPaths[start:end] {
			args = append(args, filepath.ToSlash(p))
		}
		cmd := exec.Command("git", args...)
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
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
