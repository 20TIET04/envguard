package gitutil

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"sort"
	"strconv"
	"strings"
)

const zeroGitSHA = "0000000000000000000000000000000000000000"

type HistoryPath struct {
	Path   string
	Commit string
}

type HistoryBlob struct {
	BlobSHA string
	Paths   []HistoryPath
}

// HistoryBlobs lists unique file blobs introduced across repository history along
// with every distinct path at which each blob appeared (mapped to the oldest
// commit that introduced it at that path). Submodules (mode 160000) are skipped.
func HistoryBlobs(repoRoot string, maxCommits int) ([]HistoryBlob, error) {
	check := exec.Command("git", "-C", repoRoot, "rev-list", "--all", "--max-count=1")
	checkOut, checkErr := check.Output()
	if checkErr != nil {
		var exitErr *exec.ExitError
		if errors.As(checkErr, &exitErr) && len(bytes.TrimSpace(checkOut)) == 0 {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to inspect git history: %w", checkErr)
	}
	if len(bytes.TrimSpace(checkOut)) == 0 {
		return nil, nil
	}

	args := []string{
		"-C", repoRoot,
		"-c", "core.quotepath=false",
		"log", "--all", "--root", "-m",
		"--raw", "--no-renames", "--no-abbrev",
		"--diff-filter=ACMRT",
		"--format=ENVGUARD_COMMIT:%H",
	}
	if maxCommits > 0 {
		args = append(args, "-n", strconv.Itoa(maxCommits))
	}

	cmd := exec.Command("git", args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to open git log pipe: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("failed to start git log: %w", err)
	}

	// blobSHA -> (path -> oldestCommit)
	byBlob := make(map[string]map[string]string)
	var order []string
	currentCommit := ""

	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 64*1024), 512*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "ENVGUARD_COMMIT:") {
			currentCommit = strings.TrimSpace(strings.TrimPrefix(line, "ENVGUARD_COMMIT:"))
			continue
		}
		if !strings.HasPrefix(line, ":") || currentCommit == "" {
			continue
		}
		meta, filePath, ok := strings.Cut(line, "\t")
		if !ok || filePath == "" {
			continue
		}
		fields := strings.Fields(meta)
		if len(fields) < 5 {
			continue
		}
		newMode := fields[1]
		newSHA := fields[3]
		if newMode == "160000" || newSHA == zeroGitSHA {
			continue
		}

		pathMap, seen := byBlob[newSHA]
		if !seen {
			pathMap = make(map[string]string)
			byBlob[newSHA] = pathMap
			order = append(order, newSHA)
		}
		// git log walks newest-to-oldest, so overwriting records the oldest commit for this path.
		pathMap[filePath] = currentCommit
	}

	scanErr := sc.Err()
	waitErr := cmd.Wait()
	if scanErr != nil {
		return nil, fmt.Errorf("error reading git log output: %w", scanErr)
	}
	if waitErr != nil {
		return nil, fmt.Errorf("git log failed: %w (%s)", waitErr, strings.TrimSpace(stderr.String()))
	}

	result := make([]HistoryBlob, 0, len(order))
	for _, sha := range order {
		pm := byBlob[sha]
		paths := make([]HistoryPath, 0, len(pm))
		for p, c := range pm {
			paths = append(paths, HistoryPath{Path: p, Commit: c})
		}
		sort.Slice(paths, func(i, j int) bool {
			return paths[i].Path < paths[j].Path
		})
		result = append(result, HistoryBlob{
			BlobSHA: sha,
			Paths:   paths,
		})
	}
	return result, nil
}

// ReadBlobsBatch streams the requested blob SHAs through a single `git cat-file --batch`
// process and invokes onBlob for each blob with a size-bounded reader.
func ReadBlobsBatch(repoRoot string, shas []string, onBlob func(sha string, size int64, r io.Reader) error) error {
	if len(shas) == 0 {
		return nil
	}

	cmd := exec.Command("git", "-C", repoRoot, "cat-file", "--batch")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("failed to open cat-file stdin: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("failed to open cat-file stdout: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to start git cat-file: %w", err)
	}

	writeErrCh := make(chan error, 1)
	go func() {
		bw := bufio.NewWriter(stdin)
		for _, sha := range shas {
			if _, err := bw.WriteString(sha + "\n"); err != nil {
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
	var cbErrs []error
	var readErr error

	for range shas {
		header, err := br.ReadString('\n')
		if err != nil {
			readErr = fmt.Errorf("failed reading cat-file header: %w", err)
			break
		}
		fields := strings.Fields(header)
		if len(fields) < 2 {
			readErr = fmt.Errorf("unexpected cat-file header: %q", strings.TrimSpace(header))
			break
		}
		if fields[1] == "missing" {
			continue
		}
		if len(fields) < 3 {
			readErr = fmt.Errorf("malformed cat-file header: %q", strings.TrimSpace(header))
			break
		}
		size, err := strconv.ParseInt(fields[2], 10, 64)
		if err != nil || size < 0 {
			readErr = fmt.Errorf("invalid blob size in cat-file header %q", strings.TrimSpace(header))
			break
		}

		lr := &io.LimitedReader{R: br, N: size}
		if cbErr := onBlob(fields[0], size, lr); cbErr != nil {
			cbErrs = append(cbErrs, cbErr)
		}
		if lr.N > 0 {
			if _, err := io.Copy(io.Discard, lr); err != nil {
				readErr = fmt.Errorf("failed draining blob %s: %w", fields[0], err)
				break
			}
		}
		if _, err := br.ReadByte(); err != nil {
			readErr = fmt.Errorf("failed reading blob terminator for %s: %w", fields[0], err)
			break
		}
	}

	writeErr := <-writeErrCh
	waitErr := cmd.Wait()

	var allErrs []error
	allErrs = append(allErrs, cbErrs...)
	if readErr != nil {
		allErrs = append(allErrs, readErr)
	}
	if writeErr != nil && !errors.Is(writeErr, io.ErrClosedPipe) {
		allErrs = append(allErrs, fmt.Errorf("failed writing to cat-file: %w", writeErr))
	}
	if waitErr != nil {
		allErrs = append(allErrs, fmt.Errorf("git cat-file failed: %w (%s)", waitErr, strings.TrimSpace(stderr.String())))
	}
	return errors.Join(allErrs...)
}
