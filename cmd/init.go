package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/20TIET04/envguard/internal/gitutil"
	"github.com/spf13/cobra"
)

var forceInit bool

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Install envguard as a Git pre-commit hook",
	RunE: func(cmd *cobra.Command, args []string) error {
		cmd.SilenceUsage = true
		return installPreCommitHook(".", forceInit, cmd.OutOrStdout(), cmd.ErrOrStderr())
	},
}

func installPreCommitHook(repoDir string, force bool, out, errOut io.Writer) error {
	if !gitutil.IsGitRepo(repoDir) {
		return fmt.Errorf("current directory is not a git repository (run 'git init' first)")
	}

	if globalHooks, isGlobal := gitutil.GlobalHooksPath(repoDir); isGlobal {
		fmt.Fprintf(errOut, "\033[33mwarning: global core.hooksPath is set to %q; installing here will affect all Git repositories on this machine.\033[0m\n", globalHooks)
		fmt.Fprintf(errOut, "hint: to use repository-local hooks instead, run: git config --local core.hooksPath .git/hooks\n")
	}

	hooksDir, err := gitutil.HooksDir(repoDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(hooksDir, 0755); err != nil {
		return fmt.Errorf("failed to create hooks directory: %w", err)
	}

	hookPath := filepath.Join(hooksDir, "pre-commit")
	if info, statErr := os.Stat(hookPath); statErr == nil {
		existing, readErr := os.ReadFile(hookPath)
		if readErr != nil {
			return fmt.Errorf("failed to read existing pre-commit hook: %w", readErr)
		}

		if !force && isEnvguardHookInstalled(string(existing)) {
			fmt.Fprintf(out, "\033[32m✓ envguard pre-commit hook is already installed at %s\033[0m\n", hookPath)
			return nil
		}

		if !force {
			return fmt.Errorf("a pre-commit hook already exists at %s (use --force to overwrite)", hookPath)
		}

		backupPath, backupErr := backupExistingHook(hookPath, existing, info.Mode().Perm())
		if backupErr != nil {
			return backupErr
		}
		fmt.Fprintf(out, "Backed up existing pre-commit hook to %s\n", backupPath)
	} else if !os.IsNotExist(statErr) {
		return fmt.Errorf("failed to inspect existing pre-commit hook: %w", statErr)
	}

	shebang := "#!/bin/sh"
	if prefix := os.Getenv("PREFIX"); prefix != "" {
		termuxSh := filepath.Join(prefix, "bin", "sh")
		if _, err := os.Stat(termuxSh); err == nil {
			shebang = "#!" + termuxSh
		}
	}

	script := shebang + "\n# Installed by envguard\necho \"Running envguard pre-commit scan...\"\nenvguard scan --staged || exit 1\n"

	if err := os.WriteFile(hookPath, []byte(script), 0755); err != nil {
		return fmt.Errorf("failed to write pre-commit hook: %w", err)
	}
	if err := os.Chmod(hookPath, 0755); err != nil {
		return fmt.Errorf("failed to set executable permissions on pre-commit hook: %w", err)
	}

	fmt.Fprintf(out, "\033[1m\033[32m✓ Installed envguard pre-commit hook at %s\033[0m\n", hookPath)
	return nil
}

func backupExistingHook(hookPath string, data []byte, perm os.FileMode) (string, error) {
	if perm == 0 {
		perm = 0644
	}
	backupPath := hookPath + ".bak"
	if _, err := os.Stat(backupPath); err == nil {
		backupPath = fmt.Sprintf("%s.bak.%d", hookPath, time.Now().UnixNano())
	}
	if err := os.WriteFile(backupPath, data, perm); err != nil {
		return "", fmt.Errorf("failed to back up existing hook: %w", err)
	}
	return backupPath, nil
}

type shellSegment struct {
	cmd    string
	nextOp string
}

func isEnvguardHookInstalled(content string) bool {
	lines := strings.Split(content, "\n")
	hasSetE := false
	foundEnforcing := false
	foundLineHasExplicitExit := false
	foundLineIdx := -1

	for idx, rawLine := range lines {
		line := strings.TrimSpace(stripShellComment(rawLine))
		if line == "" {
			continue
		}
		segs := parseShellSegments(line)
		for i, seg := range segs {
			if segmentEnablesErrexit(seg.cmd) {
				hasSetE = true
			}
			if !segmentRunsEnvguardStaged(seg.cmd) {
				continue
			}

			switch seg.nextOp {
			case "|", "&":
				// Pipe or backgrounding swallows the exit status in /bin/sh.
				continue
			case "||":
				if i+1 < len(segs) && segmentExitsNonZero(segs[i+1].cmd) {
					foundEnforcing = true
					foundLineHasExplicitExit = true
					foundLineIdx = idx
				}
				continue
			case ";":
				if i+1 < len(segs) && !hasSetE && segmentMasksStatus(segs[i+1].cmd) {
					continue
				}
				foundEnforcing = true
				foundLineIdx = idx
			default:
				foundEnforcing = true
				foundLineIdx = idx
			}
		}
	}

	if !foundEnforcing {
		return false
	}

	// If envguard was invoked without `|| exit 1` and without `set -e`, a subsequent
	// unconditional `exit 0`, `true`, or `:` masks its non-zero exit code.
	if !hasSetE && !foundLineHasExplicitExit && foundLineIdx >= 0 {
		for idx := foundLineIdx + 1; idx < len(lines); idx++ {
			line := strings.TrimSpace(stripShellComment(lines[idx]))
			if line == "" {
				continue
			}
			segs := parseShellSegments(line)
			if len(segs) > 0 && segmentMasksStatus(segs[len(segs)-1].cmd) {
				return false
			}
		}
	}

	return true
}

func segmentEnablesErrexit(seg string) bool {
	fields := strings.Fields(seg)
	if len(fields) < 2 || fields[0] != "set" {
		return false
	}
	for i := 1; i < len(fields); i++ {
		f := fields[i]
		if f == "-o" && i+1 < len(fields) && fields[i+1] == "errexit" {
			return true
		}
		if strings.HasPrefix(f, "-") && !strings.HasPrefix(f, "--") && strings.ContainsRune(f[1:], 'e') {
			return true
		}
	}
	return false
}

func segmentExitsNonZero(seg string) bool {
	fields := strings.Fields(strings.Trim(seg, "(){} "))
	if len(fields) == 0 {
		return false
	}
	if fields[0] == "false" {
		return true
	}
	if fields[0] == "exit" || fields[0] == "return" {
		if len(fields) == 1 {
			return true
		}
		code := strings.Trim(fields[1], "\"'")
		if code == "$?" {
			return true
		}
		n, err := strconv.Atoi(code)
		return err == nil && n != 0
	}
	return false
}

func segmentMasksStatus(seg string) bool {
	fields := strings.Fields(strings.Trim(seg, "(){} "))
	if len(fields) == 0 {
		return false
	}
	if fields[0] == "true" || fields[0] == ":" {
		return true
	}
	if (fields[0] == "exit" || fields[0] == "return") && len(fields) >= 2 {
		code := strings.Trim(fields[1], "\"'")
		return code == "0"
	}
	return false
}

func stripShellComment(line string) string {
	inSingle := false
	inDouble := false
	escaped := false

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
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if ch == '#' && !inSingle && !inDouble {
			if i == 0 {
				return ""
			}
			prev := line[i-1]
			if prev == ' ' || prev == '\t' || prev == ';' || prev == '&' || prev == '|' {
				return line[:i]
			}
		}
	}
	return line
}

func parseShellSegments(line string) []shellSegment {
	var segments []shellSegment
	var cur strings.Builder
	inSingle := false
	inDouble := false
	escaped := false

	flush := func(op string) {
		if s := strings.TrimSpace(cur.String()); s != "" {
			segments = append(segments, shellSegment{cmd: s, nextOp: op})
		}
		cur.Reset()
	}

	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && !inSingle {
			cur.WriteByte(ch)
			escaped = true
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			cur.WriteByte(ch)
			continue
		}
		if !inSingle && !inDouble {
			if ch == ';' {
				flush(";")
				continue
			}
			if ch == '&' || ch == '|' {
				op := string(ch)
				if i+1 < len(line) && line[i+1] == ch {
					op = op + op
					i++
				}
				flush(op)
				continue
			}
		}
		cur.WriteByte(ch)
	}
	flush("")
	return segments
}

func segmentRunsEnvguardStaged(seg string) bool {
	fields := strings.Fields(seg)
	for len(fields) > 0 {
		f := fields[0]
		if f == "exec" || isEnvAssignment(f) {
			fields = fields[1:]
			continue
		}
		break
	}
	if len(fields) < 3 {
		return false
	}

	cmdName := strings.Trim(fields[0], "\"'")
	base := filepath.Base(cmdName)
	if base != "envguard" && base != "envguard.exe" {
		return false
	}

	hasScan := false
	hasStaged := false
	for _, arg := range fields[1:] {
		clean := strings.Trim(arg, "\"'")
		if clean == "scan" {
			hasScan = true
		}
		if clean == "--staged" || clean == "--staged=true" {
			hasStaged = true
		}
	}
	return hasScan && hasStaged
}

func isEnvAssignment(tok string) bool {
	idx := strings.IndexByte(tok, '=')
	if idx <= 0 {
		return false
	}
	for i := 0; i < idx; i++ {
		c := tok[i]
		if !(c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (i > 0 && c >= '0' && c <= '9')) {
			return false
		}
	}
	return true
}

func init() {
	initCmd.Flags().BoolVarP(&forceInit, "force", "f", false, "Overwrite an existing pre-commit hook")
	rootCmd.AddCommand(initCmd)
}
