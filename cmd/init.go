package cmd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/20TIET04/envguard/internal/gitutil"
	"github.com/spf13/cobra"
)

const managedHookBody = "# Installed by envguard\necho \"Running envguard pre-commit scan...\"\nenvguard scan --staged || exit 1"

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

	if err := rejectSymlinkHooksDir(hooksDir); err != nil {
		return err
	}

	if err := os.MkdirAll(hooksDir, 0755); err != nil {
		return fmt.Errorf("failed to create hooks directory: %w", err)
	}
	if err := rejectSymlinkHooksDir(hooksDir); err != nil {
		return err
	}

	hookPath := filepath.Join(hooksDir, "pre-commit")
	if info, statErr := os.Lstat(hookPath); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("security error: refusing to modify symlinked pre-commit hook at %s", hookPath)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("security error: refusing to modify non-regular pre-commit hook at %s", hookPath)
		}

		existing, readErr := os.ReadFile(hookPath)
		if readErr != nil {
			return fmt.Errorf("failed to read existing pre-commit hook: %w", readErr)
		}

		if !force && isEnvguardHookInstalled(string(existing)) {
			if info.Mode().Perm()&0111 == 0 {
				if err := os.Chmod(hookPath, 0755); err != nil {
					return fmt.Errorf("envguard pre-commit hook at %s is not executable and chmod failed: %w", hookPath, err)
				}
				fmt.Fprintf(out, "\033[33m! envguard pre-commit hook at %s was not executable; restored permissions (0755)\033[0m\n", hookPath)
				return nil
			}
			fmt.Fprintf(out, "\033[32m✓ envguard pre-commit hook is already installed at %s\033[0m\n", hookPath)
			return nil
		}

		if !force {
			if strings.Contains(string(existing), "envguard") {
				return fmt.Errorf("a custom pre-commit hook referencing envguard already exists at %s; verify it is executable and enforces non-zero exits or use --force to replace it", hookPath)
			}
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

	script := shebang + "\n" + managedHookBody + "\n"

	if err := os.WriteFile(hookPath, []byte(script), 0755); err != nil {
		return fmt.Errorf("failed to write pre-commit hook: %w", err)
	}
	if err := os.Chmod(hookPath, 0755); err != nil {
		return fmt.Errorf("failed to set executable permissions on pre-commit hook: %w", err)
	}

	fmt.Fprintf(out, "\033[1m\033[32m✓ Installed envguard pre-commit hook at %s\033[0m\n", hookPath)
	return nil
}

func rejectSymlinkHooksDir(hooksDir string) error {
	cleanHooks := filepath.Clean(hooksDir)
	parentDir := filepath.Dir(cleanHooks)
	if filepath.Base(parentDir) == ".git" {
		if parentInfo, err := os.Lstat(parentDir); err == nil {
			if parentInfo.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("security error: refusing to use symlinked .git directory at %s", parentDir)
			}
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("failed to inspect .git directory %s: %w", parentDir, err)
		}
	}

	info, err := os.Lstat(cleanHooks)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("failed to inspect hooks directory %s: %w", cleanHooks, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("security error: refusing to use symlinked hooks directory at %s", cleanHooks)
	}
	if !info.IsDir() {
		return fmt.Errorf("security error: hooks path %s is not a directory", cleanHooks)
	}
	return nil
}

func backupExistingHook(hookPath string, data []byte, perm os.FileMode) (string, error) {
	if perm == 0 {
		perm = 0644
	}
	backupPath := hookPath + ".bak"
	if _, err := os.Lstat(backupPath); err == nil {
		backupPath = fmt.Sprintf("%s.bak.%d", hookPath, time.Now().UnixNano())
	}
	f, err := os.OpenFile(backupPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return "", fmt.Errorf("failed to back up existing hook: %w", err)
	}
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		return "", fmt.Errorf("failed to back up existing hook: %w", writeErr)
	}
	if closeErr != nil {
		return "", fmt.Errorf("failed to back up existing hook: %w", closeErr)
	}
	return backupPath, nil
}

// isEnvguardHookInstalled returns true only if the hook exactly matches the
// enforcing script generated by envguard (allowing any valid sh shebang).
func isEnvguardHookInstalled(content string) bool {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	normalized = strings.TrimRight(normalized, "\n")
	idx := strings.IndexByte(normalized, '\n')
	if idx == -1 {
		return false
	}
	firstLine := strings.TrimSpace(normalized[:idx])
	if !strings.HasPrefix(firstLine, "#!") {
		return false
	}
	return normalized[idx+1:] == managedHookBody
}

func init() {
	initCmd.Flags().BoolVarP(&forceInit, "force", "f", false, "Overwrite an existing pre-commit hook")
	rootCmd.AddCommand(initCmd)
}
