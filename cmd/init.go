package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/20TIET04/envguard/internal/gitutil"
	"github.com/spf13/cobra"
)

var forceInit bool

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Install envguard as a Git pre-commit hook",
	RunE: func(cmd *cobra.Command, args []string) error {
		if !gitutil.IsGitRepo(".") {
			return fmt.Errorf("current directory is not a git repository (run 'git init' first)")
		}

		hooksDir, err := gitutil.HooksDir(".")
		if err != nil {
			return err
		}
		if err := os.MkdirAll(hooksDir, 0755); err != nil {
			return fmt.Errorf("failed to create hooks directory: %w", err)
		}

		hookPath := filepath.Join(hooksDir, "pre-commit")
		if existing, err := os.ReadFile(hookPath); err == nil {
			if strings.Contains(string(existing), "envguard scan --staged") {
				fmt.Printf("\033[32m✓ envguard pre-commit hook is already installed at %s\033[0m\n", hookPath)
				return nil
			}
			if !forceInit {
				return fmt.Errorf("a pre-commit hook already exists at %s (use --force to overwrite)", hookPath)
			}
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

		fmt.Printf("\033[1m\033[32m✓ Installed envguard pre-commit hook at %s\033[0m\n", hookPath)
		return nil
	},
}

func init() {
	initCmd.Flags().BoolVarP(&forceInit, "force", "f", false, "Overwrite an existing pre-commit hook")
	rootCmd.AddCommand(initCmd)
}
