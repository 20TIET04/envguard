package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/20TIET04/envguard/internal/sanitize"
	"github.com/spf13/cobra"
)

const (
	// ExitCodeOK indicates the command succeeded with no actionable findings.
	ExitCodeOK = 0
	// ExitCodeFindings indicates the scan completed and found secrets or hygiene issues.
	ExitCodeFindings = 1
	// ExitCodeError indicates an operational, input, I/O, or Git error.
	ExitCodeError = 2
)

// ExitError carries an explicit process exit code. When Silent is true,
// Execute does not print an extra message to stderr.
type ExitError struct {
	Code   int
	Err    error
	Silent bool
}

func (e *ExitError) Error() string {
	if e.Err != nil {
		return e.Err.Error()
	}
	return fmt.Sprintf("exit status %d", e.Code)
}

func (e *ExitError) Unwrap() error {
	return e.Err
}

var rootCmd = &cobra.Command{
	Use:           "envguard",
	Short:         "CLI tool to scan for leaked secrets and config hygiene issues",
	Long:          "envguard scans your repository for exposed API keys, credentials, and misconfigured environment files before you push to GitHub.",
	SilenceErrors: true,
}

// Run executes the root command and returns the appropriate process exit code.
func Run() int {
	err := rootCmd.Execute()
	if err == nil {
		return ExitCodeOK
	}
	var exitErr *ExitError
	if errors.As(err, &exitErr) {
		if !exitErr.Silent && exitErr.Err != nil {
			fmt.Fprintln(os.Stderr, sanitize.TerminalText(exitErr.Err.Error()))
		}
		return exitErr.Code
	}
	fmt.Fprintln(os.Stderr, sanitize.TerminalText(err.Error()))
	return ExitCodeError
}

func Execute() {
	os.Exit(Run())
}
