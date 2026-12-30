package cmd

import (
	"fmt"

	"github.com/20TIET04/envguard/internal/output"
	"github.com/20TIET04/envguard/internal/sanitize"
	"github.com/20TIET04/envguard/internal/scanner"
	"github.com/spf13/cobra"
)

var (
	stagedOnly    bool
	scanHistory   bool
	maxCommits    int
	noIgnore      bool
	jsonOutput    bool
	sarifOutput   bool
	sarifFilePath string
	failOn        string
	baselinePath  string
	writeBaseline string
)

func renderFindings(findings []scanner.Finding) error {
	if sarifFilePath != "" {
		if err := output.WriteSARIFFile(sarifFilePath, findings, Version); err != nil {
			return err
		}
		return nil
	}
	if sarifOutput {
		if err := output.PrintSARIF(findings, Version); err != nil {
			return fmt.Errorf("failed to encode sarif: %w", err)
		}
		return nil
	}
	if jsonOutput {
		if err := output.PrintJSON(findings); err != nil {
			return fmt.Errorf("failed to encode json: %w", err)
		}
		return nil
	}
	output.PrintFindings(findings)
	return nil
}

var scanCmd = &cobra.Command{
	Use:   "scan [directory]",
	Short: "Scan a directory, staged files, or Git history for secrets and config issues",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		cmd.SilenceUsage = false
		if jsonOutput && (sarifOutput || sarifFilePath != "") {
			return fmt.Errorf("cannot use --json with --sarif or --sarif-file")
		}
		if stagedOnly && scanHistory {
			return fmt.Errorf("cannot use --staged and --history together")
		}
		if baselinePath != "" && writeBaseline != "" {
			return fmt.Errorf("cannot use --baseline and --write-baseline together")
		}
		if maxCommits < 0 {
			return fmt.Errorf("--max-commits must be 0 or greater")
		}
		minSeverity, err := scanner.ParseSeverity(failOn)
		if err != nil {
			return err
		}
		cmd.SilenceUsage = true

		target := "."
		if len(args) == 1 {
			target = args[0]
		}

		var findings []scanner.Finding
		switch {
		case scanHistory:
			findings, err = scanner.ScanHistoryWithOptions(target, scanner.HistoryOptions{
				MaxCommits: maxCommits,
				NoIgnore:   noIgnore,
				WarnWriter: cmd.ErrOrStderr(),
			})
		case stagedOnly:
			findings, err = scanner.ScanStagedWithOptions(target, scanner.ScanOptions{
				NoIgnore:   noIgnore,
				WarnWriter: cmd.ErrOrStderr(),
			})
		default:
			findings, err = scanner.ScanDirWithOptions(target, scanner.ScanOptions{
				NoIgnore:   noIgnore,
				WarnWriter: cmd.ErrOrStderr(),
			})
		}
		if err != nil {
			if jsonOutput || sarifOutput || sarifFilePath != "" || len(findings) > 0 {
				_ = renderFindings(findings)
			}
			return fmt.Errorf("scan failed: %w", err)
		}

		if writeBaseline != "" {
			if err := scanner.WriteBaseline(writeBaseline, findings); err != nil {
				return err
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "✓ Wrote baseline with %d finding(s) to %s\n", len(findings), sanitize.TerminalText(writeBaseline))
			return nil
		}

		if baselinePath != "" {
			baseline, bErr := scanner.LoadBaseline(baselinePath)
			if bErr != nil {
				return bErr
			}
			findings = scanner.FilterWithBaseline(findings, baseline)
		}

		if err := renderFindings(findings); err != nil {
			return err
		}

		minRank := scanner.SeverityRank(minSeverity)
		for _, f := range findings {
			if scanner.SeverityRank(f.Severity) >= minRank {
				return &ExitError{Code: ExitCodeFindings, Silent: true}
			}
		}
		return nil
	},
}

func init() {
	scanCmd.Flags().BoolVar(&stagedOnly, "staged", false, "Scan only git staged files (useful for pre-commit hooks)")
	scanCmd.Flags().BoolVar(&scanHistory, "history", false, "Scan Git commit history for leaked secrets and .env files")
	scanCmd.Flags().IntVar(&maxCommits, "max-commits", 0, "Maximum number of commits to inspect with --history (0 = all)")
	scanCmd.Flags().BoolVar(&noIgnore, "no-ignore", false, "Disable .envguardignore rules and inline envguard:ignore comments during the scan")
	scanCmd.Flags().BoolVar(&jsonOutput, "json", false, "Output findings in JSON format for CI/CD pipelines")
	scanCmd.Flags().BoolVar(&sarifOutput, "sarif", false, "Output findings in SARIF 2.1.0 format for GitHub Code Scanning")
	scanCmd.Flags().StringVar(&sarifFilePath, "sarif-file", "", "Write SARIF 2.1.0 output atomically to a regular file (rejecting symlinks)")
	scanCmd.Flags().StringVar(&failOn, "fail-on", "medium", "Minimum severity to fail with exit code 1 (medium, high, critical)")
	scanCmd.Flags().StringVar(&baselinePath, "baseline", "", "Path to a baseline JSON file to suppress known findings")
	scanCmd.Flags().StringVar(&writeBaseline, "write-baseline", "", "Write current findings as a baseline JSON file and exit 0")
	rootCmd.AddCommand(scanCmd)
}
