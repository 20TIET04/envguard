package cmd

import (
	"fmt"
	"os"

	"github.com/20TIET04/envguard/internal/output"
	"github.com/20TIET04/envguard/internal/scanner"
	"github.com/spf13/cobra"
)

const appVersion = "1.2.0"

var (
	stagedOnly  bool
	jsonOutput  bool
	sarifOutput bool
	failOn      string
)

func renderFindings(findings []scanner.Finding) error {
	if sarifOutput {
		if err := output.PrintSARIF(findings, appVersion); err != nil {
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
	Short: "Scan a directory or staged files for secrets and config issues",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if jsonOutput && sarifOutput {
			return fmt.Errorf("cannot use --json and --sarif together")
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
		if stagedOnly {
			findings, err = scanner.ScanStaged(target)
		} else {
			findings, err = scanner.ScanDir(target)
		}
		if err != nil {
			if len(findings) > 0 {
				_ = renderFindings(findings)
			}
			return fmt.Errorf("scan failed: %w", err)
		}

		if err := renderFindings(findings); err != nil {
			return err
		}

		minRank := scanner.SeverityRank(minSeverity)
		for _, f := range findings {
			if scanner.SeverityRank(f.Severity) >= minRank {
				os.Exit(1)
			}
		}
		return nil
	},
}

func init() {
	scanCmd.Flags().BoolVar(&stagedOnly, "staged", false, "Scan only git staged files (useful for pre-commit hooks)")
	scanCmd.Flags().BoolVar(&jsonOutput, "json", false, "Output findings in JSON format for CI/CD pipelines")
	scanCmd.Flags().BoolVar(&sarifOutput, "sarif", false, "Output findings in SARIF 2.1.0 format for GitHub Code Scanning")
	scanCmd.Flags().StringVar(&failOn, "fail-on", "medium", "Minimum severity to fail with exit code 1 (medium, high, critical)")
	rootCmd.AddCommand(scanCmd)
}
