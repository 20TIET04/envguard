package cmd

import (
	"fmt"
	"os"

	"github.com/20TIET04/envguard/internal/output"
	"github.com/20TIET04/envguard/internal/scanner"
	"github.com/spf13/cobra"
)

var (
	stagedOnly bool
	jsonOutput bool
	failOn     string
)

var scanCmd = &cobra.Command{
	Use:   "scan [directory]",
	Short: "Scan a directory or staged files for secrets and config issues",
	Args:  cobra.MaximumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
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
				if jsonOutput {
					_ = output.PrintJSON(findings)
				} else {
					output.PrintFindings(findings)
				}
			}
			return fmt.Errorf("scan failed: %w", err)
		}

		if jsonOutput {
			if err := output.PrintJSON(findings); err != nil {
				return fmt.Errorf("failed to encode json: %w", err)
			}
		} else {
			output.PrintFindings(findings)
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
	scanCmd.Flags().StringVar(&failOn, "fail-on", "medium", "Minimum severity to fail with exit code 1 (medium, high, critical)")
	rootCmd.AddCommand(scanCmd)
}
