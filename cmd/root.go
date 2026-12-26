package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

var rootCmd = &cobra.Command{
	Use:           "envguard",
	Short:         "CLI tool to scan for leaked secrets and config hygiene issues",
	Long:          "envguard scans your repository for exposed API keys, credentials, and misconfigured environment files before you push to GitHub.",
	SilenceErrors: true,
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
