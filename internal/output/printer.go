package output

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/20TIET04/envguard/internal/scanner"
)

const (
	colorReset  = "\033[0m"
	colorRed    = "\033[31m"
	colorYellow = "\033[33m"
	colorGreen  = "\033[32m"
	colorCyan   = "\033[36m"
	colorBold   = "\033[1m"
)

type jsonReport struct {
	Total    int               `json:"total"`
	Findings []scanner.Finding `json:"findings"`
}

func PrintJSON(findings []scanner.Finding) error {
	if findings == nil {
		findings = []scanner.Finding{}
	}
	report := jsonReport{
		Total:    len(findings),
		Findings: findings,
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func PrintFindings(findings []scanner.Finding) {
	if len(findings) == 0 {
		fmt.Printf("%s%s✓ No secrets or config hygiene issues found. Safe to push!%s\n", colorBold, colorGreen, colorReset)
		return
	}

	fmt.Printf("%s%s✗ Found %d issue(s):%s\n\n", colorBold, colorRed, len(findings), colorReset)

	for i, f := range findings {
		sevColor := colorYellow
		if f.Severity == scanner.SeverityCritical || f.Severity == scanner.SeverityHigh {
			sevColor = colorRed
		}

		location := f.File
		if f.Line > 0 {
			location = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		if f.Commit != "" {
			short := f.Commit
			if len(short) > 8 {
				short = short[:8]
			}
			location = fmt.Sprintf("%s @ %s", location, short)
		}

		fmt.Printf("%d. [%s%s%s] %s%s%s (%s)\n", i+1, sevColor, f.Severity, colorReset, colorBold, f.RuleID, colorReset, location)
		fmt.Printf("   Detail : %s\n", f.Description)
		fmt.Printf("   Match  : %s%s%s\n", colorCyan, f.Match, colorReset)
		if f.FixHint != "" {
			fmt.Printf("   Fix    : %s\n", f.FixHint)
		}
		fmt.Println()
	}
}
