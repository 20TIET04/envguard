package scanner

import (
	"fmt"
	"math"
	"regexp"
	"strings"
)

type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
)

func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 3
	case SeverityHigh:
		return 2
	case SeverityMedium:
		return 1
	default:
		return 0
	}
}

func ParseSeverity(s string) (Severity, error) {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "MEDIUM":
		return SeverityMedium, nil
	case "HIGH":
		return SeverityHigh, nil
	case "CRITICAL":
		return SeverityCritical, nil
	default:
		return "", fmt.Errorf("invalid severity %q (must be medium, high, or critical)", s)
	}
}

type Rule struct {
	ID          string
	Description string
	Pattern     *regexp.Regexp
	Severity    Severity
}

type Finding struct {
	File        string   `json:"file"`
	Line        int      `json:"line"`
	RuleID      string   `json:"rule_id"`
	Description string   `json:"description"`
	Match       string   `json:"match"`
	Severity    Severity `json:"severity"`
	FixHint     string   `json:"fix_hint,omitempty"`
}

func DefaultRules() []Rule {
	return []Rule{
		{
			ID:          "AWS-ACCESS-KEY",
			Description: "AWS Access Key ID detected",
			Pattern:     regexp.MustCompile(`AKIA[0-9A-Z]{16}`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "GITHUB-TOKEN",
			Description: "GitHub Personal Access Token detected",
			Pattern:     regexp.MustCompile(`gh[pousr]_[A-Za-z0-9_]{36,255}|github_pat_[A-Za-z0-9_]{22}_[A-Za-z0-9_]{59}`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "ANTHROPIC-API-KEY",
			Description: "Anthropic (Claude) API Key detected",
			Pattern:     regexp.MustCompile(`sk-ant-api[0-9]{2}-[A-Za-z0-9_-]{20,}`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "OPENAI-API-KEY",
			Description: "OpenAI API Key detected",
			Pattern:     regexp.MustCompile(`sk-(proj-)?[A-Za-z0-9_-]{32,}`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "GOOGLE-API-KEY",
			Description: "Google / Firebase API Key detected",
			Pattern:     regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`),
			Severity:    SeverityHigh,
		},
		{
			ID:          "STRIPE-SECRET-KEY",
			Description: "Stripe Live Secret Key detected",
			Pattern:     regexp.MustCompile(`(sk|rk)_live_[0-9a-zA-Z]{24,}`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "TELEGRAM-BOT-TOKEN",
			Description: "Telegram Bot API Token detected",
			Pattern:     regexp.MustCompile(`\b[0-9]{8,10}:AA[A-Za-z0-9_-]{33}\b`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "SLACK-TOKEN",
			Description: "Slack API Token detected",
			Pattern:     regexp.MustCompile(`xox[baprs]-[0-9]{10,13}-[0-9A-Za-z-]{20,}`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "DATABASE-URL-SECRET",
			Description: "Database connection string with embedded credentials detected",
			Pattern:     regexp.MustCompile(`(?i)(postgres|postgresql|mysql|mongodb(\+srv)?|redis)://[^:\s"'/]+:[^@\s"'/]+@[^\s"'/]+`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "PRIVATE-KEY",
			Description: "Private Key block detected",
			Pattern:     regexp.MustCompile(`-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`),
			Severity:    SeverityCritical,
		},
	}
}

var suspiciousAssignPattern = regexp.MustCompile(`(?i)(api[_-]?key|secret|token|password|passwd|auth)\s*[:=]\s*["']?([A-Za-z0-9+/=_\-]{20,})["']?`)

func DetectHighEntropySecret(line string) (string, bool) {
	allMatches := suspiciousAssignPattern.FindAllStringSubmatch(line, -1)
	for _, matches := range allMatches {
		if len(matches) < 3 {
			continue
		}
		val := matches[2]
		if ShannonEntropy(val) >= 4.2 {
			return val, true
		}
	}
	return "", false
}

func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	freq := make(map[rune]float64)
	var total float64
	for _, r := range s {
		freq[r]++
		total++
	}

	var entropy float64
	for _, count := range freq {
		p := count / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}

func Redact(secret string) string {
	s := strings.TrimSpace(secret)
	if len(s) <= 8 {
		return "****"
	}
	if idx := strings.Index(s, "://"); idx != -1 {
		if atIdx := strings.Index(s[idx+3:], "@"); atIdx != -1 {
			return s[:idx+3] + "****:****@" + s[idx+3+atIdx+1:]
		}
	}
	return s[:4] + "****" + s[len(s)-4:]
}
