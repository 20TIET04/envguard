package scanner

import (
	"fmt"
	"math"
	"regexp"
	"strings"
	"unicode"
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
	SecretGroup int
}

type Finding struct {
	File        string   `json:"file"`
	Line        int      `json:"line"`
	RuleID      string   `json:"rule_id"`
	Description string   `json:"description"`
	Match       string   `json:"match"`
	Severity    Severity `json:"severity"`
	FixHint     string   `json:"fix_hint,omitempty"`
	Commit      string   `json:"commit,omitempty"`
}

func DefaultRules() []Rule {
	return []Rule{
		{
			ID:          "AWS-ACCESS-KEY",
			Description: "AWS Access Key ID detected",
			Pattern:     regexp.MustCompile(`\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "AWS-SECRET-KEY",
			Description: "AWS Secret Access Key detected",
			Pattern:     regexp.MustCompile(`(?i)\baws[_-]?secret[_-]?(?:access[_-]?)?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?`),
			Severity:    SeverityCritical,
			SecretGroup: 1,
		},
		{
			ID:          "AZURE-STORAGE-KEY",
			Description: "Azure Storage Account Key detected",
			Pattern:     regexp.MustCompile(`AccountKey=([A-Za-z0-9+/]{86}==)`),
			Severity:    SeverityCritical,
			SecretGroup: 1,
		},
		{
			ID:          "GITHUB-TOKEN",
			Description: "GitHub Personal Access Token detected",
			Pattern:     regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{36,255}|github_pat_[A-Za-z0-9_]{22}_[A-Za-z0-9_]{59})\b`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "GITLAB-TOKEN",
			Description: "GitLab Personal Access Token detected",
			Pattern:     regexp.MustCompile(`\bglpat-[A-Za-z0-9_-]{20,}`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "ANTHROPIC-API-KEY",
			Description: "Anthropic (Claude) API Key detected",
			Pattern:     regexp.MustCompile(`\bsk-ant-api[0-9]{2}-[A-Za-z0-9_-]{20,}`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "OPENAI-API-KEY",
			Description: "OpenAI API Key detected",
			Pattern:     regexp.MustCompile(`\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "GOOGLE-API-KEY",
			Description: "Google / Firebase API Key detected",
			Pattern:     regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}`),
			Severity:    SeverityHigh,
		},
		{
			ID:          "STRIPE-SECRET-KEY",
			Description: "Stripe Live Secret Key detected",
			Pattern:     regexp.MustCompile(`\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "TELEGRAM-BOT-TOKEN",
			Description: "Telegram Bot API Token detected",
			Pattern:     regexp.MustCompile(`\b[0-9]{8,10}:AA[A-Za-z0-9_-]{33}`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "SLACK-TOKEN",
			Description: "Slack API Token detected",
			Pattern:     regexp.MustCompile(`\bxox[baprs]-[0-9]{10,13}-[0-9A-Za-z-]{20,}`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "SLACK-WEBHOOK",
			Description: "Slack Incoming Webhook URL detected",
			Pattern:     regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}`),
			Severity:    SeverityHigh,
		},
		{
			ID:          "DISCORD-WEBHOOK",
			Description: "Discord Webhook URL detected",
			Pattern:     regexp.MustCompile(`https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[A-Za-z0-9_-]{60,}`),
			Severity:    SeverityHigh,
		},
		{
			ID:          "NPM-TOKEN",
			Description: "npm Access Token detected",
			Pattern:     regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "PYPI-TOKEN",
			Description: "PyPI API Token detected",
			Pattern:     regexp.MustCompile(`\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "HUGGINGFACE-TOKEN",
			Description: "Hugging Face Access Token detected",
			Pattern:     regexp.MustCompile(`\bhf_[A-Za-z0-9]{30,}\b`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "SENDGRID-API-KEY",
			Description: "SendGrid API Key detected",
			Pattern:     regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "DIGITALOCEAN-TOKEN",
			Description: "DigitalOcean Access Token detected",
			Pattern:     regexp.MustCompile(`\bdo[por]_v1_[a-f0-9]{64}\b`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "POSTMAN-API-KEY",
			Description: "Postman API Key detected",
			Pattern:     regexp.MustCompile(`\bPMAK-[a-fA-F0-9]{24}-[a-fA-F0-9]{34}\b`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "SHOPIFY-TOKEN",
			Description: "Shopify Access Token detected",
			Pattern:     regexp.MustCompile(`\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "JWT-TOKEN",
			Description: "Hardcoded JSON Web Token (JWT) detected",
			Pattern:     regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`),
			Severity:    SeverityHigh,
		},
		{
			ID:          "DATABASE-URL-SECRET",
			Description: "Database connection string with embedded credentials detected",
			Pattern:     regexp.MustCompile(`(?i)(postgres|postgresql|mysql|mariadb|mongodb(\+srv)?|rediss?|amqp|amqps)://[^:\s"'/]*:[^@\s"'/]+@[^\s"'/]+`),
			Severity:    SeverityCritical,
		},
		{
			ID:          "PRIVATE-KEY",
			Description: "Private Key block detected",
			Pattern:     regexp.MustCompile(`-----BEGIN (RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----`),
			Severity:    SeverityCritical,
		},
	}
}

var (
	suspiciousAssignPattern = regexp.MustCompile(`(?i)\b(?:[A-Za-z0-9_-]*(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|access[_-]?key)[A-Za-z0-9_-]*|(?:[A-Za-z0-9_-]*[_-])?auth(?:[_-][A-Za-z0-9_-]*|(?-i:[A-Z][A-Za-z0-9_-]*))?|[A-Za-z0-9_-]+(?-i:Auth)(?:[_-][A-Za-z0-9_-]*|(?-i:[A-Z][A-Za-z0-9_-]*))?)["']?\s*[:=]\s*["']?([A-Za-z0-9+/=_\-]{20,})["']?`)
	placeholderMarkers      = []string{
		"your_api_key", "your-api-key", "your_secret", "your-secret",
		"your_token", "your-token", "placeholder", "changeme",
		"replace_me", "replace-me", "insert_here", "xxxxxxx",
	}
)

func isLikelyPlaceholder(val string) bool {
	lower := strings.ToLower(val)
	for _, marker := range placeholderMarkers {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func isHexString(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func hasDigitOrUpper(s string) bool {
	for _, r := range s {
		if unicode.IsDigit(r) || unicode.IsUpper(r) {
			return true
		}
	}
	return false
}

func DetectHighEntropySecrets(line string) []string {
	allMatches := suspiciousAssignPattern.FindAllStringSubmatch(line, -1)
	var secrets []string
	seen := make(map[string]bool)

	for _, matches := range allMatches {
		if len(matches) < 2 {
			continue
		}
		val := matches[1]
		if seen[val] || isLikelyPlaceholder(val) {
			continue
		}

		entropy := ShannonEntropy(val)
		isSecret := false
		if isHexString(val) {
			isSecret = len(val) >= 24 && entropy >= 3.2
		} else {
			isSecret = entropy >= 4.1
		}

		if isSecret {
			seen[val] = true
			secrets = append(secrets, val)
		}
	}
	return secrets
}

func DetectHighEntropySecret(line string) (string, bool) {
	secrets := DetectHighEntropySecrets(line)
	if len(secrets) == 0 {
		return "", false
	}
	return secrets[0], true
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
	if len(s) <= 12 {
		return "****"
	}
	if idx := strings.Index(s, "://"); idx != -1 {
		rest := s[idx+3:]
		if atIdx := strings.Index(rest, "@"); atIdx != -1 {
			return s[:idx+3] + "****:****@" + rest[atIdx+1:]
		}
		if strings.HasPrefix(s, "https://hooks.slack.com/services/") {
			return "https://hooks.slack.com/services/****"
		}
		if strings.Contains(s, "/api/webhooks/") {
			if whIdx := strings.Index(s, "/api/webhooks/"); whIdx != -1 {
				return s[:whIdx+len("/api/webhooks/")] + "****"
			}
		}
	}
	if strings.HasPrefix(s, "-----BEGIN ") {
		return "-----BEGIN [REDACTED PRIVATE KEY]-----"
	}
	if len(s) <= 16 {
		return s[:2] + "****" + s[len(s)-2:]
	}
	return s[:4] + "****" + s[len(s)-4:]
}
