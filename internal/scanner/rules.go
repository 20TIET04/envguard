package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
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
	secretHash  string
}

func hashSecret(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

var compiledDefaultRules = []Rule{
	{
		ID:          "AWS-ACCESS-KEY",
		Description: "AWS Access Key ID detected",
		Pattern:     regexp.MustCompile(`\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`),
		Severity:    SeverityCritical,
	},
	{
		ID:          "AWS-SECRET-KEY",
		Description: "AWS Secret Access Key detected",
		Pattern:     regexp.MustCompile(`(?i)\baws[_-]?secret[_-]?(?:access[_-]?)?key(?:"""|'''|["'\x60])?\s*(?::=|:|=)\s*(?:"""|'''|["'\x60])?([A-Za-z0-9/+=]{40})(?:"""|'''|["'\x60])?`),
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
		ID:          "STRIPE-WEBHOOK-SECRET",
		Description: "Stripe Webhook Signing Secret detected",
		Pattern:     regexp.MustCompile(`\bwhsec_[A-Za-z0-9]{24,}\b`),
		Severity:    SeverityCritical,
	},
	{
		ID:          "TWILIO-API-KEY",
		Description: "Twilio API Key SID detected",
		Pattern:     regexp.MustCompile(`\bSK[0-9a-fA-F]{32}\b`),
		Severity:    SeverityHigh,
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
		ID:          "LINEAR-API-KEY",
		Description: "Linear API Key detected",
		Pattern:     regexp.MustCompile(`\blin_api_[A-Za-z0-9]{40}\b`),
		Severity:    SeverityCritical,
	},
	{
		ID:          "PLANETSCALE-TOKEN",
		Description: "PlanetScale Token or Database Password detected",
		Pattern:     regexp.MustCompile(`\bpscale_(?:tkn|oauth|pw)_[A-Za-z0-9_-]{32,64}\b`),
		Severity:    SeverityCritical,
	},
	{
		ID:          "SUPABASE-TOKEN",
		Description: "Supabase Access Token or Secret API Key detected",
		Pattern:     regexp.MustCompile(`\b(?:sbp_[a-f0-9]{40}|sb_secret_[A-Za-z0-9_-]{24,64})\b`),
		Severity:    SeverityCritical,
	},
	{
		ID:          "GROQ-API-KEY",
		Description: "Groq API Key detected",
		Pattern:     regexp.MustCompile(`\bgsk_[A-Za-z0-9]{48,64}\b`),
		Severity:    SeverityCritical,
	},
	{
		ID:          "DOPPLER-TOKEN",
		Description: "Doppler API or Service Token detected",
		Pattern:     regexp.MustCompile(`\bdp\.(?:pt|st|sa|scim|audit)\.[A-Za-z0-9]{40,44}\b`),
		Severity:    SeverityCritical,
	},
	{
		ID:          "GRAFANA-TOKEN",
		Description: "Grafana API or Service Account Token detected",
		Pattern:     regexp.MustCompile(`\b(?:glsa_[A-Za-z0-9]{32}_[a-fA-F0-9]{8}\b|glc_eyJ[A-Za-z0-9+/_-]{20,}={0,2})`),
		Severity:    SeverityCritical,
	},
	{
		ID:          "JWT-TOKEN",
		Description: "Hardcoded JSON Web Token (JWT) detected",
		Pattern:     regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`),
		Severity:    SeverityHigh,
	},
	{
		ID:          "AUTH-HEADER-SECRET",
		Description: "Hardcoded Authorization header credential detected",
		Pattern:     regexp.MustCompile(`(?i)\bAuthorization(?:"""|'''|["'\x60])?\s*(?::=|:|=)\s*(?:"""|'''|["'\x60])?((?:Bearer\s+[A-Za-z0-9._~+/=-]{20,}|Basic\s+[A-Za-z0-9+/]{16,}={0,2}))`),
		Severity:    SeverityHigh,
		SecretGroup: 1,
	},
	{
		ID:          "DATABASE-URL-SECRET",
		Description: "Database connection string with embedded credentials detected",
		Pattern:     regexp.MustCompile(`(?i)(postgres|postgresql|mysql|mariadb|mongodb(\+srv)?|rediss?|amqp|amqps)://[^:\s"',;/]*:[^@\s"',;]+@[^\s"',;)}\]]+`),
		Severity:    SeverityCritical,
	},
	{
		ID:          "PRIVATE-KEY",
		Description: "Private Key block detected",
		Pattern:     regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----`),
		Severity:    SeverityCritical,
	},
}

func DefaultRules() []Rule {
	out := make([]Rule, len(compiledDefaultRules))
	copy(out, compiledDefaultRules)
	return out
}

var (
	suspiciousAssignPattern = regexp.MustCompile(`(?i)\b(?:[A-Za-z0-9_-]*(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|access[_-]?key|encryption[_-]?key|signing[_-]?key|master[_-]?key|credential)[A-Za-z0-9_-]*|(?:[A-Za-z0-9_-]*[_-])?auth(?:[_-][A-Za-z0-9_-]*|(?-i:[A-Z][A-Za-z0-9_-]*))?|[A-Za-z0-9_-]+(?-i:Auth)(?:[_-][A-Za-z0-9_-]*|(?-i:[A-Z][A-Za-z0-9_-]*))?)(?:"""|'''|["'\x60])?\s*(?::=|:|=)\s*(?:"""|'''|["'\x60])?([A-Za-z0-9+/=_\-!@#$%^&*~?.]{16,})(?:"""|'''|["'\x60])?`)
	placeholderMarkers      = []string{
		"your_api_key", "your-api-key", "your_secret", "your-secret",
		"your_token", "your-token", "your_password", "your-password",
		"placeholder", "replace_me", "replace-me",
		"insert_here",
	}
	// Delimited match keeps S3cr3tplaceholder!9 flagged. Group 1 captures only the
	// marker text so surrounding delimiters remain available when stripping adjacent markers.
	delimitedPlaceholderPattern = regexp.MustCompile(
		`(?i)(?:^|[_\-./:\s])((?:your[_-]api[_-]key|your[_-]secret|your[_-]token|your[_-]password|placeholder|replace[_-]me|insert_here))(?:$|[_\-./:\s])`,
	)
)

func isRepeatedX(s string) bool {
	if len(s) < 8 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != 'x' {
			return false
		}
	}
	return true
}

func isExactPlaceholder(val string) bool {
	lower := strings.ToLower(strings.TrimSpace(val))
	if lower == "" {
		return false
	}
	if isRepeatedX(lower) {
		return true
	}
	for _, marker := range placeholderMarkers {
		if lower == marker {
			return true
		}
	}
	return false
}

// nonPlaceholderChunks strips all delimited placeholder markers from v (after
// stripping any known provider token prefix so prefixes like "pscale_tkn_" or
// "glc_eyJ" are not mistaken for random secret material) and returns the
// remaining trimmed non-empty chunks alongside whether any marker matched.
func nonPlaceholderChunks(v string) ([]string, bool) {
	if body := stripProviderTokenPrefix(v); body != v {
		if chunks, ok := extractNonPlaceholderChunks(body); ok {
			return chunks, true
		}
	}
	return extractNonPlaceholderChunks(v)
}

func extractNonPlaceholderChunks(v string) ([]string, bool) {
	cur := v
	matched := false
	for {
		loc := delimitedPlaceholderPattern.FindStringSubmatchIndex(cur)
		if loc == nil {
			break
		}
		matched = true
		cur = cur[:loc[2]] + "\x00" + cur[loc[3]:]
	}
	if !matched {
		return nil, false
	}
	rawParts := strings.Split(cur, "\x00")
	chunks := make([]string, 0, len(rawParts))
	for _, part := range rawParts {
		trimmed := strings.Trim(part, "_-./: \t\r\n")
		if trimmed != "" {
			chunks = append(chunks, trimmed)
		}
	}
	return chunks, true
}

func hasDigitAndHexLetter(s string) bool {
	hasDigit, hasHexLetter := false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			hasDigit = true
		} else if (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			hasHexLetter = true
		}
	}
	return hasDigit && hasHexLetter
}

func chunkLooksLikeRealSecret(s string) bool {
	if len(s) == 0 || isSlugLikeIdentifier(s) {
		return false
	}
	if hasHighEntropyHexSegment(s) {
		return true
	}
	if isHexString(s) {
		return len(s) >= 24 && hasDigitAndHexLetter(s) && ShannonEntropy(s) >= 3.2
	}
	if len(s) >= 12 && hasRandomSegment(s) {
		return true
	}
	if len(s) < 16 {
		return false
	}
	entropy := ShannonEntropy(s)
	classes, hasSpecial := charClassCount(s)
	if len(s) < 20 {
		return classes >= 3 && (hasSpecial || entropy >= 3.8) && entropy >= 3.6
	}
	if hasSpecial && classes >= 3 {
		return entropy >= 3.6
	}
	return entropy >= 4.1
}

func hasRealSecretRemainder(chunks []string) bool {
	nonSlug := make([]string, 0, len(chunks))
	for _, c := range chunks {
		if isSlugLikeIdentifier(c) {
			continue
		}
		if chunkLooksLikeRealSecret(c) {
			return true
		}
		nonSlug = append(nonSlug, c)
	}
	if len(nonSlug) > 1 {
		if chunkLooksLikeRealSecret(strings.Join(nonSlug, "")) {
			return true
		}
	}
	return false
}

func isLikelyPlaceholder(val string) bool {
	v := strings.TrimSpace(val)
	if v == "" {
		return false
	}
	if isRepeatedX(strings.ToLower(v)) {
		return true
	}
	chunks, hasMarker := nonPlaceholderChunks(v)
	if !hasMarker {
		return false
	}
	return !hasRealSecretRemainder(chunks)
}

// templateReferencePatterns describe explicit, balanced template/variable
// references. A value is only treated as a template when it matches one of
// these patterns in its ENTIRETY; values that merely contain "{{", "${" or
// "}}" somewhere (e.g. real passwords like "Pass{{123!") are not templates.
var templateReferencePatterns = []*regexp.Regexp{
	regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_.]*\}$`),   // ${VAR} (no ':' or '-' so ${VAR:-Default} / ${VAR-Default} are still flagged)
	regexp.MustCompile(`^\{\{\s*[A-Za-z0-9_.-]+\s*\}\}$`),   // {{ var }}, {{.Values.db.pass}}
	regexp.MustCompile(`^\$\{\{\s*[A-Za-z0-9_.-]+\s*\}\}$`), // ${{ secrets.DB_PASS }} (GitHub Actions)
	regexp.MustCompile(`^\$[A-Za-z_][A-Za-z0-9_]*$`),        // $VAR
	regexp.MustCompile(`^<[A-Za-z_][A-Za-z0-9_.-]*>$`),      // <password>
}

func isTemplateReference(val string) bool {
	v := strings.TrimSpace(val)
	if v == "" {
		return false
	}
	for _, p := range templateReferencePatterns {
		if p.MatchString(v) {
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

func charClassCount(s string) (classes int, hasSpecial bool) {
	var hasLower, hasUpper, hasDigit bool
	for _, r := range s {
		switch {
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsDigit(r):
			hasDigit = true
		case strings.ContainsRune("!@#$%^&*~?", r):
			hasSpecial = true
		}
	}
	if hasLower {
		classes++
	}
	if hasUpper {
		classes++
	}
	if hasDigit {
		classes++
	}
	if hasSpecial {
		classes++
	}
	return classes, hasSpecial
}

func isLikelyCodeIdentifier(val string) bool {
	if isTemplateReference(val) {
		return true
	}

	// Reject ALL_CAPS_SNAKE_CASE constants like ERR_INVALID_PASSWORD_COMPLEXITY_CHECK_42.
	if strings.Contains(val, "_") {
		hasUpper := false
		hasLower := false
		allConstChars := true
		for _, r := range val {
			if unicode.IsUpper(r) {
				hasUpper = true
			} else if unicode.IsLower(r) {
				hasLower = true
			} else if !unicode.IsDigit(r) && r != '_' {
				allConstChars = false
				break
			}
		}
		first, size := utf8.DecodeRuneInString(val)
		if allConstChars && hasUpper && !hasLower && size > 0 && !(first == utf8.RuneError && size == 1) && unicode.IsUpper(first) {
			return true
		}
	}

	// Reject dotted i18n keys / object paths like auth.errors.invalid_password or config.db.password,
	// unless one of the segments looks like random key material (e.g. "v1.<random>", "tok_<rand>.<rand>").
	if strings.Contains(val, ".") && !strings.HasPrefix(val, "eyJ") && !strings.HasPrefix(val, "SG.") {
		parts := strings.Split(val, ".")
		if len(parts) >= 2 {
			allWordParts := true
			hasRandomPart := false
			for _, p := range parts {
				first, size := utf8.DecodeRuneInString(p)
				if size == 0 || (first == utf8.RuneError && size == 1) || !unicode.IsLetter(first) {
					allWordParts = false
					break
				}
				for _, r := range p {
					if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' || r == '-') {
						allWordParts = false
						break
					}
				}
				if !allWordParts {
					break
				}
				if hasRandomSegment(p) {
					hasRandomPart = true
				}
			}
			if allWordParts && !hasRandomPart {
				return true
			}
		}
	}

	// Reject PascalCase identifiers made of 3+ dictionary-like words with an optional
	// numeric / version suffix (e.g. GraphQL "...InputV2", i18n "...Message2026").
	if isPascalCaseWordsIdentifier(val) {
		return true
	}

	// Reject purely alphabetic CamelCase/PascalCase identifiers (e.g., GraphQL types).
	allAlpha := true
	upperCount := 0
	lowerCount := 0
	for _, r := range val {
		if unicode.IsUpper(r) {
			upperCount++
		} else if unicode.IsLower(r) {
			lowerCount++
		} else {
			allAlpha = false
			break
		}
	}
	if allAlpha && upperCount >= 2 && lowerCount >= 6 && ShannonEntropy(val) < 4.5 {
		return true
	}

	return false
}

// pascalWordsPattern captures a run of PascalCase words followed by an optional
// numeric or version suffix such as "2", "99", "2026", "V2", "v1.2" or "_v3".
var (
	pascalWordsPattern = regexp.MustCompile(`^((?:[A-Z][a-z]+)+)(?:[_-]?[Vv]?[0-9]+(?:[._][0-9]+)*)?$`)
	camelWordsPattern  = regexp.MustCompile(`^[a-z]{2,}[0-9]{0,4}((?:[A-Z][a-z]+)+)(?:[_-]?[Vv]?[0-9]+(?:[._][0-9]+)*)?$`)
)

// isPascalCaseWordsIdentifier reports whether val is a PascalCase identifier
// containing at least three alphabetic words of 3+ letters ([A-Z][a-z]{2,}),
// optionally followed by a numeric/version suffix. To avoid swallowing random
// mixed-case passwords, most words must be >= 3 letters and contain a vowel,
// and overall entropy must stay below the random-secret band.
func isPascalCaseWordsIdentifier(val string) bool {
	m := pascalWordsPattern.FindStringSubmatch(val)
	if m == nil {
		return false
	}
	words := splitPascalWords(m[1])
	longWords, vowelWords := 0, 0
	for _, w := range words {
		if len(w) >= 3 {
			longWords++
		}
		if strings.ContainsAny(strings.ToLower(w), "aeiouy") {
			vowelWords++
		}
	}
	return longWords >= 3 && longWords*3 >= len(words)*2 && vowelWords*3 >= len(words)*2 && ShannonEntropy(val) < 4.5
}

func isCamelCaseWordsIdentifier(val string) bool {
	m := camelWordsPattern.FindStringSubmatch(val)
	if m == nil {
		return false
	}
	words := splitPascalWords(m[1])
	longWords, vowelWords := 0, 0
	for _, w := range words {
		if len(w) >= 3 {
			longWords++
		}
		if strings.ContainsAny(strings.ToLower(w), "aeiouy") {
			vowelWords++
		}
	}
	return longWords*2 >= len(words) && vowelWords*3 >= len(words)*2 && ShannonEntropy(val) < 4.5
}

func splitPascalWords(s string) []string {
	var words []string
	start := 0
	for i := 1; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			words = append(words, s[start:i])
			start = i
		}
	}
	if start < len(s) {
		words = append(words, s[start:])
	}
	return words
}

// hasRandomSegment checks a dotted-key segment and its '_'/'-'-separated
// subsegments (so prefixed tokens like "tok_<rand>" are not diluted by "tok").
func hasRandomSegment(seg string) bool {
	if looksLikeRandomToken(seg) {
		return true
	}
	if strings.ContainsAny(seg, "_-") {
		for _, sub := range strings.FieldsFunc(seg, func(r rune) bool { return r == '_' || r == '-' }) {
			if looksLikeRandomToken(sub) {
				return true
			}
		}
	}
	return false
}

// looksLikeRandomToken reports whether s is high-entropy and randomly
// interleaves character classes (uppercase, lowercase, digits), as opposed to
// word-like identifiers (camelCase, snake_case, kebab-case) whose classes
// change only at word boundaries.
func looksLikeRandomToken(s string) bool {
	if isPascalCaseWordsIdentifier(s) || isCamelCaseWordsIdentifier(s) {
		return false
	}
	var upper, lower, digit, alnum, transitions int
	prev := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		cls := 0
		switch {
		case c >= 'A' && c <= 'Z':
			cls = 1
			upper++
		case c >= 'a' && c <= 'z':
			cls = 2
			lower++
		case c >= '0' && c <= '9':
			cls = 3
			digit++
		}
		if cls == 0 {
			prev = 0
			continue
		}
		alnum++
		if prev != 0 && prev != cls {
			transitions++
		}
		prev = cls
	}
	if alnum < 8 {
		return false
	}
	classes := 0
	for _, n := range []int{upper, lower, digit} {
		if n > 0 {
			classes++
		}
	}
	if classes < 2 {
		return false
	}
	// Random base62 strings switch class on ~60% of adjacent pairs; word-like
	// identifiers rarely exceed ~15%.
	return transitions*10 >= alnum*3 && ShannonEntropy(s) >= 3.0
}

// isSlugLikeIdentifier reports whether s (split on '-' / '_') is made only of
// lowercase dictionary-style segments such as CSS class names or deployment
// slugs ("user-profile-avatar-v2", "app-v2-prod-us-east-1"). Such strings lack
// the random interleaving of uppercase letters and digits found in API keys.
func isSlugLikeIdentifier(s string) bool {
	segments := strings.FieldsFunc(s, func(r rune) bool { return r == '-' || r == '_' })
	if len(segments) == 0 {
		return false
	}
	for _, seg := range segments {
		if !slugSegmentPattern.MatchString(seg) {
			return false
		}
	}
	return true
}

// slugSegmentPattern matches a single lowercase slug segment: a plain word
// ("profile"), a number/date ("1", "2026", "20261226"), or a word with a short
// numeric suffix/prefix ("v2", "h1", "x86", "3d").
var slugSegmentPattern = regexp.MustCompile(`^(?:[a-z]+|[0-9]{1,8}|[a-z]+[0-9]{1,3}|[0-9]{1,3}[a-z]+)$`)

func isValidOpenAIKey(line string, startIdx int, secret string) bool {
	if strings.HasPrefix(secret, "sk-ant-") {
		return false
	}
	if startIdx > 0 {
		prev := line[startIdx-1]
		if prev == '.' || prev == '-' || prev == '_' {
			return false
		}
	}

	scoped := false
	body := secret
	for _, prefix := range []string{"sk-proj-", "sk-svcacct-"} {
		if strings.HasPrefix(secret, prefix) {
			body = strings.TrimPrefix(secret, prefix)
			scoped = true
			break
		}
	}
	if !scoped {
		body = strings.TrimPrefix(secret, "sk-")
	}
	if !hasDigitOrUpper(body) {
		return false
	}
	// Project/service-account keys legitimately contain many '-' / '_'
	// characters (base64url alphabet), so the dash heuristic only applies to
	// legacy "sk-" values, and only when they look like a lowercase slug.
	if !scoped && strings.Count(body, "-") >= 2 && isSlugLikeIdentifier(body) {
		return false
	}
	return ShannonEntropy(body) >= 3.8
}

func isValidTwilioKey(secret string) bool {
	body := strings.TrimPrefix(secret, "SK")
	hasDigit := false
	hasHexLetter := false
	for _, r := range body {
		if r >= '0' && r <= '9' {
			hasDigit = true
		} else if (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F') {
			hasHexLetter = true
		}
	}
	return hasDigit && hasHexLetter && ShannonEntropy(body) >= 3.0
}

func isValidAuthHeaderSecret(secret string) bool {
	fields := strings.Fields(secret)
	if len(fields) < 2 {
		return false
	}
	tok := fields[1]
	if isLikelyPlaceholder(tok) || isTemplateReference(tok) || isLikelyCodeIdentifier(tok) {
		return false
	}
	if chunks, hasMarker := nonPlaceholderChunks(tok); hasMarker && hasRealSecretRemainder(chunks) {
		return true
	}
	return ShannonEntropy(tok) >= 3.0
}

func stripProviderTokenPrefix(secret string) string {
	prefixes := []string{
		"lin_api_",
		"pscale_tkn_", "pscale_oauth_", "pscale_pw_",
		"sb_secret_", "sbp_",
		"gsk_",
		"dp.pt.", "dp.st.", "dp.sa.", "dp.scim.", "dp.audit.",
		"glsa_", "glc_eyJ",
	}
	for _, p := range prefixes {
		if strings.HasPrefix(secret, p) {
			return secret[len(p):]
		}
	}
	return secret
}

func isValidPrefixedProviderToken(secret string) bool {
	body := stripProviderTokenPrefix(secret)
	if isLikelyPlaceholder(body) {
		return false
	}
	if chunks, hasMarker := nonPlaceholderChunks(body); hasMarker && hasRealSecretRemainder(chunks) {
		return true
	}
	return ShannonEntropy(body) >= 2.5
}

// userInfoPasswordSeparator returns the index of the ':' separating user and
// password in a URL userinfo section, ignoring colons nested inside template
// braces of the username (e.g. "${DB_USER:-app}:${DB_PASS}").
func userInfoPasswordSeparator(userInfo string) int {
	depth := 0
	for i := 0; i < len(userInfo); i++ {
		switch userInfo[i] {
		case '{':
			depth++
		case '}':
			if depth > 0 {
				depth--
			}
		case ':':
			if depth == 0 {
				return i
			}
		}
	}
	return strings.IndexByte(userInfo, ':')
}

// splitURLUserInfo splits a URL with userinfo into its scheme prefix ("proto://"),
// userinfo, and host+rest using the LAST '@' within the authority component
// (before the first '/', '?', or '#'). This handles both usernames containing '@'
// (e.g. Azure "admin@server") and passwords containing literal '@'.
func splitURLUserInfo(u string) (schemePrefix, userInfo, hostAndRest string, ok bool) {
	idx := strings.Index(u, "://")
	if idx == -1 {
		return "", "", "", false
	}
	rest := u[idx+3:]
	authEnd := strings.IndexAny(rest, "/?#")
	if authEnd == -1 {
		authEnd = len(rest)
	}
	authority := rest[:authEnd]
	atIdx := strings.LastIndexByte(authority, '@')
	if atIdx == -1 {
		return "", "", "", false
	}
	return u[:idx+3], authority[:atIdx], rest[atIdx+1:], true
}

func isTemplateDatabaseURL(u string) bool {
	_, userInfo, _, ok := splitURLUserInfo(u)
	if !ok {
		return false
	}
	colonIdx := userInfoPasswordSeparator(userInfo)
	if colonIdx == -1 {
		return false
	}
	pass := userInfo[colonIdx+1:]
	if pass == "" {
		return true
	}
	// Only an explicit, balanced template that spans the WHOLE password is
	// excluded; passwords merely containing "{{", "${" or "}}" are real.
	if isTemplateReference(pass) || isExactPlaceholder(pass) {
		return true
	}
	return false
}

func hasHighEntropyHexSegment(val string) bool {
	if !strings.ContainsAny(val, "._-") {
		return false
	}
	for _, seg := range strings.FieldsFunc(val, func(r rune) bool { return r == '.' || r == '_' || r == '-' }) {
		if len(seg) < 24 || !isHexString(seg) {
			continue
		}
		hasDigit, hasHexLetter := false, false
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if c >= '0' && c <= '9' {
				hasDigit = true
			} else {
				hasHexLetter = true
			}
		}
		if hasDigit && hasHexLetter && ShannonEntropy(seg) >= 3.2 {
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
		val := strings.TrimRight(matches[1], ".")
		if len(val) < 16 || seen[val] || isLikelyPlaceholder(val) || isLikelyCodeIdentifier(val) {
			continue
		}

		entropy := ShannonEntropy(val)
		classes, hasSpecial := charClassCount(val)
		isSecret := false
		if chunks, hasMarker := nonPlaceholderChunks(val); hasMarker && hasRealSecretRemainder(chunks) {
			isSecret = true
		} else if isHexString(val) {
			isSecret = len(val) >= 24 && entropy >= 3.2
		} else if hasHighEntropyHexSegment(val) {
			isSecret = true
		} else if len(val) < 20 {
			isSecret = classes >= 3 && (hasSpecial || entropy >= 3.8) && entropy >= 3.6
		} else if hasSpecial && classes >= 3 {
			isSecret = entropy >= 3.6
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
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "bearer ") {
		return "Bearer ****"
	}
	if strings.HasPrefix(lower, "basic ") {
		return "Basic ****"
	}
	if strings.Contains(s, "://") {
		if prefix, _, hostPart, ok := splitURLUserInfo(s); ok {
			if qIdx := strings.IndexAny(hostPart, "?#"); qIdx != -1 {
				hostPart = hostPart[:qIdx] + "?****"
			}
			return prefix + "****:****@" + hostPart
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
