package scanner

import (
	"path/filepath"
	"strings"
)

// nonEnvCodeExtensions lists explicit source, code, and markup file extensions
// whose filenames may include ".env." (such as app.env.ts, app.env.config.js,
// my.env.go, or service.env.test.ts) without being sensitive dotenv files.
// Shell scripts (.sh, .bash, .zsh, .ps1) and environment/backup suffixes
// (.local, .production, .bak, etc.) remain classified as sensitive env files.
var nonEnvCodeExtensions = map[string]bool{
	".js":       true,
	".jsx":      true,
	".ts":       true,
	".tsx":      true,
	".mjs":      true,
	".cjs":      true,
	".mts":      true,
	".cts":      true,
	".go":       true,
	".py":       true,
	".rs":       true,
	".java":     true,
	".cs":       true,
	".c":        true,
	".cc":       true,
	".cpp":      true,
	".cxx":      true,
	".h":        true,
	".hpp":      true,
	".rb":       true,
	".php":      true,
	".swift":    true,
	".dart":     true,
	".kt":       true,
	".kts":      true,
	".scala":    true,
	".groovy":   true,
	".zig":      true,
	".lua":      true,
	".sql":      true,
	".proto":    true,
	".html":     true,
	".htm":      true,
	".xhtml":    true,
	".css":      true,
	".scss":     true,
	".less":     true,
	".vue":      true,
	".svelte":   true,
	".md":       true,
	".markdown": true,
}

func isNonEnvCodeExtension(ext string) bool {
	return nonEnvCodeExtensions[strings.ToLower(ext)]
}

func isEnvrcFileName(base string) bool {
	base = strings.ToLower(base)
	if isNonEnvCodeExtension(filepath.Ext(base)) {
		return false
	}
	return base == ".envrc" || (strings.HasPrefix(base, ".envrc.") && len(base) > len(".envrc."))
}

func isDotEnvFamilyFileName(base string) bool {
	base = strings.ToLower(base)
	if isNonEnvCodeExtension(filepath.Ext(base)) {
		return false
	}
	if base == ".env" {
		return true
	}
	if strings.HasPrefix(base, ".env.") && len(base) > len(".env.") {
		return true
	}
	if strings.HasSuffix(base, ".env") && len(base) > len(".env") {
		return true
	}
	if idx := strings.Index(base, ".env."); idx > 0 && idx+len(".env.") < len(base) && !strings.HasSuffix(base, ".") {
		return true
	}
	return false
}

func isEnvOrEnvrcFileName(base string) bool {
	return isDotEnvFamilyFileName(base) || isEnvrcFileName(base)
}
