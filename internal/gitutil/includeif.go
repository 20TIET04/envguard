package gitutil

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// canonicalizeExistingShortPath expands Windows 8.3 short path components on
// the deepest existing prefix of p and re-attaches any trailing segments.
// On non-Windows platforms it returns p unchanged. It never follows symlinks.
func canonicalizeExistingShortPath(p string) string {
	if runtime.GOOS != "windows" || p == "" {
		return p
	}
	return canonicalizeExistingPrefix(p, canonicalizeShortPath)
}

// canonicalizeIncludeIfPath normalizes a path for [includeIf "gitdir:..."]
// matching against Git's canonical git_dir. It walks existing path segments
// left-to-right, expanding Windows 8.3 short names (on Windows) and resolving
// symlinks (e.g. macOS /var -> /private/var) before applying "..", then
// preserves any remaining unresolvable trailing segments verbatim without
// premature lexical filepath.Clean collapsing.
func canonicalizeIncludeIfPath(p string) string {
	if p == "" {
		return p
	}
	var expandShort func(string) string
	if runtime.GOOS == "windows" {
		expandShort = canonicalizeShortPath
	}
	return canonicalizeExistingPath(p, expandShort)
}

// canonicalizeExistingSymlinks walks an absolute path p left-to-right,
// resolving symlinks on each existing segment via filepath.EvalSymlinks before
// applying ".." (so symLink/.. resolves against the symlink target's parent
// rather than lexically canceling symLink). Once a segment cannot be resolved
// (non-existent, broken symlink, loop, permission error, or non-directory),
// symlink resolution stops cleanly and the remaining trailing segments are
// preserved. Empty and relative paths are returned unchanged.
func canonicalizeExistingSymlinks(p string) string {
	return canonicalizeExistingPath(p, nil)
}

func canonicalizeExistingPath(p string, expandShort func(string) string) string {
	if p == "" || !filepath.IsAbs(p) {
		return p
	}
	applyShort := func(s string) string {
		if expandShort != nil && s != "" {
			if expanded := expandShort(s); expanded != "" {
				return expanded
			}
		}
		return s
	}
	if resolved, err := filepath.EvalSymlinks(p); err == nil && resolved != "" {
		return applyShort(resolved)
	}

	vol := filepath.VolumeName(p)
	rest := p[len(vol):]
	sep := string(filepath.Separator)

	var root string
	if vol != "" {
		cleanVol := filepath.FromSlash(vol)
		if len(rest) > 0 && os.IsPathSeparator(rest[0]) {
			root = cleanVol + sep
		} else {
			root = cleanVol
		}
	} else {
		root = sep
	}

	var segments []string
	for i := 0; i < len(rest); {
		for i < len(rest) && os.IsPathSeparator(rest[i]) {
			i++
		}
		start := i
		for i < len(rest) && !os.IsPathSeparator(rest[i]) {
			i++
		}
		if i > start {
			segments = append(segments, rest[start:i])
		}
	}

	cur := root
	if resolved, err := filepath.EvalSymlinks(cur); err == nil && resolved != "" {
		cur = applyShort(resolved)
	} else {
		cur = applyShort(cur)
	}

	appendRemaining := func(base string, rem []string) string {
		out := base
		for _, seg := range rem {
			if seg == "." {
				continue
			}
			out = joinPathSegmentRaw(out, seg)
		}
		return out
	}

	for idx, seg := range segments {
		switch seg {
		case ".":
			continue
		case "..":
			if info, err := os.Stat(cur); err == nil && !info.IsDir() {
				return appendRemaining(cur, segments[idx:])
			}
			cur = filepath.Dir(cur)
			if resolved, err := filepath.EvalSymlinks(cur); err == nil && resolved != "" {
				cur = applyShort(resolved)
			} else {
				cur = applyShort(cur)
			}
		default:
			candidate := joinPathSegmentRaw(cur, seg)
			expandedCandidate := applyShort(candidate)
			resolved, err := filepath.EvalSymlinks(expandedCandidate)
			if err != nil || resolved == "" {
				if expandedCandidate != candidate {
					if rawResolved, rawErr := filepath.EvalSymlinks(candidate); rawErr == nil && rawResolved != "" {
						cur = applyShort(rawResolved)
						continue
					}
				}
				return appendRemaining(cur, segments[idx:])
			}
			cur = applyShort(resolved)
		}
	}
	return cur
}

func joinPathSegmentRaw(base, seg string) string {
	if base == "" {
		return seg
	}
	if os.IsPathSeparator(base[len(base)-1]) {
		return base + seg
	}
	return base + string(filepath.Separator) + seg
}

func canonicalizeExistingPrefix(p string, canon func(string) string) string {
	if p == "" || canon == nil {
		return p
	}
	cur := filepath.Clean(p)
	var tail []string
	for {
		expanded := canon(cur)
		if expanded != "" && expanded != cur {
			for i := len(tail) - 1; i >= 0; i-- {
				expanded = filepath.Join(expanded, tail[i])
			}
			return expanded
		}
		if _, err := os.Lstat(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				cur = filepath.Join(cur, tail[i])
			}
			return cur
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func hasWindowsDriveSlash(s string) bool {
	return len(s) >= 3 &&
		((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) &&
		s[1] == ':' &&
		s[2] == '/'
}

func normalizeWindowsDriveUpper(s string) string {
	if len(s) >= 2 && s[0] >= 'a' && s[0] <= 'z' && s[1] == ':' && (len(s) == 2 || s[2] == '/') {
		return strings.ToUpper(s[:1]) + s[1:]
	}
	return s
}

func normalizeGitPathForMatch(p string, isWindows bool, canon func(string) string) string {
	norm := strings.ReplaceAll(p, `\`, "/")
	if canon != nil && norm != "" {
		in := norm
		if isWindows {
			in = strings.ReplaceAll(norm, "/", `\`)
		}
		if expanded := canon(in); expanded != "" {
			norm = strings.ReplaceAll(expanded, `\`, "/")
		}
	}
	if isWindows {
		norm = normalizeWindowsDriveUpper(norm)
	}
	return norm
}

// matchIncludeIfGitDir evaluates Git's [includeIf "gitdir:..."] and
// [includeIf "gitdir/i:..."] condition against gitDir, normalizing backslash
// separators, Windows drive-letter casing, and 8.3 short paths (e.g. RUNNER~1
// vs runneradmin) via canon.
func matchIncludeIfGitDir(cond, gitDir, configDir, homeDir string, isWindows bool, canon func(string) string) bool {
	icase := false
	var pattern string
	switch {
	case strings.HasPrefix(cond, "gitdir:"):
		pattern = cond[len("gitdir:"):]
	case strings.HasPrefix(cond, "gitdir/i:"):
		pattern = cond[len("gitdir/i:"):]
		icase = true
	default:
		return false
	}
	if pattern == "" || gitDir == "" {
		return false
	}

	pattern = strings.ReplaceAll(pattern, `\`, "/")
	if strings.HasPrefix(pattern, "~/") {
		if homeDir == "" {
			return false
		}
		h := strings.TrimRight(strings.ReplaceAll(homeDir, `\`, "/"), "/")
		pattern = h + pattern[1:]
	} else if strings.HasPrefix(pattern, "./") {
		if configDir == "" {
			return false
		}
		c := strings.TrimRight(strings.ReplaceAll(configDir, `\`, "/"), "/")
		pattern = c + pattern[1:]
	} else if !strings.HasPrefix(pattern, "/") && !hasWindowsDriveSlash(pattern) {
		pattern = "**/" + pattern
	}

	if strings.HasSuffix(pattern, "/") {
		pattern += "**"
	}

	// Canonicalize the static (non-glob) prefix of pattern so Windows 8.3 short
	// paths and POSIX symlinked prefixes (e.g. macOS /var -> /private/var) in
	// [includeIf "gitdir:..."] match Git's canonical git_dir path.
	if idx := strings.IndexAny(pattern, "*?["); idx != 0 {
		var staticPrefix, globSuffix string
		if idx == -1 {
			staticPrefix = pattern
		} else {
			cut := strings.LastIndexByte(pattern[:idx], '/')
			if cut > 0 {
				if pattern[cut-1] == ':' {
					staticPrefix = pattern[:cut+1]
					globSuffix = pattern[cut+1:]
				} else {
					staticPrefix = pattern[:cut]
					globSuffix = pattern[cut:]
				}
			}
		}
		if staticPrefix != "" {
			staticPrefix = normalizeGitPathForMatch(staticPrefix, isWindows, canon)
			if strings.HasSuffix(staticPrefix, "/") && strings.HasPrefix(globSuffix, "/") {
				pattern = staticPrefix + globSuffix[1:]
			} else {
				pattern = staticPrefix + globSuffix
			}
		}
	} else if isWindows {
		pattern = normalizeWindowsDriveUpper(pattern)
	}

	normGitDir := normalizeGitPathForMatch(gitDir, isWindows, canon)
	if icase {
		pattern = strings.ToLower(pattern)
		normGitDir = strings.ToLower(normGitDir)
	}
	if gitWildmatch(pattern, normGitDir) {
		return true
	}
	if !strings.HasSuffix(normGitDir, "/") {
		return gitWildmatch(pattern, normGitDir+"/")
	}
	return false
}

// gitWildmatch implements bounded O(len(p)*len(s)) glob matching following
// Git's WM_PATHNAME semantics: '*' and '?' do not match '/', while '**'
// matches across '/' (including zero path segments for '/**/' and '**/').
func gitWildmatch(pattern, text string) bool {
	pLen, tLen := len(pattern), len(text)
	// dp[j] indicates whether pattern[:i] matches text[:j].
	prev := make([]bool, tLen+1)
	curr := make([]bool, tLen+1)
	prev[0] = true

	i := 0
	for i < pLen {
		for j := range curr {
			curr[j] = false
		}

		// Handle '**/' matching zero or more directories (including empty).
		if i+2 < pLen && pattern[i] == '*' && pattern[i+1] == '*' && pattern[i+2] == '/' {
			seenPrev := false
			for j := 0; j <= tLen; j++ {
				if prev[j] {
					seenPrev = true
					curr[j] = true
				}
				if seenPrev && j > 0 && text[j-1] == '/' {
					curr[j] = true
				}
			}
			prev, curr = curr, prev
			i += 3
			continue
		}

		// Handle '**' matching any sequence of characters including '/'.
		if i+1 < pLen && pattern[i] == '*' && pattern[i+1] == '*' {
			seenPrev := false
			for j := 0; j <= tLen; j++ {
				if prev[j] {
					seenPrev = true
				}
				curr[j] = seenPrev
			}
			prev, curr = curr, prev
			i += 2
			continue
		}

		ch := pattern[i]
		switch ch {
		case '*':
			for j := 0; j <= tLen; j++ {
				if prev[j] {
					curr[j] = true
				}
				if j > 0 && curr[j-1] && text[j-1] != '/' {
					curr[j] = true
				}
			}
		case '?':
			for j := 1; j <= tLen; j++ {
				if prev[j-1] && text[j-1] != '/' {
					curr[j] = true
				}
			}
		default:
			for j := 1; j <= tLen; j++ {
				if prev[j-1] && text[j-1] == ch {
					curr[j] = true
				}
			}
		}

		prev, curr = curr, prev
		i++
	}
	return prev[tLen]
}

func resolveGitDir(dir string) string {
	cmd := gitCommand(dir, "rev-parse", "--path-format=absolute", "--git-dir")
	cmd.Stderr = newStderrBuffer()
	out, err := cmd.Output()
	if err != nil {
		fallback := gitCommand(dir, "rev-parse", "--git-dir")
		fallback.Stderr = newStderrBuffer()
		out, err = fallback.Output()
		if err != nil {
			return ""
		}
	}
	p := filepath.FromSlash(strings.TrimSpace(string(out)))
	if p == "" {
		return ""
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(dir, p)
	}
	if absP, err := filepath.Abs(p); err == nil {
		p = absP
	}
	return canonicalizeIncludeIfPath(p)
}

// resolveIncludeIfHooksPath inspects [includeIf "gitdir:..."] and
// [includeIf "gitdir/i:..."] directives for the given git config scope
// ("--worktree", "--local", "--global", "--system") using platform-canonicalized
// path matching so Windows 8.3 short paths (RUNNER~1), backslashes, and POSIX
// symlinked prefixes (e.g. macOS /var -> /private/var) match Git's canonical
// git_dir path.
func resolveIncludeIfHooksPath(dir, scope string) (string, bool) {
	gitDir := resolveGitDir(dir)
	if gitDir == "" {
		return "", false
	}
	homeDir, _ := os.UserHomeDir()
	homeDir = canonicalizeIncludeIfPath(homeDir)

	cmd := gitCommand(dir, "config", scope, "--show-origin", "--null", "--get-regexp", `^includeif\..*\.path$`)
	cmd.Stderr = newStderrBuffer()
	out, err := cmd.Output()
	if err != nil || len(out) == 0 {
		return "", false
	}

	tokens := bytes.Split(out, []byte{0})
	var lastVal string
	found := false

	for i := 0; i+1 < len(tokens); i += 2 {
		origin := string(tokens[i])
		entry := string(tokens[i+1])
		if origin == "" || entry == "" {
			continue
		}
		key, incPath, ok := strings.Cut(entry, "\n")
		if !ok {
			continue
		}
		incPath = strings.TrimSpace(incPath)
		if incPath == "" {
			continue
		}
		if !strings.HasPrefix(key, "includeif.") || !strings.HasSuffix(key, ".path") {
			continue
		}
		cond := key[len("includeif.") : len(key)-len(".path")]

		configDir := gitDir
		if strings.HasPrefix(origin, "file:") {
			cfgPath := filepath.FromSlash(strings.TrimPrefix(origin, "file:"))
			if !filepath.IsAbs(cfgPath) {
				cfgPath = filepath.Join(dir, cfgPath)
			}
			if absCfg, aErr := filepath.Abs(cfgPath); aErr == nil {
				configDir = canonicalizeIncludeIfPath(filepath.Dir(absCfg))
			}
		}

		if !matchIncludeIfGitDir(cond, gitDir, configDir, homeDir, runtime.GOOS == "windows", canonicalizeIncludeIfPath) {
			continue
		}

		resolvedInc := filepath.FromSlash(incPath)
		if strings.HasPrefix(incPath, "~/") && homeDir != "" {
			resolvedInc = filepath.Join(homeDir, filepath.FromSlash(incPath[2:]))
		} else if !filepath.IsAbs(resolvedInc) {
			resolvedInc = filepath.Join(configDir, resolvedInc)
		}

		if !isBoundedRegularIncludeFile(resolvedInc) {
			continue
		}

		fileCmd := gitCommand(dir, "config", "--includes", "--file", resolvedInc, "--get", "core.hooksPath")
		fileCmd.Stderr = newStderrBuffer()
		if valOut, fErr := fileCmd.Output(); fErr == nil {
			lastVal = strings.TrimSpace(string(valOut))
			found = true
		}
	}
	return lastVal, found
}

const maxIncludeConfigFileBytes = 1 << 20

func isBoundedRegularIncludeFile(path string) bool {
	info, err := os.Lstat(path)
	if err != nil {
		return false
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false
	}
	if info.Size() > maxIncludeConfigFileBytes {
		return false
	}
	return true
}

func resolveLocalIncludeIfHooksPath(dir string) (string, bool) {
	if v, ok := resolveIncludeIfHooksPath(dir, "--worktree"); ok {
		return v, true
	}
	return resolveIncludeIfHooksPath(dir, "--local")
}

func resolveGlobalIncludeIfHooksPath(dir string) (string, bool) {
	if v, ok := resolveIncludeIfHooksPath(dir, "--global"); ok {
		return v, true
	}
	return resolveIncludeIfHooksPath(dir, "--system")
}
