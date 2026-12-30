package scanner

import (
	"path/filepath"
	"strings"
	"unicode/utf8"
)

type commentStyles struct {
	hash                   bool
	slashSlash             bool
	blockC                 bool
	blockPS                bool // PowerShell <# ... #>
	html                   bool
	sqlDash                bool
	backtickQuote          bool // `...` string/template/command literal
	backtickEscape         bool // \` escape inside `...`
	doubleQuotePS          bool // PowerShell "..." uses ` escape instead of \
	singleQuoteNoEscape    bool // '...' has no \ escape (POSIX sh, TOML, PowerShell, SQL)
	ansiCSingleQuote       bool // Bash/Shell/Envrc $'...' ANSI-C quoting allowing \' and \\
	jsTemplate             bool // JS/TS `${...}` template interpolation with bounded nesting stack
	multilineDoubleQuote   bool // "..." spans unescaped newlines (Rust, Bash/sh/zsh/envrc, PHP, PowerShell)
	multilineSingleQuote   bool // '...' spans unescaped newlines (Bash/sh/zsh/envrc, PHP, PowerShell)
	backslashLineContQuote bool // "..." and '...' continue across lines via trailing \ (Python, JS/TS, C/C++)
	shellDoubleQuoteSub    bool // Bash/sh/zsh/envrc $(...) command substitution nested inside "..."
	pythonFString          bool // Python 3.12+ f"..." / f'...' / f"""...""" / f'''...''' with {...} nesting
	yamlBlocks             bool
	yamlQuotes             bool
	tripleQuotes           bool // """...""" and '''...'''
	tripleNoEscape         bool // """...""" has no \ escape (Kotlin, Scala, C#)
	tomlTriple             bool // """...""" allows \, '''...''' has no \ escape
	multilineBT            bool // `...` spans multiple lines (Go, JS/TS)
	heredoc                bool
	rustSyntax             bool // Rust lifetimes 'a vs 'c' char literals, r#"..."# raw strings
	csharpVerbatim         bool // C# @"..." / $@"..." / @$"..." verbatim strings
	cppSyntax              bool // C/C++ digit separators 1'000 and R"delim(...)delim" raw strings
	psHereString           bool // PowerShell @"...\n"@ and @'...\n'@ here-strings
	phpHeredoc             bool // PHP <<<EOT, <<<"EOT" heredocs and <<<'EOT' nowdocs
}

func isDockerfileName(base, ext string) bool {
	for _, name := range []string{"dockerfile", "containerfile"} {
		if base == name || strings.HasPrefix(base, name+".") || ext == "."+name {
			return true
		}
	}
	return false
}

func commentStylesForPath(displayPath string) commentStyles {
	base := strings.ToLower(filepath.Base(displayPath))
	ext := strings.ToLower(filepath.Ext(base))

	// Dockerfile, Dockerfile.prod, app.dockerfile, Containerfile: '#' comments only,
	// plus BuildKit heredocs (RUN <<EOF ... EOF).
	if isDockerfileName(base, ext) {
		return commentStyles{hash: true, heredoc: true, backtickQuote: true}
	}
	if isEnvrcFileName(base) {
		return commentStyles{
			hash:                 true,
			heredoc:              true,
			singleQuoteNoEscape:  true,
			ansiCSingleQuote:     true,
			backtickQuote:        true,
			multilineDoubleQuote: true,
			multilineSingleQuote: true,
			shellDoubleQuoteSub:  true,
		}
	}
	if base == "makefile" || base == "gnumakefile" {
		return commentStyles{hash: true}
	}

	switch ext {
	case ".json":
		return commentStyles{}
	case ".yml", ".yaml":
		return commentStyles{hash: true, yamlBlocks: true, yamlQuotes: true}
	case ".sh", ".bash", ".zsh":
		return commentStyles{
			hash:                 true,
			heredoc:              true,
			singleQuoteNoEscape:  true,
			ansiCSingleQuote:     true,
			backtickQuote:        true,
			multilineDoubleQuote: true,
			multilineSingleQuote: true,
			shellDoubleQuoteSub:  true,
		}
	case ".ps1":
		return commentStyles{
			hash:                 true,
			blockPS:              true,
			doubleQuotePS:        true,
			singleQuoteNoEscape:  true,
			psHereString:         true,
			multilineDoubleQuote: true,
			multilineSingleQuote: true,
		}
	case ".rb", ".ini", ".cfg", ".conf", ".pl", ".r", ".mk", ".properties":
		return commentStyles{hash: true}
	case ".txt":
		// Plain text has no comment syntax of its own; only accept '#' so that
		// "// envguard:ignore" cannot silently drop findings from text files.
		return commentStyles{hash: true}
	case ".py":
		return commentStyles{hash: true, tripleQuotes: true, backslashLineContQuote: true, pythonFString: true}
	case ".toml":
		return commentStyles{hash: true, singleQuoteNoEscape: true, tripleQuotes: true, tomlTriple: true}
	case ".go":
		return commentStyles{slashSlash: true, blockC: true, backtickQuote: true, multilineBT: true}
	case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts":
		return commentStyles{
			slashSlash:             true,
			blockC:                 true,
			backtickQuote:          true,
			backtickEscape:         true,
			multilineBT:            true,
			jsTemplate:             true,
			backslashLineContQuote: true,
		}
	case ".java":
		// Java 15+ text blocks use """ ... """.
		return commentStyles{slashSlash: true, blockC: true, tripleQuotes: true}
	case ".rs":
		return commentStyles{slashSlash: true, blockC: true, rustSyntax: true, multilineDoubleQuote: true}
	case ".cs":
		return commentStyles{slashSlash: true, blockC: true, csharpVerbatim: true, tripleQuotes: true, tripleNoEscape: true}
	case ".c", ".h", ".cc", ".cpp", ".hpp", ".cxx":
		return commentStyles{slashSlash: true, blockC: true, cppSyntax: true, backslashLineContQuote: true}
	case ".zig", ".proto", ".jsonc":
		return commentStyles{slashSlash: true, blockC: true}
	case ".kt", ".kts", ".scala":
		return commentStyles{slashSlash: true, blockC: true, tripleQuotes: true, tripleNoEscape: true, backtickQuote: true}
	case ".groovy", ".swift", ".dart":
		return commentStyles{slashSlash: true, blockC: true, tripleQuotes: true}
	case ".php":
		return commentStyles{
			hash:                 true,
			slashSlash:           true,
			blockC:               true,
			backtickQuote:        true,
			backtickEscape:       true,
			multilineBT:          true,
			multilineDoubleQuote: true,
			multilineSingleQuote: true,
			phpHeredoc:           true,
		}
	case ".tf", ".tfvars", ".hcl":
		return commentStyles{hash: true, slashSlash: true, blockC: true}
	case ".css", ".scss", ".less":
		return commentStyles{blockC: true}
	case ".sql", ".lua", ".hs", ".elm", ".ada", ".vhdl":
		return commentStyles{sqlDash: true, blockC: true, singleQuoteNoEscape: true, backtickQuote: true}
	case ".vue", ".svelte":
		return commentStyles{
			html:                   true,
			slashSlash:             true,
			blockC:                 true,
			backtickQuote:          true,
			backtickEscape:         true,
			multilineBT:            true,
			jsTemplate:             true,
			backslashLineContQuote: true,
		}
	case ".html", ".htm", ".xml", ".svg", ".md", ".markdown", ".xhtml":
		return commentStyles{html: true, backtickQuote: true}
	default:
		// .env, .env.local, app.env, app.env.production, .envguardignore: '#' comments only.
		if strings.HasPrefix(base, ".env") || isDotEnvFamilyFileName(base) {
			return commentStyles{hash: true}
		}
		// Generic text files: allow common comment forms, never POSIX "--".
		return commentStyles{hash: true, slashSlash: true, blockC: true, html: true, backtickQuote: true, backtickEscape: true}
	}
}

const (
	maxTemplateNestingDepth = 32
	maxPHPHeredocLabelLen   = 128
)

type activeQuoteKind uint8

const (
	quoteNone activeQuoteKind = iota
	quoteDouble
	quoteSingle
	quoteANSICSingle
)

type jsTemplateFrame struct {
	inExpr     bool
	braceDepth int
}

type shellCmdSubstFrame struct {
	parenDepth int
}

type pyFStringFrame struct {
	delim      string
	inExpr     bool
	braceDepth int
}

type multilineLexerState struct {
	inBlockComment   bool
	inPSBlockComment bool
	psHereQuote      byte
	phpHeredocLabel  string
	tripleQuote      string
	inBacktick       bool
	inRustRaw        bool
	rustRawHashes    int
	inCSharpVerbatim bool
	inCppRaw         bool
	cppRawDelim      string
	activeQuote      activeQuoteKind
	templateStack    []jsTemplateFrame
	shellSubstStack  []shellCmdSubstFrame
	pyFStringStack   []pyFStringFrame
	depthExceeded    bool
}

func (s *multilineLexerState) inStringAtLineStart() bool {
	if s.psHereQuote != 0 ||
		s.phpHeredocLabel != "" ||
		s.tripleQuote != "" ||
		s.inBacktick ||
		s.inRustRaw ||
		s.inCSharpVerbatim ||
		s.inCppRaw ||
		s.activeQuote != quoteNone ||
		len(s.shellSubstStack) > 0 ||
		len(s.pyFStringStack) > 0 {
		return true
	}
	if len(s.templateStack) > 0 && !s.templateStack[len(s.templateStack)-1].inExpr {
		return true
	}
	return false
}

func isASCIIIdentContinue(c byte) bool {
	return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func hasRepeatedChar(s string, pos int, ch byte, count int) bool {
	if count == 0 {
		return true
	}
	if pos < 0 || pos+count > len(s) {
		return false
	}
	for k := 0; k < count; k++ {
		if s[pos+k] != ch {
			return false
		}
	}
	return true
}

// matchPythonFStringStart checks if line[i:] starts a Python f-string opener
// (f/F/rf/fr/rF/Fr/RF/FR/Rf/fR followed by single, double, or triple quotes).
func matchPythonFStringStart(line string, i int) (delim string, openEnd int, ok bool) {
	if i > 0 && isASCIIIdentContinue(line[i-1]) {
		return "", 0, false
	}
	j := i
	hasF := false
	hasR := false
	for j < len(line) && j-i < 2 {
		switch line[j] {
		case 'f', 'F':
			if hasF {
				return "", 0, false
			}
			hasF = true
			j++
		case 'r', 'R':
			if hasR {
				return "", 0, false
			}
			hasR = true
			j++
		default:
			goto checkQuote
		}
	}
checkQuote:
	if !hasF || j >= len(line) {
		return "", 0, false
	}
	if strings.HasPrefix(line[j:], `"""`) || strings.HasPrefix(line[j:], `'''`) {
		return line[j : j+3], j + 3, true
	}
	if line[j] == '"' || line[j] == '\'' {
		return line[j : j+1], j + 1, true
	}
	return "", 0, false
}

// matchRustRawStringStart checks if line[i:] starts r"...", r#"..."#, br#"..."#, or cr#"..."#.
func matchRustRawStringStart(line string, i int) (hashes int, openEnd int, ok bool) {
	if i > 0 && isASCIIIdentContinue(line[i-1]) {
		return 0, 0, false
	}
	j := i
	switch {
	case line[j] == 'r':
		j++
	case (line[j] == 'b' || line[j] == 'c') && j+1 < len(line) && line[j+1] == 'r':
		j += 2
	default:
		return 0, 0, false
	}
	h := 0
	for j < len(line) && line[j] == '#' {
		h++
		j++
	}
	if j < len(line) && line[j] == '"' {
		return h, j + 1, true
	}
	return 0, 0, false
}

// skipRustCharOrLifetime advances past a Rust character literal ('x', '\n', '\x7f', '\u{...}')
// or skips just the leading apostrophe of a Rust lifetime/label ('a, 'static, '_).
func skipRustCharOrLifetime(line string, i int) int {
	if i+2 < len(line) {
		if line[i+1] == '\\' {
			// Escape sequence inside char literal: closed within at most 11 bytes ('\u{10FFFF}')
			limit := i + 13
			if limit > len(line) {
				limit = len(line)
			}
			for j := i + 2; j < limit; j++ {
				if j == i+2 && line[j] == '\'' {
					// '\'' escaped single quote requires closing '\'' at i+3
					if j+1 < len(line) && line[j+1] == '\'' {
						return j + 2
					}
					break
				}
				if line[j] == '\'' {
					return j + 1
				}
			}
			return i + 1
		}
		if line[i+1] != '\'' {
			_, sz := utf8.DecodeRuneInString(line[i+1:])
			if sz > 0 && i+1+sz < len(line) && line[i+1+sz] == '\'' {
				return i + 1 + sz + 1
			}
		}
	}
	return i + 1
}

// matchCSharpVerbatimStart matches @", $@", or @$" starting at line[i].
func matchCSharpVerbatimStart(line string, i int) (openEnd int, ok bool) {
	if strings.HasPrefix(line[i:], `@"`) {
		return i + 2, true
	}
	if strings.HasPrefix(line[i:], `$@"`) || strings.HasPrefix(line[i:], `@$"`) {
		return i + 3, true
	}
	return 0, false
}

// isCppDigitSeparator reports whether line[i] (where line[i] == '\”) is a C++14
// numeric digit separator (e.g. 1'000, 0xFF'FF, 0b1010'0101) rather than a char literal.
func isCppDigitSeparator(line string, i int) bool {
	if i <= 0 || i+1 >= len(line) {
		return false
	}
	if !isASCIIIdentContinue(line[i-1]) || !isASCIIIdentContinue(line[i+1]) {
		return false
	}
	// Walk backward to the start of the numeric/identifier token; C/C++ numeric
	// literals always begin with an ASCII digit '0'..'9' (whereas L'x', u8'x' begin with a letter).
	k := i - 1
	for k > 0 && (isASCIIIdentContinue(line[k-1]) || line[k-1] == '\'') {
		k--
	}
	return line[k] >= '0' && line[k] <= '9'
}

// matchCppRawStringStart checks if line[i:] starts R"delim(... or (u8|u|U|L)R"delim(...
func matchCppRawStringStart(line string, i int) (delim string, openEnd int, ok bool) {
	if i > 0 && isASCIIIdentContinue(line[i-1]) {
		return "", 0, false
	}
	j := i
	switch {
	case strings.HasPrefix(line[j:], "u8R\""):
		j += 4
	case strings.HasPrefix(line[j:], "LR\"") || strings.HasPrefix(line[j:], "uR\"") || strings.HasPrefix(line[j:], "UR\""):
		j += 3
	case strings.HasPrefix(line[j:], "R\""):
		j += 2
	default:
		return "", 0, false
	}
	// Per C++11 [lex.string], d-char-sequence is 0..16 chars excluding ' ', '(', ')', '\\', '\t', '\v', '\f', '\n'.
	startDelim := j
	for j < len(line) && j-startDelim <= 16 {
		c := line[j]
		if c == '(' {
			return line[startDelim:j], j + 1, true
		}
		if c <= ' ' || c == ')' || c == '\\' || c == '"' {
			return "", 0, false
		}
		j++
	}
	return "", 0, false
}

func tripleQuoteAllowsBackslashEscape(q string, styles commentStyles) bool {
	if styles.tripleNoEscape {
		return false
	}
	if styles.tomlTriple && q == "'''" {
		return false
	}
	return true
}

func isPHPIdentStart(c byte) bool {
	return c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c >= 0x80
}

func isPHPIdentContinue(c byte) bool {
	return isPHPIdentStart(c) || (c >= '0' && c <= '9')
}

// matchPHPHeredocStart parses a PHP heredoc/nowdoc opener starting at line[i] ("<<<").
// Valid forms: <<<LABEL, <<<"LABEL", <<<'LABEL' with valid PHP identifier characters
// bounded to maxPHPHeredocLabelLen bytes. Malformed syntax returns malformed=true
// so the lexer fails closed.
func matchPHPHeredocStart(line string, i int) (label string, malformed bool) {
	j := i + 3
	for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
		j++
	}
	if j >= len(line) {
		return "", true
	}
	var quote byte
	if line[j] == '\'' || line[j] == '"' {
		quote = line[j]
		j++
	}
	if j >= len(line) || !isPHPIdentStart(line[j]) {
		return "", true
	}
	start := j
	for j < len(line) && isPHPIdentContinue(line[j]) {
		if j-start >= maxPHPHeredocLabelLen {
			return "", true
		}
		j++
	}
	label = line[start:j]
	if !utf8.ValidString(label) {
		return "", true
	}
	if quote != 0 {
		if j >= len(line) || line[j] != quote {
			return "", true
		}
		j++
	}
	for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
		j++
	}
	if j != len(line) {
		return "", true
	}
	return label, false
}

// matchPHPHeredocEnd matches an exact or indented PHP 7.3+ heredoc/nowdoc closing
// terminator line and returns the index immediately following the closing label.
func matchPHPHeredocEnd(line, label string) (afterIdx int, ok bool) {
	j := 0
	for j < len(line) && (line[j] == ' ' || line[j] == '\t') {
		j++
	}
	if !strings.HasPrefix(line[j:], label) {
		return 0, false
	}
	endIdx := j + len(label)
	if endIdx < len(line) && isPHPIdentContinue(line[endIdx]) {
		return 0, false
	}
	k := endIdx
	for k < len(line) && (line[k] == ' ' || line[k] == '\t') {
		k++
	}
	if k < len(line) && (isPHPIdentContinue(line[k]) || line[k] == '$') {
		return 0, false
	}
	return endIdx, true
}

// scanLineIgnoreWithState updates state across a single source line and returns
// any valid inline envguard:ignore directive encountered outside strings.
func scanLineIgnoreWithState(line string, styles commentStyles, state *multilineLexerState) (bool, map[string]bool) {
	var foundAll bool
	var foundRules map[string]bool
	recordComment := func(body string) bool {
		if state.depthExceeded {
			foundAll = false
			foundRules = nil
			return false
		}
		if foundAll || len(foundRules) > 0 {
			return true
		}
		all, rules := matchIgnoreCommentBody(body)
		if all || len(rules) > 0 {
			foundAll = all
			foundRules = rules
			return true
		}
		return false
	}

	// PowerShell multiline here-string continuation: closes only when a line begins with "@ or '@.
	if state.psHereQuote != 0 {
		closer := string([]byte{state.psHereQuote, '@'})
		if strings.HasPrefix(line, closer) {
			state.psHereQuote = 0
			// Parse anything after closing "@ / '@ (e.g. trailing # envguard:ignore comment).
			return scanLineIgnoreFromIndex(line, 2, styles, state, &foundAll, &foundRules, recordComment)
		}
		return false, nil
	}

	// PHP heredoc / nowdoc continuation: closes on exact or indented PHP 7.3+ terminator line.
	if state.phpHeredocLabel != "" {
		if afterIdx, ok := matchPHPHeredocEnd(line, state.phpHeredocLabel); ok {
			state.phpHeredocLabel = ""
			return scanLineIgnoreFromIndex(line, afterIdx, styles, state, &foundAll, &foundRules, recordComment)
		}
		return false, nil
	}

	return scanLineIgnoreFromIndex(line, 0, styles, state, &foundAll, &foundRules, recordComment)
}

func scanLineIgnoreFromIndex(
	line string,
	startIdx int,
	styles commentStyles,
	state *multilineLexerState,
	foundAll *bool,
	foundRules *map[string]bool,
	recordComment func(string) bool,
) (bool, map[string]bool) {
	returnResult := func() (bool, map[string]bool) {
		if state.depthExceeded {
			return false, nil
		}
		return *foundAll, *foundRules
	}

	i := startIdx
	for i < len(line) {
		// 1. Active C-style /* ... */ block comment
		if state.inBlockComment {
			end := strings.Index(line[i:], "*/")
			if end == -1 {
				recordComment(line[i:])
				return returnResult()
			}
			recordComment(line[i : i+end])
			state.inBlockComment = false
			i += end + 2
			continue
		}

		// 2. Active PowerShell <# ... #> block comment
		if state.inPSBlockComment {
			end := strings.Index(line[i:], "#>")
			if end == -1 {
				recordComment(line[i:])
				return returnResult()
			}
			recordComment(line[i : i+end])
			state.inPSBlockComment = false
			i += end + 2
			continue
		}

		// 3. Active triple-quoted string ("""...""" or '''...''')
		if state.tripleQuote != "" {
			allowEsc := tripleQuoteAllowsBackslashEscape(state.tripleQuote, styles)
			closed := false
			for i < len(line) {
				if allowEsc && line[i] == '\\' {
					i += 2
					continue
				}
				if strings.HasPrefix(line[i:], state.tripleQuote) {
					state.tripleQuote = ""
					i += 3
					closed = true
					break
				}
				i++
			}
			if !closed {
				return returnResult()
			}
			continue
		}

		// 4. Active standard double/single/ANSI-C string ("...", '...', $'...')
		if state.activeQuote != quoteNone {
			closeChar := byte('"')
			allowEsc := true
			escChar := byte('\\')
			switch state.activeQuote {
			case quoteDouble:
				if styles.doubleQuotePS {
					escChar = '`'
				}
			case quoteSingle:
				closeChar = '\''
				allowEsc = !styles.singleQuoteNoEscape
			case quoteANSICSingle:
				closeChar = '\''
				allowEsc = true
			}

			closed := false
			trailingEsc := false
			enteredSub := false
			for i < len(line) {
				if allowEsc && line[i] == escChar {
					if i+1 >= len(line) {
						trailingEsc = true
						i++
						break
					}
					i += 2
					continue
				}
				if state.activeQuote == quoteDouble && styles.shellDoubleQuoteSub && line[i] == '$' && i+1 < len(line) && line[i+1] == '(' {
					if len(state.shellSubstStack) >= maxTemplateNestingDepth {
						state.depthExceeded = true
						*foundAll = false
						*foundRules = nil
					} else {
						state.shellSubstStack = append(state.shellSubstStack, shellCmdSubstFrame{parenDepth: 0})
					}
					state.activeQuote = quoteNone
					i += 2
					enteredSub = true
					break
				}
				if line[i] == closeChar {
					state.activeQuote = quoteNone
					i++
					closed = true
					break
				}
				i++
			}
			if enteredSub {
				continue
			}
			if !closed {
				keepOpen := false
				switch state.activeQuote {
				case quoteDouble:
					keepOpen = styles.multilineDoubleQuote || (styles.backslashLineContQuote && trailingEsc)
				case quoteSingle, quoteANSICSingle:
					keepOpen = styles.multilineSingleQuote || (styles.backslashLineContQuote && trailingEsc)
				}
				if !keepOpen {
					state.activeQuote = quoteNone
				}
				return returnResult()
			}
			continue
		}

		// 5. Active JS/TS template literal text (`...` outside ${...})
		if len(state.templateStack) > 0 && !state.templateStack[len(state.templateStack)-1].inExpr {
			transitioned := false
			for i < len(line) {
				if line[i] == '\\' {
					if i+1 >= len(line) {
						i++
						break
					}
					i += 2
					continue
				}
				if line[i] == '$' && i+1 < len(line) && line[i+1] == '{' {
					top := &state.templateStack[len(state.templateStack)-1]
					top.inExpr = true
					top.braceDepth = 0
					i += 2
					transitioned = true
					break
				}
				if line[i] == '`' {
					state.templateStack = state.templateStack[:len(state.templateStack)-1]
					i++
					transitioned = true
					break
				}
				i++
			}
			if !transitioned {
				return returnResult()
			}
			continue
		}

		// 5b. Active Python 3.12+ f-string literal text (outside {...})
		if len(state.pyFStringStack) > 0 && !state.pyFStringStack[len(state.pyFStringStack)-1].inExpr {
			top := &state.pyFStringStack[len(state.pyFStringStack)-1]
			transitioned := false
			trailingEsc := false
			for i < len(line) {
				if line[i] == '\\' {
					if i+1 >= len(line) {
						trailingEsc = true
						i++
						break
					}
					i += 2
					continue
				}
				if strings.HasPrefix(line[i:], top.delim) {
					i += len(top.delim)
					state.pyFStringStack = state.pyFStringStack[:len(state.pyFStringStack)-1]
					transitioned = true
					break
				}
				if line[i] == '{' {
					if i+1 < len(line) && line[i+1] == '{' {
						i += 2
						continue
					}
					top.inExpr = true
					top.braceDepth = 0
					i++
					transitioned = true
					break
				}
				if line[i] == '}' && i+1 < len(line) && line[i+1] == '}' {
					i += 2
					continue
				}
				i++
			}
			if !transitioned {
				if len(top.delim) == 1 && !trailingEsc {
					state.pyFStringStack = state.pyFStringStack[:len(state.pyFStringStack)-1]
				}
				return returnResult()
			}
			continue
		}

		// 6. Active non-template multiline backtick string (e.g. Go/PHP `...`)
		if state.inBacktick {
			closed := false
			for i < len(line) {
				if styles.backtickEscape && line[i] == '\\' {
					i += 2
					continue
				}
				if line[i] == '`' {
					state.inBacktick = false
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return returnResult()
			}
			continue
		}

		// 7. Active Rust raw string (r#"..."#)
		if state.inRustRaw {
			closed := false
			for i < len(line) {
				if line[i] == '"' && hasRepeatedChar(line, i+1, '#', state.rustRawHashes) {
					i += 1 + state.rustRawHashes
					state.inRustRaw = false
					state.rustRawHashes = 0
					closed = true
					break
				}
				i++
			}
			if !closed {
				return returnResult()
			}
			continue
		}

		// 8. Active C# verbatim string (@"...")
		if state.inCSharpVerbatim {
			closed := false
			for i < len(line) {
				if line[i] == '"' {
					if i+1 < len(line) && line[i+1] == '"' {
						i += 2
						continue
					}
					state.inCSharpVerbatim = false
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return returnResult()
			}
			continue
		}

		// 9. Active C++ raw string (R"delim(...)delim")
		if state.inCppRaw {
			closer := ")" + state.cppRawDelim + "\""
			end := strings.Index(line[i:], closer)
			if end == -1 {
				return returnResult()
			}
			i += end + len(closer)
			state.inCppRaw = false
			state.cppRawDelim = ""
			continue
		}

		// 10. Unquoted code / config / JS ${...} expression mode
		ch := line[i]

		if len(state.templateStack) > 0 {
			if ch == '{' {
				top := &state.templateStack[len(state.templateStack)-1]
				if top.braceDepth >= maxTemplateNestingDepth {
					state.depthExceeded = true
					*foundAll = false
					*foundRules = nil
				} else {
					top.braceDepth++
				}
				i++
				continue
			}
			if ch == '}' {
				top := &state.templateStack[len(state.templateStack)-1]
				if top.braceDepth > 0 {
					top.braceDepth--
				} else {
					top.inExpr = false
				}
				i++
				continue
			}
		}

		if len(state.pyFStringStack) > 0 {
			if ch == '{' {
				top := &state.pyFStringStack[len(state.pyFStringStack)-1]
				if top.braceDepth >= maxTemplateNestingDepth {
					state.depthExceeded = true
					*foundAll = false
					*foundRules = nil
				} else {
					top.braceDepth++
				}
				i++
				continue
			}
			if ch == '}' {
				top := &state.pyFStringStack[len(state.pyFStringStack)-1]
				if top.braceDepth > 0 {
					top.braceDepth--
				} else {
					top.inExpr = false
				}
				i++
				continue
			}
			if ch == '#' {
				// Comment inside Python 3.12+ f-string {...} expression: skip to EOL
				// without honoring ignore directives or closing outer quotes.
				break
			}
		}

		if len(state.shellSubstStack) > 0 {
			if ch == '(' {
				top := &state.shellSubstStack[len(state.shellSubstStack)-1]
				if top.parenDepth >= maxTemplateNestingDepth {
					state.depthExceeded = true
					*foundAll = false
					*foundRules = nil
				} else {
					top.parenDepth++
				}
				i++
				continue
			}
			if ch == ')' {
				top := &state.shellSubstStack[len(state.shellSubstStack)-1]
				if top.parenDepth > 0 {
					top.parenDepth--
				} else {
					state.shellSubstStack = state.shellSubstStack[:len(state.shellSubstStack)-1]
					state.activeQuote = quoteDouble
				}
				i++
				continue
			}
			if ch == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t' || line[i-1] == ';' || line[i-1] == '(' || line[i-1] == '&' || line[i-1] == '|') {
				// Shell comment inside $(...): skip to EOL without closing outer quote
				// or honoring smuggled ignore directives.
				break
			}
		}

		if styles.ansiCSingleQuote && ch == '\\' {
			if i+1 < len(line) {
				i += 2
			} else {
				i++
			}
			continue
		}

		if styles.hash && ch == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			recordComment(line[i+1:])
			break
		}

		if styles.slashSlash && ch == '/' && i+1 < len(line) && line[i+1] == '/' {
			if i == 0 || line[i-1] != ':' {
				recordComment(line[i+2:])
				break
			}
		}

		if styles.blockC && ch == '/' && i+1 < len(line) && line[i+1] == '*' {
			state.inBlockComment = true
			i += 2
			continue
		}

		if styles.blockPS && ch == '<' && i+1 < len(line) && line[i+1] == '#' {
			state.inPSBlockComment = true
			i += 2
			continue
		}

		if styles.html && ch == '<' && strings.HasPrefix(line[i:], "<!--") {
			end := strings.Index(line[i+4:], "-->")
			if end != -1 {
				recordComment(line[i+4 : i+4+end])
				i += 4 + end + 3
				continue
			}
			recordComment(line[i+4:])
			break
		}

		if styles.sqlDash && ch == '-' && i+2 < len(line) && line[i+1] == '-' && (line[i+2] == ' ' || line[i+2] == '\t') {
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				recordComment(line[i+2:])
				break
			}
		}

		if styles.psHereString && ch == '@' && i+2 == len(line) && (line[i+1] == '"' || line[i+1] == '\'') {
			state.psHereQuote = line[i+1]
			i += 2
			continue
		}

		if styles.phpHeredoc && ch == '<' && strings.HasPrefix(line[i:], "<<<") {
			label, malformed := matchPHPHeredocStart(line, i)
			if malformed {
				state.depthExceeded = true
				*foundAll = false
				*foundRules = nil
				return returnResult()
			}
			state.phpHeredocLabel = label
			return returnResult()
		}

		if styles.csharpVerbatim {
			if openEnd, ok := matchCSharpVerbatimStart(line, i); ok {
				state.inCSharpVerbatim = true
				i = openEnd
				continue
			}
		}

		if styles.rustSyntax {
			if hashes, openEnd, ok := matchRustRawStringStart(line, i); ok {
				state.inRustRaw = true
				state.rustRawHashes = hashes
				i = openEnd
				continue
			}
		}

		if styles.cppSyntax {
			if delim, openEnd, ok := matchCppRawStringStart(line, i); ok {
				state.inCppRaw = true
				state.cppRawDelim = delim
				i = openEnd
				continue
			}
		}

		if styles.pythonFString {
			if delim, openEnd, ok := matchPythonFStringStart(line, i); ok {
				if len(state.pyFStringStack) >= maxTemplateNestingDepth {
					state.depthExceeded = true
					*foundAll = false
					*foundRules = nil
				} else {
					state.pyFStringStack = append(state.pyFStringStack, pyFStringFrame{delim: delim, inExpr: false, braceDepth: 0})
				}
				i = openEnd
				continue
			}
		}

		if styles.tripleQuotes && (strings.HasPrefix(line[i:], `"""`) || strings.HasPrefix(line[i:], `'''`)) {
			state.tripleQuote = line[i : i+3]
			i += 3
			continue
		}

		if styles.ansiCSingleQuote && ch == '$' {
			j := i
			for j < len(line) && line[j] == '$' {
				j++
			}
			if j < len(line) && line[j] == '\'' {
				if (j-i)%2 == 1 {
					state.activeQuote = quoteANSICSingle
				} else {
					state.activeQuote = quoteSingle
				}
				i = j + 1
				continue
			}
			i = j
			continue
		}

		if styles.backtickQuote && ch == '`' {
			if styles.jsTemplate {
				if len(state.templateStack) >= maxTemplateNestingDepth {
					state.depthExceeded = true
					*foundAll = false
					*foundRules = nil
				} else {
					state.templateStack = append(state.templateStack, jsTemplateFrame{inExpr: false, braceDepth: 0})
				}
				i++
				continue
			}
			if styles.multilineBT {
				state.inBacktick = true
				i++
				continue
			}
			i++
			for i < len(line) {
				if styles.backtickEscape && line[i] == '\\' {
					i += 2
					continue
				}
				if line[i] == '`' {
					i++
					break
				}
				i++
			}
			continue
		}

		if ch == '"' {
			state.activeQuote = quoteDouble
			i++
			continue
		}

		if ch == '\'' {
			if styles.rustSyntax {
				i = skipRustCharOrLifetime(line, i)
				continue
			}
			if styles.cppSyntax && isCppDigitSeparator(line, i) {
				i++
				continue
			}
			state.activeQuote = quoteSingle
			i++
			continue
		}

		i++
	}
	return returnResult()
}

func parseIgnoreDirectiveForLang(line string, styles commentStyles) (bool, map[string]bool) {
	if !styles.hash && !styles.slashSlash && !styles.blockC && !styles.blockPS && !styles.html && !styles.sqlDash {
		return false, nil
	}
	var st multilineLexerState
	return scanLineIgnoreWithState(line, styles, &st)
}

func matchIgnoreCommentBody(body string) (bool, map[string]bool) {
	trimmed := strings.TrimSpace(body)
	m := ignoreDirectivePattern.FindStringSubmatch(trimmed)
	if len(m) == 0 {
		return false, nil
	}
	if m[1] == "" {
		return true, nil
	}
	rules := make(map[string]bool)
	for _, part := range strings.Split(m[1], ",") {
		id := strings.ToUpper(strings.TrimSpace(part))
		if id != "" {
			rules[id] = true
		}
	}
	if len(rules) == 0 {
		return false, nil
	}
	return false, rules
}
