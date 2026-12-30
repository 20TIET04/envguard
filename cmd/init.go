package cmd

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/20TIET04/envguard/internal/gitutil"
	"github.com/20TIET04/envguard/internal/sanitize"
	"github.com/20TIET04/envguard/internal/scanner"
	"github.com/spf13/cobra"
)

const managedHookBody = "# Installed by envguard\necho \"Running envguard pre-commit scan...\"\nenvguard scan --staged || exit 1"

var (
	forceInit       bool
	allowGlobalInit bool
)

type initOptions struct {
	force          bool
	allowGlobal    bool
	fallbackBinary string
	useCustomBin   bool
}

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Install envguard as a Git pre-commit hook",
	RunE: func(cmd *cobra.Command, args []string) error {
		cmd.SilenceUsage = true
		return installPreCommitHookWithOptions(".", initOptions{
			force:       forceInit,
			allowGlobal: allowGlobalInit,
		}, cmd.OutOrStdout(), cmd.ErrOrStderr())
	},
}

func installPreCommitHook(repoDir string, force bool, out, errOut io.Writer) error {
	return installPreCommitHookWithOptions(repoDir, initOptions{force: force}, out, errOut)
}

func installPreCommitHookWithOptions(repoDir string, opts initOptions, out, errOut io.Writer) error {
	dotGitParent, hasDotGit, err := scanner.DiscoverDotGitParent(repoDir)
	if err != nil {
		return err
	}
	if err := scanner.ValidateGitConfigForInit(repoDir); err != nil {
		return err
	}
	if !gitutil.IsGitRepo(repoDir) {
		if hasDotGit {
			return fmt.Errorf("security error: .git entry exists at %s but git does not recognize %s as a work tree (possible core.worktree redirection or tampered .git)", dotGitParent, repoDir)
		}
		return fmt.Errorf("current directory is not a git repository (run 'git init' first)")
	}

	repoRoot, err := gitutil.RepoRoot(repoDir)
	if err != nil {
		return err
	}
	if err := scanner.ValidateDotGit(repoRoot); err != nil {
		return err
	}

	containmentRoot := repoRoot
	if hasDotGit {
		containmentRoot = dotGitParent
		if !scanner.SameDirectory(repoRoot, dotGitParent) {
			if !opts.allowGlobal {
				return fmt.Errorf("refusing to install hook: core.worktree redirects repository root to %q away from .git parent directory %q; pass --allow-global to override", repoRoot, dotGitParent)
			}
			fmt.Fprintf(errOut, "warning: core.worktree redirects repository root to %q away from .git parent directory %q\n", sanitize.TerminalText(repoRoot), sanitize.TerminalText(dotGitParent))
		}
	}

	localHooks, hasLocal := gitutil.LocalHooksPath(repoDir)
	globalHooks, isGlobal := gitutil.GlobalHooksPath(repoDir)
	effHooks, hasEff := gitutil.EffectiveHooksPath(repoDir)
	if (hasLocal && strings.TrimSpace(localHooks) == "") ||
		(isGlobal && strings.TrimSpace(globalHooks) == "") ||
		(hasEff && strings.TrimSpace(effHooks) == "") {
		return fmt.Errorf("refusing to install hook: core.hooksPath is configured to an empty path (unset it with 'git config --unset core.hooksPath' or configure a valid hooks directory)")
	}

	commonDir, err := gitutil.CommonDir(repoDir)
	if err != nil {
		return err
	}

	trustedCommonDir := ""
	if isHooksDirContained(commonDir, containmentRoot, "") {
		trustedCommonDir = commonDir
	} else {
		wtCommonDir, isWT, wtErr := scanner.VerifiedWorktreeCommonDir(containmentRoot)
		if wtErr != nil {
			return wtErr
		}
		if isWT {
			if cInfo, cErr := os.Stat(commonDir); cErr == nil {
				if wtInfo, wErr := os.Stat(wtCommonDir); wErr == nil && os.SameFile(cInfo, wtInfo) {
					trustedCommonDir = wtCommonDir
				}
			}
		}
	}

	var unhonoredIncludeIfErr *gitutil.UnhonoredIncludeIfHooksPathError
	rawHooksDir, err := gitutil.HooksDir(repoDir)
	if err != nil {
		if errors.As(err, &unhonoredIncludeIfErr) {
			rawHooksDir = unhonoredIncludeIfErr.FallbackHooksDir
		} else {
			return err
		}
	}

	if err := rejectSymlinkHooksDir(rawHooksDir); err != nil {
		return err
	}
	absHooksDir, err := filepath.Abs(rawHooksDir)
	if err != nil {
		return fmt.Errorf("failed to resolve hooks directory: %w", err)
	}
	if err := rejectSymlinkHooksDir(absHooksDir); err != nil {
		return err
	}

	contained := isHooksDirContained(absHooksDir, containmentRoot, trustedCommonDir)
	localTilde := hasLocal && strings.HasPrefix(strings.TrimSpace(localHooks), "~")

	if !contained || localTilde {
		localEscapes := false
		localIsRelative := false
		if hasLocal {
			cleanLocal := filepath.Clean(localHooks)
			localIsRelative = !filepath.IsAbs(cleanLocal) && !localTilde
			if localTilde {
				localEscapes = true
			} else if localIsRelative {
				resolvedLocal := filepath.Join(repoRoot, cleanLocal)
				localEscapes = !isHooksDirContained(resolvedLocal, containmentRoot, trustedCommonDir)
			} else {
				localEscapes = !isHooksDirContained(cleanLocal, containmentRoot, trustedCommonDir)
			}
		}

		switch {
		case hasLocal && localEscapes:
			if !opts.allowGlobal {
				if localIsRelative {
					return fmt.Errorf("refusing to install hook into relative core.hooksPath %q pointing outside repository root; pass --allow-global to override", localHooks)
				}
				return fmt.Errorf("refusing to install hook into local core.hooksPath %q pointing outside repository root; pass --allow-global to override", localHooks)
			}
			fmt.Fprintf(errOut, "warning: local core.hooksPath %q points outside repository root\n", sanitize.TerminalText(localHooks))

		case isGlobal:
			if !opts.allowGlobal {
				return fmt.Errorf("refusing to install hook into global core.hooksPath %q (this would affect all Git repositories on this machine); pass --allow-global to override, or configure a local hooks path with: git config --local core.hooksPath .git/hooks", globalHooks)
			}
			fmt.Fprintf(errOut, "warning: global core.hooksPath is set to %q; installing here will affect all Git repositories on this machine.\n", sanitize.TerminalText(globalHooks))
			fmt.Fprintf(errOut, "hint: to use repository-local hooks instead, run: git config --local core.hooksPath .git/hooks\n")

		default:
			if !opts.allowGlobal {
				return fmt.Errorf("refusing to install hook into external hooks directory %q outside repository root (unverified external gitdir or core.hooksPath); pass --allow-global to override", absHooksDir)
			}
			fmt.Fprintf(errOut, "warning: external hooks directory %q points outside repository root\n", sanitize.TerminalText(absHooksDir))
		}
	} else if isGlobal {
		if !opts.allowGlobal {
			return fmt.Errorf("refusing to install hook into global core.hooksPath %q (this would affect all Git repositories on this machine); pass --allow-global to override, or configure a local hooks path with: git config --local core.hooksPath .git/hooks", globalHooks)
		}
		fmt.Fprintf(errOut, "warning: global core.hooksPath is set to %q; installing here will affect all Git repositories on this machine.\n", sanitize.TerminalText(globalHooks))
		fmt.Fprintf(errOut, "hint: to use repository-local hooks instead, run: git config --local core.hooksPath .git/hooks\n")
	}

	if unhonoredIncludeIfErr != nil {
		return unhonoredIncludeIfErr
	}

	if err := os.MkdirAll(absHooksDir, 0755); err != nil {
		return fmt.Errorf("failed to create hooks directory: %w", err)
	}
	if err := rejectSymlinkHooksDir(absHooksDir); err != nil {
		return err
	}

	hooksRoot, err := os.OpenRoot(absHooksDir)
	if err != nil {
		return fmt.Errorf("failed to open hooks directory: %w", err)
	}
	defer hooksRoot.Close()

	hookPath := filepath.Join(absHooksDir, "pre-commit")
	if info, statErr := hooksRoot.Lstat("pre-commit"); statErr == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("security error: refusing to modify symlinked pre-commit hook at %s", hookPath)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("security error: refusing to modify non-regular pre-commit hook at %s", hookPath)
		}

		existing, readErr := readBoundedHookInRoot(hooksRoot, "pre-commit", hookPath, info)
		if readErr != nil {
			return readErr
		}

		if !opts.force && isEnvguardHookInstalled(string(existing)) {
			if runtime.GOOS != "windows" && info.Mode().Perm()&0111 == 0 {
				if err := writeHookAtomicallyInRoot(hooksRoot, absHooksDir, hookPath, existing); err != nil {
					return fmt.Errorf("envguard pre-commit hook at %s is not executable and chmod failed: %w", hookPath, err)
				}
				fmt.Fprintf(out, "! envguard pre-commit hook at %s was not executable; restored permissions (0755)\n", sanitize.TerminalText(hookPath))
				return nil
			}
			fmt.Fprintf(out, "✓ envguard pre-commit hook is already installed at %s\n", sanitize.TerminalText(hookPath))
			return nil
		}

		if !opts.force {
			if strings.Contains(string(existing), "envguard") {
				return fmt.Errorf("a custom pre-commit hook referencing envguard already exists at %s; verify it is executable and enforces non-zero exits or use --force to replace it", hookPath)
			}
			return fmt.Errorf("a pre-commit hook already exists at %s (use --force to overwrite)", hookPath)
		}

		backupPath, backupErr := backupExistingHookInRoot(hooksRoot, absHooksDir, existing, info.Mode().Perm())
		if backupErr != nil {
			return backupErr
		}
		fmt.Fprintf(out, "Backed up existing pre-commit hook to %s\n", sanitize.TerminalText(backupPath))
	} else if !os.IsNotExist(statErr) {
		return fmt.Errorf("failed to inspect existing pre-commit hook: %w", statErr)
	}

	shebang := resolveHookShebang(os.Getenv("PREFIX"))

	fallbackBin := resolveCurrentEnvguardBinary()
	if opts.useCustomBin {
		fallbackBin = validateFallbackBinary(opts.fallbackBinary)
	}

	script := shebang + "\n" + buildManagedHookBody(fallbackBin) + "\n"

	if err := writeHookAtomicallyInRoot(hooksRoot, absHooksDir, hookPath, []byte(script)); err != nil {
		return err
	}

	fmt.Fprintf(out, "✓ Installed envguard pre-commit hook at %s\n", sanitize.TerminalText(hookPath))
	return nil
}

const maxExistingHookBytes = 1 << 20 // 1 MiB

func readBoundedHookInRoot(hooksRoot *os.Root, name, displayPath string, lstatInfo os.FileInfo) ([]byte, error) {
	if lstatInfo.Size() > maxExistingHookBytes {
		return nil, fmt.Errorf("security error: existing pre-commit hook at %s exceeds %d byte limit (%d bytes)", displayPath, maxExistingHookBytes, lstatInfo.Size())
	}
	f, err := hooksRoot.Open(name)
	if err != nil {
		return nil, fmt.Errorf("failed to read existing pre-commit hook: %w", err)
	}
	defer f.Close()

	fdInfo, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("failed to stat existing pre-commit hook: %w", err)
	}
	if !fdInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("security error: refusing to read non-regular pre-commit hook at %s", displayPath)
	}
	if !os.SameFile(lstatInfo, fdInfo) {
		return nil, fmt.Errorf("security error: pre-commit hook changed during inspection at %s", displayPath)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxExistingHookBytes+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read existing pre-commit hook: %w", err)
	}
	if int64(len(data)) > maxExistingHookBytes {
		return nil, fmt.Errorf("security error: existing pre-commit hook at %s exceeds %d byte limit", displayPath, maxExistingHookBytes)
	}
	return data, nil
}

func randomHexSuffix(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func writeHookAtomicallyInRoot(hooksRoot *os.Root, absHooksDir, hookPath string, content []byte) error {
	var tmpName string
	var tmpFile *os.File
	for attempt := 0; attempt < 16; attempt++ {
		suffix, err := randomHexSuffix(8)
		if err != nil {
			return fmt.Errorf("failed to generate temporary hook filename: %w", err)
		}
		candidate := ".pre-commit.envguard." + suffix + ".tmp"
		f, err := hooksRoot.OpenFile(candidate, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0755)
		if err == nil {
			tmpName = candidate
			tmpFile = f
			break
		}
		if !os.IsExist(err) {
			return fmt.Errorf("failed to create temporary pre-commit hook: %w", err)
		}
	}
	if tmpFile == nil {
		return fmt.Errorf("failed to create temporary pre-commit hook: too many collisions")
	}

	cleanup := true
	defer func() {
		if cleanup {
			_ = hooksRoot.Remove(tmpName)
		}
	}()

	if _, err := tmpFile.Write(content); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to write pre-commit hook: %w", err)
	}
	if err := tmpFile.Chmod(0755); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to set executable permissions on pre-commit hook: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("failed to close temporary pre-commit hook: %w", err)
	}
	if err := rejectSymlinkHooksDir(absHooksDir); err != nil {
		return err
	}
	if info, err := hooksRoot.Lstat("pre-commit"); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			return fmt.Errorf("security error: refusing to overwrite non-regular pre-commit hook at %s", hookPath)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("failed to verify pre-commit hook before rename: %w", err)
	}
	if err := os.Rename(filepath.Join(absHooksDir, tmpName), hookPath); err != nil {
		return fmt.Errorf("failed to install pre-commit hook atomically: %w", err)
	}
	cleanup = false
	return nil
}

func isSubpathOf(candidate, root string) bool {
	if root == "" {
		return false
	}
	cleanRoot := filepath.Clean(root)
	cleanCandidate := filepath.Clean(candidate)
	rel, err := filepath.Rel(cleanRoot, cleanCandidate)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

// resolveExistingAncestorSymlinks resolves symlinks on the deepest existing
// directory prefix of p and re-attaches any non-existent trailing segments.
// Callers must run rejectSymlinkHooksDir first so only allowed canonical OS
// mount symlinks (e.g. macOS /var -> /private/var) are normalized.
func resolveExistingAncestorSymlinks(p string) string {
	cur := filepath.Clean(p)
	var tail []string
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil && resolved != "" {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(p)
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func isHooksDirContained(candidate, repoRoot, commonDir string) bool {
	absCand, err := filepath.Abs(candidate)
	if err != nil {
		return false
	}
	for _, allowed := range []string{repoRoot, commonDir} {
		if allowed == "" {
			continue
		}
		absAllowed, aErr := filepath.Abs(allowed)
		if aErr != nil {
			continue
		}
		if isSubpathOf(absCand, absAllowed) {
			return true
		}
		realCand := resolveExistingAncestorSymlinks(absCand)
		realAllowed := resolveExistingAncestorSymlinks(absAllowed)
		if isSubpathOf(realCand, realAllowed) {
			return true
		}
	}
	return false
}

func rejectSymlinkHooksDir(hooksDir string) error {
	prefixes := scanner.RawPathPrefixes(hooksDir)
	for idx, comp := range prefixes {
		isFinal := idx == len(prefixes)-1
		info, err := os.Lstat(comp)
		if err != nil {
			if os.IsNotExist(err) {
				break
			}
			return fmt.Errorf("failed to inspect hooks path component %s: %w", comp, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if scanner.IsAllowedSystemSymlinkAncestor(comp, isFinal) {
				continue
			}
			return fmt.Errorf("security error: refusing to use symlinked path component %s in hooks directory %s", comp, hooksDir)
		}
		if !info.IsDir() {
			return fmt.Errorf("security error: hooks path component %s is not a directory", comp)
		}
	}
	return nil
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func isValidSingleQuotedShellArg(q string) bool {
	if len(q) < 2 || q[0] != '\'' || q[len(q)-1] != '\'' {
		return false
	}
	inner := q[1 : len(q)-1]
	if strings.ContainsAny(inner, "\r\n\x00") {
		return false
	}
	for i := 0; i < len(inner); i++ {
		if inner[i] == '\'' {
			if !strings.HasPrefix(inner[i:], `'\''`) {
				return false
			}
			i += 3
		}
	}
	return true
}

func isValidTermuxPrefix(prefix string) bool {
	if prefix == "" || !utf8.ValidString(prefix) {
		return false
	}
	if !filepath.IsAbs(prefix) {
		return false
	}
	for _, r := range prefix {
		if r == 0 || r == '\r' || r == '\n' || unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func resolveHookShebang(prefix string) string {
	const defaultShebang = "#!/bin/sh"
	if !isValidTermuxPrefix(prefix) {
		return defaultShebang
	}
	termuxSh := filepath.Join(filepath.Clean(prefix), "bin", "sh")
	if !filepath.IsAbs(termuxSh) {
		return defaultShebang
	}
	info, err := os.Lstat(termuxSh)
	if err != nil {
		return defaultShebang
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return defaultShebang
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0111 == 0 {
		return defaultShebang
	}
	return "#!" + termuxSh
}

func validateFallbackBinary(p string) string {
	if p == "" || strings.ContainsAny(p, "\r\n\x00") {
		return ""
	}
	clean := filepath.Clean(p)
	if !filepath.IsAbs(clean) {
		return ""
	}
	base := strings.ToLower(filepath.Base(clean))
	if strings.HasSuffix(base, ".test") || strings.HasSuffix(base, ".test.exe") {
		return ""
	}
	info, err := os.Stat(clean)
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0111 == 0 {
		return ""
	}
	return clean
}

func resolveCurrentEnvguardBinary() string {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
		exe = resolved
	}
	return validateFallbackBinary(exe)
}

func buildManagedHookBodyFromQuoted(quotedBin string) string {
	return strings.Join([]string{
		"# Installed by envguard",
		`ENVGUARD_BIN=""`,
		"if [ -x " + quotedBin + " ]; then",
		"  ENVGUARD_BIN=" + quotedBin,
		"elif command -v envguard >/dev/null 2>&1; then",
		`  ENVGUARD_BIN="envguard"`,
		"else",
		`  printf 'envguard: binary not found in PATH or at %s. Install envguard or add it to PATH.\n' ` + quotedBin + " >&2",
		"  exit 1",
		"fi",
		`echo "Running envguard pre-commit scan..."`,
		`"$ENVGUARD_BIN" scan --staged || exit 1`,
	}, "\n")
}

func buildLegacyManagedHookBodyFromQuoted(quotedBin string) string {
	return strings.Join([]string{
		"# Installed by envguard",
		`ENVGUARD_BIN=""`,
		"if command -v envguard >/dev/null 2>&1; then",
		`  ENVGUARD_BIN="envguard"`,
		"elif [ -x " + quotedBin + " ]; then",
		"  ENVGUARD_BIN=" + quotedBin,
		"else",
		`  printf 'envguard: binary not found in PATH or at %s. Install envguard or add it to PATH.\n' ` + quotedBin + " >&2",
		"  exit 1",
		"fi",
		`echo "Running envguard pre-commit scan..."`,
		`"$ENVGUARD_BIN" scan --staged || exit 1`,
	}, "\n")
}

func buildManagedHookBody(fallbackBin string) string {
	if fallbackBin == "" {
		return strings.Join([]string{
			"# Installed by envguard",
			"if ! command -v envguard >/dev/null 2>&1; then",
			`  echo "envguard: binary not found in PATH. Install envguard or add it to PATH." >&2`,
			"  exit 1",
			"fi",
			`echo "Running envguard pre-commit scan..."`,
			"envguard scan --staged || exit 1",
		}, "\n")
	}
	return buildManagedHookBodyFromQuoted(shellSingleQuote(fallbackBin))
}

func backupExistingHookInRoot(hooksRoot *os.Root, absHooksDir string, data []byte, perm os.FileMode) (string, error) {
	if perm == 0 {
		perm = 0644
	}
	candidates := []string{"pre-commit.bak"}
	for i := 0; i < 8; i++ {
		candidates = append(candidates, fmt.Sprintf("pre-commit.bak.%d", time.Now().UnixNano()+int64(i)))
	}
	for _, backupName := range candidates {
		f, err := hooksRoot.OpenFile(backupName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
		if err != nil {
			if os.IsExist(err) {
				continue
			}
			return "", fmt.Errorf("failed to back up existing hook: %w", err)
		}
		_, writeErr := f.Write(data)
		closeErr := f.Close()
		if writeErr != nil {
			_ = hooksRoot.Remove(backupName)
			return "", fmt.Errorf("failed to back up existing hook: %w", writeErr)
		}
		if closeErr != nil {
			_ = hooksRoot.Remove(backupName)
			return "", fmt.Errorf("failed to back up existing hook: %w", closeErr)
		}
		return filepath.Join(absHooksDir, backupName), nil
	}
	return "", fmt.Errorf("failed to back up existing hook: backup filename collision")
}

// isEnvguardHookInstalled returns true only if the hook exactly matches an
// enforcing script generated by envguard (allowing any valid sh shebang).
func isEnvguardHookInstalled(content string) bool {
	normalized := strings.ReplaceAll(content, "\r\n", "\n")
	normalized = strings.TrimRight(normalized, "\n")
	idx := strings.IndexByte(normalized, '\n')
	if idx == -1 {
		return false
	}
	firstLine := strings.TrimSpace(normalized[:idx])
	if !strings.HasPrefix(firstLine, "#!") {
		return false
	}
	body := normalized[idx+1:]
	if body == managedHookBody || body == buildManagedHookBody("") {
		return true
	}
	lines := strings.Split(body, "\n")
	if len(lines) == 12 {
		if strings.HasPrefix(lines[2], "if [ -x ") && strings.HasSuffix(lines[2], " ]; then") {
			quoted := strings.TrimSuffix(strings.TrimPrefix(lines[2], "if [ -x "), " ]; then")
			if isValidSingleQuotedShellArg(quoted) && body == buildManagedHookBodyFromQuoted(quoted) {
				return true
			}
		}
		if strings.HasPrefix(lines[4], "elif [ -x ") && strings.HasSuffix(lines[4], " ]; then") {
			quoted := strings.TrimSuffix(strings.TrimPrefix(lines[4], "elif [ -x "), " ]; then")
			if isValidSingleQuotedShellArg(quoted) && body == buildLegacyManagedHookBodyFromQuoted(quoted) {
				return true
			}
		}
	}
	return false
}

func init() {
	initCmd.Flags().BoolVarP(&forceInit, "force", "f", false, "Overwrite an existing pre-commit hook")
	initCmd.Flags().BoolVar(&allowGlobalInit, "allow-global", false, "Allow installing the pre-commit hook into a global core.hooksPath directory")
	rootCmd.AddCommand(initCmd)
}
