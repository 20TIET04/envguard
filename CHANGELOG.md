# Changelog

All notable changes to `envguard` are documented in this file.

## [1.7.1] - 2026-12-29

### Security Fixes & Hardening
- **Symlink-Aware `[includeIf]` Path Matching & `symLink/..` Normalization (`PR #18`, `RT4-01` macOS fix, `M-01`):**
  - Canonicalized symlinked path prefixes (e.g. macOS `/var -> /private/var`) during `[includeIf "gitdir:..."]` and `[includeIf "gitdir/i:..."]` matching in `internal/gitutil/includeif.go` (`canonicalizeIncludeIfPath`, `canonicalizeExistingSymlinks`) while returning literal configured `core.hooksPath` values so escaping hooks path rejections trigger reliably across macOS, Linux, and Windows.
  - Updated `canonicalizeExistingSymlinks` to walk path segments left-to-right and resolve existing segments via `filepath.EvalSymlinks` before applying `..`, eliminating premature `filepath.Clean` lexical collapse of `symLink/..` while preserving Windows drive/UNC roots and stopping cleanly on non-existent paths, broken symlinks, loops, or permission errors.
- **Fail-Closed `envguard init` on Unhonored `[includeIf]` Hooks Paths (`H-01`):**
  - Updated `gitutil.HooksDir` (`internal/gitutil/git.go`) and `installPreCommitHookWithOptions` (`cmd/init.go`) so that when envguard's canonicalized `[includeIf]` fallback matches a `core.hooksPath` that Git itself does not honor (diverging from the canonicalized `git rev-parse --git-path hooks` directory), `envguard init` fails closed with exit code `2` and an actionable error instead of installing a dead hook, while preserving existing escaping/relative/global `core.hooksPath` rejections first and allowing paths resolving to the same physical directory.

### CI & Release Supply-Chain Hardening
- **Release Supply-Chain Hardening (`.github/workflows/release.yml`, `cmd/v166_test.go`, `PR #17`, `M-03`–`M-05`):**
  - Added SPDX JSON SBOM generation (`envguard_<tag>_sbom.spdx.json`) via SHA-pinned `anchore/sbom-action` in the read-only `build` job before computing `dist/checksums.txt`, with hardened `jq -e` validation checking the `SPDX-` version prefix, non-empty `.packages` array with valid non-empty string names, and expected `github.com/20TIET04/envguard` and `github.com/spf13/cobra` entries.
  - Added a read-only `workflow_dispatch` dry-run verification job (`verify-dry-run`, guarded to `github.event_name != 'push' || !startsWith(github.ref, 'refs/tags/v')`) exercising `actions/upload-artifact` (`v7.0.2`) -> `actions/download-artifact` (`v8.0.2`), `sha256sum -c checksums.txt`, and SBOM validation while skipping signing, attestation, and release creation on non-push or non-tag runs.
  - Guarded `publish` strictly to `github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')` with scoped job-level permissions (`contents: write`, `id-token: write`, `attestations: write`), pre-publish checksum verification, keyless Cosign signing (`sigstore/cosign-installer`, producing `checksums.txt.sigstore.json`), and SLSA Build Level 2 GitHub build provenance attestations (`actions/attest-build-provenance`), enforced by tightened least-privilege and publish-guard assertions in `TestV166EG10WorkflowPermissionsAndGoToolchain`.
- **macOS CI Runner Availability (`.github/workflows/ci.yml`):**
  - Switched the `cross-platform-test` macOS matrix entry from `macos-latest` (arm64) to the officially supported, non-deprecated `macos-26-intel` standard x64 runner to avoid arm64 capacity queue timeouts while keeping full `go test -race` coverage.
- **GitHub Actions Dependency Bumps (Dependabot):**
  - Updated SHA-pinned workflow actions across CI and release workflows: `actions/checkout` (`v7.0.1`), `actions/setup-go` (`v7.1.0`), `actions/upload-artifact` (`v7.0.2`), and `actions/download-artifact` (`v8.0.2`).
- **Verification Documentation (`README.md`, `SECURITY.md`):**
  - Added release artifact verification instructions (`sha256sum -c`, `cosign verify-blob`, `gh attestation verify`, and SPDX SBOM inspection) applying starting with `v1.7.1`.

## [1.7.0] - 2026-12-29

### Cross-Platform CI, Test Speed, Supply-Chain Hygiene & High-Signal Rules
- **Cross-Platform CI Matrix & Windows `govulncheck` (`.github/workflows/ci.yml`, `.github/workflows/release.yml`):**
  - Added a `cross-platform-test` matrix job running `go test -race -count=1 ./...` on `macos-latest` and `go test -count=1 ./...` on `windows-latest` (without `-race` because Go's race detector requires `CGO_ENABLED=1` and a guaranteed 64-bit MinGW/GCC toolchain, while Windows release binaries build with `CGO_ENABLED=0`) alongside the existing `ubuntu-latest` job, reusing pinned action commit SHAs and Go `1.26.x`.
  - Added `govulncheck -mode=binary dist/envguard.exe` to the read-only `build` job in `.github/workflows/release.yml` (covering Windows-only indirect dependencies such as `github.com/inconshreveable/mousetrap`) while keeping `contents: write` confined to the `publish` job.
- **Cross-Platform Path & Hook Handling (`internal/output/sarif.go`, `internal/scanner/fs_guard.go`, `cmd/init.go`):**
  - Updated `encodeSARIFURI` to normalize Windows backslash separators prior to terminal-text sanitization (preserving Bidi/C1 escaping) and format Windows drive-letter (`C:\...`) and UNC (`\\server\share\...`) paths as valid RFC 8089 `file://` URIs without percent-encoding drive colons (`C%3A`), backed by focused unit tests (`internal/output/sarif_v170_batch3_test.go`).
  - Fixed `RawPathPrefixes` in `internal/scanner/fs_guard.go` to preserve Windows drive-relative paths (`C:sub\file`) without inserting an extra root separator, guarded the POSIX `0111` executable-bit check on existing managed hooks in `cmd/init.go` with `runtime.GOOS != "windows"`, and added Windows-safe test guards for POSIX permission/NTFS-illegal-filename tests.
- **Single-Build `TestMain` Binary Caching (`cmd/testmain_test.go`, `cmd/*_test.go`):**
  - Refactored `buildEnvguardTestBinary` (plus manual build call sites in `cmd/v163_test.go` and `cmd/opencode_cleanup_test.go`) to compile the `envguard` CLI binary once per `cmd` package test run inside `TestMain` into a dedicated temp directory removed after `m.Run()` exits, cutting warm `go test -race -count=1 ./cmd` execution time roughly in half.
- **Dependabot & Bounded Fuzzing CI (`.github/dependabot.yml`, `.github/workflows/ci.yml`):**
  - Added weekly `.github/dependabot.yml` update schedules for `gomod` and `github-actions` (max 5 open PRs each).
  - Added a parallel `fuzz` job in `.github/workflows/ci.yml` (`-fuzztime=5s` on PR/push; `-fuzztime=30s` on weekly `schedule` and `workflow_dispatch`) covering `FuzzDockerComposeReader`, `FuzzParseComposeShortPort`, `FuzzParseIgnoreDirectiveForLang`, and `FuzzTerminalText`.
- **High-Signal Secret Provider Rules (`internal/scanner/rules.go`, `internal/scanner/scanner.go`):**
  - Added 6 curated, non-overlapping, prefix-anchored `CRITICAL` rules (32 rules total): `LINEAR-API-KEY` (`lin_api_`), `PLANETSCALE-TOKEN` (`pscale_tkn_`/`pscale_oauth_`/`pscale_pw_`), `SUPABASE-TOKEN` (`sbp_`/`sb_secret_`), `GROQ-API-KEY` (`gsk_`), `DOPPLER-TOKEN` (`dp.{pt,st,sa,scim,audit}.`), and `GRAFANA-TOKEN` (`glsa_`/`glc_eyJ`), paired with placeholder/low-entropy validation (`isValidPrefixedProviderToken`) and comprehensive unit tests (`internal/scanner/v170_batch3_test.go`).
- **Documentation (`README.md`):**
  - Updated the rule count and provider list, added a concise performance/concurrency summary (batched `--staged`, single-pass `dir`, bounded deterministic worker pool), and documented that `envguard init` inside Git submodules requires `--allow-global` while read-only `scan`, `--staged`, and `--history` work normally.

### Performance, Batching & Bounded Concurrency
- **Batched `git cat-file` for `--staged` (`internal/gitutil`, `internal/scanner`):**
  - Added `gitutil.StagedEntries` (`git diff --cached --raw --no-abbrev ... -z`) and deadlock-free `gitutil.CheckObjectsBatch` (`git cat-file --batch-check` with concurrent stdin writing, `limitedBuffer` stderr cap, and early-abort child termination on protocol/read errors).
  - Replaced per-file `StagedFileSize`/`StagedFileContent`/`StagedFileSample` subprocesses in `ScanStagedWithOptions` with a single `CheckObjectsBatch` metadata pass followed by a single `ReadBlobsBatch` (`git cat-file --batch`) stream, deduplicating shared staged blob SHAs and reading only a `4096`-byte sample for `>5 MiB` blobs without buffering full contents in Go memory.
  - Tightened `ReadBlobsBatch` to validate specs against control characters, verify `blob` object types, and assert exact `'\n'` record terminators.
- **Single-Pass Directory Walk, Deduplicated Git/File Reads & Explicit Env Flag Checks (`internal/scanner`):**
  - Consolidated `ScanDirWithOptions` into a single `filepath.WalkDir` traversal inside `os.OpenRoot`, deduplicating `IsGitRepo`, `IgnoredFiles`, `TrackedFiles`, and `IgnoredFilesNoIndex` queries to execute once per scan.
  - Added a per-scan `gitignoreCache` so nested `.gitignore` files are parsed once per directory during non-Git scans, shared single file reads across secret scanning, `HYGIENE-DEBUG-ENABLED`, and `HYGIENE-ENV-DRIFT`, precompiled `DefaultRules()` regexes once, and replaced the implicit `checkEnvFlags = false` coupling with explicit per-file tracking.
- **Thread-Safe Per-Scan `WarnWriter` & Bounded Worker Pools (`internal/scanner`, `cmd`):**
  - Added `WarnWriter io.Writer` and `Workers int` (`0` = auto `min(runtime.GOMAXPROCS(0), 8)`, `1` = serial, `< 0` rejected, `> 32` clamped to `32`) to `ScanOptions` and `HistoryOptions`, serialized warnings per line via a mutex-guarded `warnSink` (retaining `WarningWriter` only as a mutex-guarded legacy fallback when `WarnWriter == nil`), and wired `cmd/scan.go` to pass `cmd.ErrOrStderr()`.
  - Applied unbuffered bounded worker pools across `dir`, `--staged`, and `--history` scans with deterministic `sortFindings` ordering so parallel and serial runs produce identical findings, SARIF output, `partialFingerprints`, baselines, and exit codes under `-race`.
- **Benchmarks (`internal/scanner/bench_test.go`):**
  - Added reproducible benchmarks for `ScanDirWithOptions`, `ScanStagedWithOptions` (100 and 500 staged files), and `scanFileContentWithRules` (minified line and NUL-padded secondary pass).

### Security Fixes & Hardening
- **Source/Code/Markup `*.env.<code_ext>` Classification & Lexer Routing (`RT5-01`):**
  - Extracted dotenv/direnv filename classification policy (`isDotEnvFamilyFileName`, `isEnvrcFileName`, `isEnvOrEnvrcFileName`, `isNonEnvCodeExtension`) into `internal/scanner/env_paths.go`.
  - Excluded explicit source, code, and markup extensions (`.js`, `.jsx`, `.ts`, `.tsx`, `.mjs`, `.cjs`, `.mts`, `.cts`, `.go`, `.py`, `.rs`, `.java`, `.cs`, `.c`, `.cc`, `.cpp`, `.cxx`, `.h`, `.hpp`, `.rb`, `.php`, `.swift`, `.dart`, `.kt`, `.kts`, `.scala`, `.groovy`, `.zig`, `.lua`, `.sql`, `.proto`, `.html`, `.htm`, `.xhtml`, `.css`, `.scss`, `.less`, `.vue`, `.svelte`, `.md`, `.markdown`) from sensitive `.env` filename hygiene rules (`HYGIENE-STAGED-ENV-FILE`, `HYGIENE-ENV-NOT-IGNORED`, `HYGIENE-HISTORY-ENV-FILE`) while keeping `.env`, `.envrc`, `.env.*` / `*.env.*` environment and backup suffixes (`.local`, `.production`, `.bak`, `.env.sh`, `prod.env.example.local`, `secrets.env.dist.prod`), secret content scanning, NUL-padded polyglot scanning, and `>5 MiB` (`SCAN-FILE-TOO-LARGE`) enforcement active across all files.
  - Updated `commentStylesForPath` in `internal/scanner/ignore_lexer.go` to resolve explicit language extensions (including `.ts`, `.js`, `.go`, `.sh`, etc.) before falling back to `#`-only dotenv comment handling, preventing `# envguard:ignore` smuggling inside multiline template literals and restoring legitimate `// envguard:ignore` comments in files such as `app.env.ts`.
- **Regular-File `.git` `gitdir:` / `commondir` Validation, Linked Worktree Verification & Empty `core.hooksPath` Rejection (`RT5-02`):**
  - Hardened `ValidateDotGit` / `rejectSymlinkDotGit` (`internal/scanner/fs_guard.go`) across `ScanDir`, `ScanStaged`, `ScanHistory`, and `envguard init` to read regular `.git` files with an 8 KiB bounded `os.OpenRoot` check (rejecting oversized, binary/NUL, or malformed files with exit code `2`), resolve relative `gitdir:` targets without pre-check `filepath.Clean` collapsing, and validate both `gitdir:` and optional `<gitdir>/commondir` targets via `rejectSymlinkTarget`.
  - Hardened `envguard init` (`cmd/init.go`, `scanner.VerifiedWorktreeCommonDir`) so external `CommonDir` paths outside `repoRoot` are trusted without `--allow-global` only for verified linked `git worktree` checkouts (requiring `<gitdir>/gitdir` to exist as a regular non-symlink file mutually resolving back to `<repoRoot>/.git` via `os.SameFile` under `<commondir>/worktrees/<name>`). Arbitrary external `gitdir:` files (and submodule gitdirs lacking a worktree backlink) now fail closed with exit code `2` unless `--allow-global` is explicitly supplied, while symlinked paths remain rejected unconditionally.
  - Updated `LocalHooksPath`, `GlobalHooksPath`, `EffectiveHooksPath`, `HooksDir` (`internal/gitutil/git.go`), and `envguard init` to detect and reject empty `core.hooksPath = ""` configurations with exit code `2` instead of resolving `./` to `<repoRoot>/pre-commit`.
- **Targeted Linear Lexer Fixes for Bash `$$` PID Expansion & PHP Heredoc/Nowdoc/Backticks (`RT5-03`):**
  - Updated `internal/scanner/ignore_lexer.go` and `findHeredocStarts` (`internal/scanner/scanner.go`) to distinguish even runs of `$` before `'` (POSIX PID expansion `$$'...'` -> non-escaping single quote) from odd runs (`$'...'`, `$$$'...'` -> ANSI-C escaping single quote).
  - Added bounded `O(N)` PHP heredoc (`<<<EOT`, `<<<"EOT"`), nowdoc (`<<<'EOT'`), and PHP 7.3+ indented closing terminator tracking (`maxPHPHeredocLabelLen = 128`, failing closed on malformed syntax) plus multiline/escaped PHP backtick (`multilineBT`, `backtickEscape`) execution string tracking, and expanded `FuzzParseIgnoreDirectiveForLang` seeds.

### Audit Cleanup & Reliability Fixes
- **Termux `$PREFIX` Shebang Validation (`cmd/init.go`):** Validated `PREFIX` (must be absolute UTF-8 without `\r`, `\n`, `\x00`, whitespace, or control characters) and inspected `<PREFIX>/bin/sh` with `os.Lstat` to require a regular non-symlink executable file, falling back cleanly to `#!/bin/sh` otherwise.
- **JSON & SARIF Bidi/C1 Sanitization (`internal/output/`):** Sanitized display fields (`File`, `RuleID`, `Description`, `Match`, `FixHint`, `Commit`) on a copy via `sanitize.TerminalText` in `PrintJSON`/`WriteJSON` and `WriteSARIF`, sanitized `artifactLocation.uri` before per-segment percent-encoding, and preserved `partialFingerprints` computation on the original unsanitized `Finding`.
- **Silent I/O Error Elimination & `.envguardignore` Buffer Cap (`internal/scanner/`):** Updated `LoadIgnoreMatcherFromReader` (now returning `(*IgnoreMatcher, error)`) to use a bounded `5 MiB` `bufio.Scanner` buffer (`maxIgnoreLineBytes`) and check `sc.Err()`, distinguished missing/symlink/oversized `.envguardignore` from permission/directory/read errors, propagated unexpected `isRegularNonSymlinkInRoot`, `gitutil.IgnoredFilesNoIndex`, `parseEnvKeys`/`checkEnvExampleDrift`, and secondary NUL-stripped scan pass errors via `errors.Join`, and avoided emitting misleading `.gitignore` hints when `IgnoredFilesNoIndex` fails.
- **Structural Git Index Lookup (`internal/gitutil/git.go`):** Replaced `git cat-file -e` existence probing in `IndexFileContent` with `git --literal-pathspecs ls-files --stage -z -- <path>` so genuinely absent stage-0 entries return `(nil, false, nil)` while non-repository, index, and missing/corrupted blob errors propagate to callers.
- **Multibyte UTF-8 Identifier Decoding (`internal/scanner/rules.go`):** Replaced `rune(val[0])` / `rune(p[0])` byte casts in `isLikelyCodeIdentifier` with `utf8.DecodeRuneInString`, properly classifying multibyte identifiers (Hebrew, Cyrillic, full-width) while rejecting empty strings and `utf8.RuneError`.
- **CI, Docs & Partial-Error Output Verification:** Added a `gofmt -l .` check step to `.github/workflows/ci.yml`, clarified `mode` (`dir, history, or staged`) in `action.yml` and `README.md`, documented the `go 1.24` module vs `Go 1.26.x` CI/release build policy in `README.md`, and added CLI tests verifying valid JSON/SARIF `stdout` on partial read errors (exit code `2`).

## [v1.6.7] - 2026-12-28

### Security Fixes & Hardening
- **`envguard init` Effective `core.hooksPath` Containment Across `[include]` / `[includeIf]` & Git Env (`RT4-01`):**
  - Updated `installPreCommitHookWithOptions` in `cmd/init.go` and `internal/gitutil/git.go` to validate containment against the actual effective hooks directory returned by `git rev-parse --git-path hooks` (which honors `[include]`, `[includeIf]`, and `GIT_CONFIG_COUNT` / `GIT_CONFIG_PARAMETERS`) rather than relying solely on direct `git config` queries.
  - Added `gitutil.CommonDir` (`git rev-parse --git-common-dir`) so legitimate `git worktree` setups remain supported while any hooks directory resolving outside both `repoRoot` and `commonDir` (or configured with `~` expansion) fails closed with exit code `2` unless `--allow-global` is explicitly passed.
  - Added `--includes` to `LocalHooksPath` and `GlobalHooksPath` for accurate diagnostic messaging, and kept symlinked hooks path/ancestor rejection (`rejectSymlinkHooksDir`) enforced unconditionally even with `--allow-global`.
- **Bounded Lexing for JS/TS Template Literals, ANSI-C `$'...'`, & Multiline Standard Strings (`RT4-02`):**
  - Hardened `internal/scanner/ignore_lexer.go` to track JS/TS `` `${...}` `` template literal expression nesting with a bounded stack (`maxTemplateNestingDepth = 32`, linear `O(N)` with no backtracking; depth overflow fails closed by disabling `envguard:ignore` for the affected region) so backticks inside nested strings/comments (e.g. `` `${'`'}` ``) cannot prematurely close the template and smuggle inline `envguard:ignore` directives.
  - Added ANSI-C `$'...'` quote escaping (`\'`, `\\`) for Bash/Shell/direnv `.envrc*` while keeping standard `'...'` non-escaping, and tracked multiline `"..."` / `'...'` string state across lines (native newlines in Rust, Shell, PHP, PowerShell; trailing `\` line continuations in Python, JS/TS, C/C++), ensuring legitimate comments after a closing quote continue to work while directives smuggled inside strings fail closed (`rc=1`).
  - Expanded `FuzzParseIgnoreDirectiveForLang` seed corpus with template literal, ANSI-C quote, and multiline string smuggling cases.
- **Raw Path Component `os.Lstat`, Untrusted `TMPDIR`/`HOME` Removal, `.git` & `PWD` Symlink Guards (`RT4-03`):**
  - Eliminated pre-check `filepath.Clean` folding across `rejectSymlinkTarget`, `ScanDirWithOptions`, `checkConfigHygiene`, `readRegularFileLimited`, `readFileSample`, and `WriteBaseline`, inspecting every raw left-to-right path prefix via `os.Lstat` before any `..` segment can collapse a symlink (`symdir/../target.txt` rejected with `rc=2`, while real non-symlink `./sub/../target.txt` continues to succeed).
  - Removed trust in `$TMPDIR` (`os.TempDir()`) and `$HOME` (`os.UserHomeDir()`) from symlink ancestor checks, unifying macOS canonical system symlink allowance (`runtime.GOOS == "darwin"` for `/tmp -> private/tmp`, `/var -> private/var`, `/etc -> private/etc` verified via `os.Readlink` when `!isFinal`) into a single shared helper (`scanner.IsAllowedSystemSymlinkAncestor`) used by both `internal/scanner/fs_guard.go` and `cmd/init.go`.
  - Added `os.Lstat` rejection (`rc=2`) for symlinked `.git` entries across `ScanDir`, `ScanStaged`, and `ScanHistory` (preserving regular `.git` gitdir files used by worktrees/submodules) and validated `$PWD` for non-allowed symlink components when scanning relative targets such as `.` (`cd symrepo && envguard scan .`).
- **Compound `*.env.<suffix>` & `.envrc.*` Hygiene and Text/Polyglot Coverage (`RT4-04`):**
  - Unified case-insensitive (`strings.ToLower`) matching in `IsSensitiveEnvFile` and `isTextExtensionPath` across `.env`, `.env.*`, `*.env`, `*.env.*`, `.envrc`, and `.envrc.*`.
  - Restricted template exemptions (`.example`, `.sample`, `.template`, `.dist`, `.schema`) strictly to the literal final filename suffix (so files like `prod.env.example.local` or `secrets.env.dist.prod` remain flagged by hygiene rules) and strictly to filename hygiene checks without disabling secret content, NUL-padded polyglot, or `>5 MiB` (`SCAN-FILE-TOO-LARGE`) scanning on files such as `app.env.production`, `prod.env.local`, and `prod.env.bak`.
- **Reproducible Build Flag Consistency:**
  - Added `-trimpath` to `go build` commands in `.github/workflows/ci.yml` and `action.yml` to match `.github/workflows/release.yml`.

## [v1.6.6] - 2026-12-28

### Security Fixes & Hardening
- **Git Subprocess Hardening (`EG-19`):**
  - Centralized all Git invocations in `internal/gitutil` through `gitCommand`, passing `--no-pager`, `--no-optional-locks`, `-c core.fsmonitor=false`, `-c core.pager=cat`, `-c diff.external=`, and `GIT_TERMINAL_PROMPT=0` so scanning an untrusted repository checkout cannot execute `.git/config` `core.fsmonitor` binaries or external diff drivers.
  - Added `--no-ext-diff --no-textconv` to `git diff` / `git log` calls, switched `StagedFileContent` from `git show` to plumbing `git cat-file blob`, checked `--worktree` config in `LocalHooksPath`, and bounded subprocess `stderr` capture to 64 KiB (`limitedBuffer`).
- **History Multi-Path Oversized Polyglot Bypass Fix (`EG-01`):**
  - Evaluated `shouldSkipOversizedBinary(hp.Path, sample[:n])` per path inside the `for _, hp := range paths` loop in `ScanHistoryWithOptions` instead of only checking `paths[0].Path`, preventing an oversized (>5 MiB) polyglot text/code file from bypassing `SCAN-FILE-TOO-LARGE` when an identical blob SHA also existed at a binary extension path.
- **Language-Aware `envguard:ignore` Lexer Hardening & Fuzzing (`EG-02`):**
  - Rebuilt inline `envguard:ignore` comment parsing in `internal/scanner/ignore_lexer.go` (`scanLineIgnoreWithState` / `parseIgnoreDirectiveForLang`) to prevent string/comment state inversion across Rust lifetimes (`'static`) and raw strings (`r"..."`, `r#"..."#`), C# verbatim strings (`@"..."`, `$@"..."`, `@$"..."`), C++14 digit separators (`1'000`) and raw strings (`R"delim(...)delim"`), TOML literal strings (`'C:\'`), Kotlin/Scala/C# non-escaping triple-quoted raw strings (`"""..."""`), and PowerShell backtick-escaped strings, `<# ... #>` block comments, and `@"..."@` here-strings.
  - Added `FuzzParseIgnoreDirectiveForLang` fuzz target testing single-line, multiline, JSON, and anti-smuggling invariants across 20 file formats.
- **Intermediate Symlink Traversal & `os.OpenRoot` Confinement (`EG-03`):**
  - Bumped `go.mod` minimum version to `go 1.24` and adopted `*os.Root` (`os.OpenRoot`) for confined directory/file reads across directory scanning, single-file scanning, `.gitignore` / `.envguardignore` loading, `.env` hygiene checks, and Docker Compose analysis.
  - Added full ancestor `os.Lstat` chain validation (`rejectSymlinkTarget`) across `ScanDirWithOptions`, `checkConfigHygiene`, `ScanStagedWithOptions`, `ScanHistoryWithOptions`, `LoadBaseline`, and `WriteBaseline` so intermediate symlink directories and symlinked roots fail closed with exit code `2`.
- **Fail-Closed `git cat-file --batch` Pipe & Stream Handling (`EG-04`):**
  - Updated `ReadBlobsBatch` and `HistoryBlobs` to close `stdout` and terminate the `git` subprocess before waiting on the stdin writer goroutine whenever an early parse or stream error occurs, eliminating a pipe deadlock when >64 KiB of SHAs remain queued on stdin.
  - Treated unexpected `"missing"` responses in `ReadBlobsBatch` and truncated NUL records (`io.ErrUnexpectedEOF`) in `HistoryBlobs` as hard errors instead of silently skipping blobs.
- **`envguard init` Local Escaping & Tilde `core.hooksPath` Enforcement (`EG-05`):**
  - Checked all ancestor components of `hooksDir` for symlinks prior to local/global classification, and required `--allow-global` whenever a local or worktree `core.hooksPath` uses `~` expansion or resolves outside the repository root (including external absolute paths).
- **Sensitive `.env` / `*.env` / `.envrc` Filename Hygiene Policy (`EG-06`):**
  - Expanded `IsSensitiveEnvFile` to treat `.env`, `*.env` (e.g. `prod.env`), and `.envrc` as sensitive across working-tree, `--staged`, and `--history` hygiene checks while exempting template suffixes (`.example`, `.sample`, `.template`, `.dist`, `.schema`) strictly from filename-based hygiene rules without skipping secret content scanning.
- **CI/CD Least-Privilege Permissions & Patched Go 1.26 Toolchain (`EG-10`):**
  - Split `.github/workflows/release.yml` into a read-only `build` job (`permissions: contents: read`) and an isolated `publish` job (`permissions: contents: write`) pinned to verified 40-char commit SHAs.
  - Upgraded `ci.yml`, `release.yml`, and `action.yml` to Go `1.26.x`, updated pinned `staticcheck` to `2026.2.2`, and added pinned `govulncheck@v1.11.0` checks (both source `./...` and `-mode=binary`).

## [v1.6.5] - 2026-12-27

### Security Fixes & DoS Hardening
- **YAML Complexity Limit Fail-Closed & Fallback (R3-1):**
  - Added explicit `truncated` tracking to `yamlParseState` in `CheckDockerComposeReaderWithOptions`.
  - When YAML recursion depth exceeds `32` or the shared node budget (`10,000`) is exhausted, the scanner breaks out immediately, emits finding `SCAN-YAML-LIMIT-EXCEEDED` (`SeverityHigh`), prints a sanitized warning to `stderr`, and runs the safe linear O(N) line-based scanner `checkDockerComposeLineFallback` while deduplicating by `(rule_id, line)`.
- **Unified Oversized File & Polyglot Binary Detection (R3-2):**
  - Unified oversized file (>5 MiB) handling across all four scan modes (single-file, directory walk, `--staged`, `--history`) via `shouldSkipOversizedBinary(relPath, sample)`.
  - A file exceeding 5 MiB is only skipped as binary if `isBin && !isTextExtensionPath(relPath) && !hasShebangPrefix(sample)`. Text-extension and shebang files exceeding 5 MiB with binary signatures or NUL padding emit `SCAN-FILE-TOO-LARGE` (`rc=1`), while genuine binaries (`.png`, `.jpg`, `.bin`) continue to be skipped cleanly (`rc=0`).
- **Expanded Text File Detection & NUL-Split Secret Scanning (R3-3):**
  - Expanded `isTextExtensionPath` to include `build.gradle`, `.gradle`, `.npmrc`, `.netrc`, `.pypirc`, `.tfstate` (`terraform.tfstate`), `id_rsa`, `id_ed25519`, `id_ecdsa`, `id_dsa`, `.j2`, `.jinja2`, `.bak`, `.nix`, `.dist`, and added `hasShebangPrefix` to recognize extensionless executable text scripts (`#!`).
  - Added a secondary NUL-stripped scan pass for text files containing `\x00` bytes to detect secrets split by smuggled NUL bytes without false positives or duplicates.
  - Switched `parseEnvKeys` to `prepareTextContentForPath` so NUL-padded `.env` files are correctly parsed for `HYGIENE-ENV-DRIFT`.
- **Shared Terminal Text Sanitization (R3-4):**
  - Extracted terminal sanitization to `internal/sanitize/sanitize.go` and applied it across `stdout` (printers), `stderr` (`warnf`), CLI error outputs, and `init` path warnings to prevent ANSI escape sequence and terminal injection attacks.
- **Docker Compose Wildcard IP & Port Expansion Hardening (R3-5):**
  - Updated `isWildcardHostIP` to use `net.ParseIP` and `ip.IsUnspecified()` (while preserving `*`) to detect `[::0]`, `[0:0:0:0:0:0:0:0]`, `[::ffff:0.0.0.0]`, and `${BIND_IP:-::0}`.
  - Added `expandComposeVarDefaults` to resolve `${VAR:-default}` / `${VAR-default}` in compose port specifications prior to splitting, strictly bounded by at most 5 expansion passes and 1024 bytes to neutralize exponential expansion bombs.
- **Init & Hook Hardening (R3-6):**
  - Updated `gitutil.GlobalHooksPath` to check `--system` config level (respecting `GIT_CONFIG_SYSTEM` and gracefully ignoring missing system config).
  - Updated `envguard init` to reject relative local `core.hooksPath` escaping the repository root with exit code `2` unless `--allow-global` is supplied.
  - Allowed standard macOS symlinks `/tmp -> /private/tmp` and `/var -> /private/var` on `runtime.GOOS == "darwin"` without weakening symlink component checks.
  - Handled unclosed quotes in `.env` variable assignments (e.g. `DEBUG="true`) so unclosed quote values are accurately inspected.
- **CI / Release Pipeline Hardening (R3-6):**
  - Pinned `go-version: '1.24.x'` in `.github/workflows/release.yml` and `action.yml`.
  - Added `staticcheck@2025.1.1` and `-trimpath` to `release.yml`, and stripped the `v` prefix when injecting `cmd.Version` (`${GITHUB_REF_NAME#v}`).

## [v1.6.4] - 2026-12-27

### Security Fixes & DoS Hardening
- **YAML Circular Alias Stack Overflow & Merge-Key DAG Bomb Prevention (N1–N2):**
  - Added cycle detection (`visited`), recursion depth limit (`32`), and a shared node-visit budget (`10,000`) to `inspectComposeGenericScalars` and recursive YAML AST traversals so circular aliases (`command: &loop [ *loop ]`) terminate safely without crashing.
  - Added memoization (`memo`), `inProgress` cycle tracking, merge-source deduplication, and a shared visit budget to `yamlMappingEntries` so exponential `O(2^d)` merge-key DAG bombs (`<<: [*a, *a]`) complete in milliseconds.
- **Root Symlink Fail-Closed Enforcement (N3):** `ScanDirWithOptions` and `checkConfigHygiene` now check `os.Lstat` on the scan root before walking and return an explicit security error (exit code `2`) when the root itself is a symlink.
- **Git History NUL-Delimited Parsing (`--history`):** Switched `gitutil.HistoryBlobs` to `git log --raw -z` with streaming NUL-delimited parsing so paths containing `\t`, `\n`, or quotes are never quoted or bypassed for `.env`, `docker-compose.yml`, and `.envguardignore` checks.
- **Text-Extension NUL Padding & Polyglot Protection:** Defined an explicit text/code/config extension allowlist (`.txt`, `.env*`, `.js`, `.ts`, `.py`, `.go`, `.yml`, `.yaml`, `.json`, `.sh`, `Dockerfile*`, `compose*.yml`, etc.). Files with these extensions within the 5 MiB limit that contain >35% NUL padding or binary headers (such as PNG polyglots) are no longer silently skipped; NUL/non-printable bytes are stripped to scan printable segments while emitting a warning to `stderr`, and true binary files (`.png`, `.jpg`, `.pdf`, `.bin`, etc.) remain cleanly skipped with exit code `0`.
- **`envguard init` Hardening:**
  - Inspected all ancestor path components of `hooksDir` via `os.Lstat` so `core.hooksPath=<symlink_ancestor>/subhooks` is rejected with exit code `2`.
  - Switched hook writes (and permission restoration) to atomic `os.CreateTemp` + `Chmod(0755)` + `os.Rename` inside `hooksDir` to close TOCTOU windows.
  - Refused installing into global `core.hooksPath` by default (exit code `2`) and added `--allow-global` for explicit opt-in.
  - Updated the generated `pre-commit` script to check `command -v envguard`, fall back to the validated absolute path of the `envguard` binary used during `init`, or print a clear diagnostic error instead of `envguard: not found`.
- **Unified 5 MiB & `Lstat` File Read Bounds:** Added `readRegularFileLimited` and applied it across `.env` flag checks, `.env` drift key parsing, `.envguardignore`, `.gitignore`, and `LoadBaseline`, added `os.Lstat` + atomic writes to `WriteBaseline`, and enforced a 5 MiB `StagedFileSize` check inside `gitutil.IndexFileContent`.

### Regression, Hygiene & Output Fixes
- **Docker Compose Regressions & Improvements (N4–N7):**
  - Added decoded multiline scalar fallback (`item.Value` at `item.Line`) in `inspectComposeVolumes`, `inspectComposeEnvOrArgs`, and `inspectComposeGenericScalars` for split `docker.sock` and weak-password payloads.
  - Restored `healthcheck.test` inspection in `inspectComposeService`.
  - Updated `parseComposeShortPort` and `classifyComposePortExposure` to split on `:` outside `${...}` and evaluate `${VAR:-default}` / `${VAR-default}` defaults.
  - Propagated service-level flow-mapping `# envguard:ignore` comments in `inspectComposeService` (honoring `--no-ignore`).
  - Added `/run/docker.sock` detection alongside `/var/run/docker.sock` in short, long, and fallback Compose checks.
- **Staged Colon-Prefixed Paths (N8):** Used the explicit `:0:` Git index stage prefix across `StagedFileSize`, `StagedFileSample`, `StagedFileContent`, and `IndexFileContent` so staged files like `0:secret.txt` scan reliably.
- **`.env` & `.gitignore` Hygiene Accuracy:**
  - Updated `.env` unsafe-flag parsing to handle optional `export `, single/double-quoted values, adjacent unquoted `#comment`, and both `DEBUG` and `*_DEBUG` variables.
  - Updated non-Git `.gitignore` evaluation to apply rules in order (last match wins) with `!` negation and directory prefixes (`backend/`).
  - Improved `HYGIENE-ENV-NOT-IGNORED` `fix_hint` inside Git repositories to advise `git rm --cached <file>` when `.env` is force-tracked despite being listed in `.gitignore`.
- **CLI Output, SARIF & CI Hardening:**
  - Displayed `filepath.Base(root)` instead of `.` when scanning a single file (`envguard scan path/to/file.txt`).
  - Auto-disabled ANSI colors on non-TTY outputs and when `NO_COLOR` is set, and sanitized ANSI escape sequences and control characters from printed output to prevent terminal injection.
  - Added `partialFingerprints.primaryLocationLineHash` to SARIF 2.1.0 results for GitHub Code Scanning alert deduplication.
  - Added `--` before `"$INPUT_PATH"` in `action.yml` to prevent flag injection, and pinned `staticcheck@2025.1.1` with Go `1.24.x` in `.github/workflows/ci.yml`.

## [v1.6.3] - 2026-12-27

### Security Fixes
- **Symlink Traversal & Hook Overwrite Prevention (High):**
  - Updated `ScanDirWithOptions` and `checkConfigHygiene` to detect and skip symlinks (`d.Type()&fs.ModeSymlink != 0`) and non-regular files inside `filepath.WalkDir`, and added `os.Lstat` guards before reading `.env*`, `.env.example`/`.env.sample`/`.env.template`, `.gitignore`, `.envguardignore`, and `docker-compose` files so the scanner never reads outside the repository or bypasses `maxFileSizeBytes`.
  - Hardened `envguard init` (including `--force`) to inspect `.git`, `.git/hooks`, and `.git/hooks/pre-commit` with `os.Lstat` and immediately refuse symlink targets without modifying or `chmod`-ing them, and created hook backups with `O_CREATE|O_EXCL`.
- **PGP Private Key Block Detection (High):** Updated `PRIVATE-KEY` regex to match ASCII-armored `PGP PRIVATE KEY BLOCK` headers alongside PEM formats, ensured `Redact` masks the header cleanly, and updated `privateKeyHashMaterial` to read past PGP/PEM armor headers (`Version:`, `Comment:`, etc.) so rotated PGP keys produce distinct baseline fingerprints.
- **Staged Scan OOM Prevention (High):** Added `gitutil.StagedFileSize` (`git cat-file -s`) and `gitutil.StagedFileSample` (`StdoutPipe` + `io.LimitReader` with clean subprocess termination) so `ScanStagedWithOptions` checks staged blob sizes first and samples only 4 KiB for oversized blobs (>5 MiB) before emitting `SCAN-FILE-TOO-LARGE` without buffering full blobs in memory.
- **`--no-ignore` Enforcement on Inline Comments (High):** Propagated `NoIgnore` through `scanReaderWithOptions`, `CheckDockerComposeReaderWithOptions`, `checkUnsafeEnvFlagsReaderWithOptions`, `ScanStagedWithOptions`, and `ScanHistoryWithOptions` so `--no-ignore` disables both `.envguardignore` and inline `envguard:ignore` directives across all scan modes.

### Operational & Parser Improvements
- **Distinct CLI Exit Codes (`0`, `1`, `2`):** Separated operational/input/I/O/Git errors (exit code `2`) from completed scans with findings (exit code `1`) and clean scans (exit code `0`), and documented the exit code table in `README.md`.
- **Real `yaml.v3` Docker Compose Analysis:** Rebuilt `CheckDockerComposeReader` on `gopkg.in/yaml.v3` (`yaml.Node`) to preserve exact line numbers, honor inline `envguard:ignore` comments only when `NoIgnore == false`, support `environment` mappings and sequences, YAML anchors/aliases and `<<` merge keys, multiline scalars, long-syntax `volumes`, and exposed `ports` detection (`HYGIENE-DOCKER-EXPOSED-PORT`), with graceful fallback for malformed YAML.
- **GitHub Actions & Static Analysis Hardening:** Added top-level `permissions: contents: read` and `staticcheck ./...` to `.github/workflows/ci.yml`, pinned all external actions across `ci.yml`, `codeql.yml`, and `release.yml` to verified 40-character commit SHAs, and removed unused internal helpers for zero `staticcheck` findings.

## [v1.6.2] - 2026-12-26

### Security Fixes
- **Database URL Redaction Leak & `@`-in-Userinfo Handling:** Added a shared URL authority splitter (`splitURLUserInfo`) that resolves credentials using the **last `@`** before the first `/`, `?`, or `#` across both `Redact` and `isTemplateDatabaseURL`. This prevents raw password leakage in CLI, `--json`, and `--sarif` outputs when usernames contain `@` (such as Azure `admin@server`) or passwords contain literal `@`, while accurately recognizing template passwords on `@`-bearing usernames without false positives.
- **POSIX Default Expansion Bypass (`${VAR-default}`):** Removed `-` from the `${...}` template reference pattern so POSIX fallback expressions containing hardcoded secrets (`${VAR-secret}`) are no longer silently skipped as templates.

### Detection Accuracy
- **Technical CamelCase Prefixes:** Allowed short numeric suffixes in technical prefixes (e.g. `sha256`, `oauth2`, `base64`) inside `camelWordsPattern` / `isCamelCaseWordsIdentifier` so dotted identifiers like `auth.crypto.sha256HexDigestV2` are not flagged, while preserving random-token detection.
- **Dated Release/SKU Slugs:** Widened numeric slug segments in `slugSegmentPattern` to up to 8 digits and generalized lowercase `sk-` slug filtering so dated identifiers like `sk-checkout-service-release-20261226` do not trigger false `OPENAI-API-KEY` alerts while real OpenAI keys remain detected.

### Parser & Encoding Hardening
- **YAML Block Scalars:** Updated `yamlBlockScalarPattern` to support indentation indicators before or after chomping markers (`|2-`, `>2+`) and optional YAML tags/anchors (`!!str |`, `&a |`).
- **Multiline `/* ... */` Comment Tracking:** Tracked block-comment state across lines in `scanReader` and passed it to `updateTripleQuoteStateForLang` and `updateBacktickState` so `"""` or `` ` `` inside multiline block comments cannot desynchronize string tracking in Java, Go, or JS/TS.
- **POSIX Shell Single Quotes:** Added `singleQuoteNoEscape` for `.sh`, `.bash`, and `.zsh` files so `\'` inside `'...'` is not treated as an escape sequence.
- **Digit-Prefixed Heredoc Delimiters:** Allowed heredoc delimiters starting with digits (e.g. `<<1EOF`) in Shell and Dockerfile parsing.
- **Docker Compose Multiline YAML Hygiene:** Tracked multiline quoted scalars and YAML block scalars inside `CheckDockerComposeReader` to block `envguard:ignore` smuggling.
- **Short NUL-Padded UTF-8 & BOM-less CJK UTF-16:** Raised NUL tolerance (up to 35% with readable text present) in `isBinaryBytes` when there is no binary signature and zero control/invalid-UTF-8 bytes, and added decoded-readability scoring in `detectBOMlessUTF16` for BOM-less UTF-16LE/BE CJK text (spanning `0x4E`–`0x9F` and Hangul/Kana).
- **Documentation:** Documented JavaScript regular expression literals containing quotes as a known limitation of line-oriented parsing in `SECURITY.md`.

## [v1.6.1] - 2026-12-26

### Regression Fixes
- **OpenAI Scoped Keys with 4+ Dashes:** Removed the hyphen-count cap from `sk-proj-` and `sk-svcacct-` keys, and restricted the legacy `sk-` hyphen exclusion strictly to lowercase CSS/slug-like identifiers lacking random uppercase/digit mixing.
- **Database URL & Template Exclusion:** Tightened `isTemplateReference` / `isTemplateDatabaseURL` so values are excluded only when the **entire** password matches an explicit, balanced template syntax (`${VAR}`, `{{ var }}`, `${{ secrets.X }}`, `$VAR`, `<placeholder>`), preventing real passwords containing `{{`, `${`, or `}}` from being dropped.

### Detection Accuracy
- **PascalCase Identifiers with Numeric/Version Suffixes:** Excluded multi-word PascalCase identifiers (3+ words with an optional numeric/version suffix such as `...InputV2`, `...Message2026`, `...99`) in `isLikelyCodeIdentifier` without suppressing random mixed-case passwords.
- **Dotted High-Entropy Tokens:** Refined the dotted i18n-key filter so tokens containing a high-entropy random segment (such as `v1.<random>` or `tok_<rand>.<rand>`) are still detected.
- **Docker Compose v2 Overrides:** Extended `IsDockerComposeFile` to recognize `compose.*.yml` and `compose.*.yaml` (e.g. `compose.prod.yml`).

### Security Hardening
- **`envguard:ignore` Smuggling Defenses:**
  - Handled single-line triple-quoted strings (`"""..."""` and `'''...'''`) so inline `#`/`//` inside them are never parsed as comments.
  - Enabled triple-quote tracking for Java Text Blocks (`.java`).
  - Added shell and Dockerfile heredoc tracking (`<<EOF`, `<<-EOF`, `<<'EOF'`, `<<"EOF"`, `<<\EOF`) to disable inline ignore directives inside heredoc bodies.
  - Added YAML multi-line double- and single-quoted scalar tracking.
  - Restricted `Dockerfile.*`, `Containerfile.*`, and `*.env` to `#` comments only, and disallowed `//` ignore comments in `.txt` files.
- **Multi-NUL Smuggling & Binary Signatures:** Upgraded `isBinaryBytes` to check known binary magic signatures and invalid-character ratios instead of immediately skipping readable UTF-8 files containing two `0x00` bytes (isolated NUL bytes are replaced with spaces before scanning).
- **Non-Latin BOM-less UTF-16LE/BE:** Enhanced `detectBOMlessUTF16` to detect BOM-less UTF-16LE/BE even when NUL bytes are scarce (e.g. >85% Arabic or Cyrillic in the first 1024 bytes) using UTF-8 readability exclusion, high-byte lane concentration, and UTF-16 text validation.

## [v1.6.0] - 2026-12-26

### Security Hardening & Bypass Fixes
- **Baseline Fingerprint Hardening (Schema v2):** Baseline fingerprints are now derived from an internal SHA-256 hash of the raw secret (never stored or printed) instead of the redacted match string, ensuring rotated or replaced secrets are always detected.
- **Complete Multi-Path History Scanning + `--no-ignore`:** `scan --history` now tracks every distinct path where a blob appeared instead of only its oldest path, preventing ignored paths from hiding subsequent copies in production paths or `.env` files. Added `--no-ignore` to bypass `.envguardignore` for full audits.
- **Executable Hook Verification:** `envguard init` now verifies executable permissions on an existing managed hook and automatically restores `0755` if the hook was left non-executable.
- **Language-Aware Inline Ignore Parsing:** Fixed `envguard:ignore` smuggling via escaped single quotes, escaped backticks, POSIX `--` separators in shell scripts, and multiline YAML/Python/JS strings.
- **Database URL Query Redaction:** Query parameters and fragments in matched database connection strings are now redacted (`?****`) across CLI, JSON, and SARIF outputs.
- **Long Lines, Single-NUL Smuggling & Oversized Files:** Replaced `bufio.Scanner` with `bufio.Reader` to scan lines exceeding 512 KiB cleanly, blocked single-NUL-byte smuggling into printable text files, raised `SCAN-FILE-TOO-LARGE` severity to `HIGH`, and ensured JSON/SARIF output stays valid even on scan errors.
- **UTF-32 / UTF-16 & `.env` Decoding:** Added UTF-32 BOM/BOM-less decoding, improved BOM-less UTF-16 detection for non-ASCII content (such as Arabic comments), and applied text decoding to `.env` hygiene and drift checks.

### Detection Accuracy & Polish
- Added 3 new rules (26 total): `STRIPE-WEBHOOK-SECRET`, `TWILIO-API-KEY`, and `AUTH-HEADER-SECRET` (`Bearer`/`Basic`).
- Added Go short variable declaration (`:=`) support, special-character password entropy support, `encryptionKey`/`signingKey`/`masterKey` matching, multi-URL comma-separated scanning, and multi-password inline YAML scanning in `docker-compose.yml`.
- Eliminated false positives on `${VAR}` template DB URLs, CSS/hyphenated `sk-` identifiers, `ALL_CAPS_SNAKE_CASE` constants, dotted i18n keys, and PascalCase type names — verified by a permanent precision/recall corpus test.
- Scanned tracked `build/` and `dist/` directories inside Git repos (relying on `.gitignore`), enabled `SilenceErrors` to avoid duplicate error printing, percent-encoded spaces in SARIF URIs, omitted empty SARIF `help` fields, and updated `SECURITY.md` and `action.yml`.

## [v1.5.0] - 2026-12-26
- Added Git history scanning (`--history`, `--max-commits`), baseline filtering (`--write-baseline`, `--baseline`), reusable GitHub Action (`action.yml`), explicit `.envguardignore` support for subdirectory `.env` hygiene, and simplified managed hook detection.

## [v1.4.0] - 2026-12-25
- Added CamelCase variable detection, subdirectory `.env` hygiene, index-only `.envguardignore` for `--staged`, `SECURITY.md`, `CHANGELOG.md`, `.pre-commit-hooks.yaml`, and SHA-pinned workflows.

## [v1.3.0]
- Blocked oversized text file bypasses (`>5MB`), skipped submodules in `ScanDir`, added dual-threshold hex entropy, expanded rules, Docker `network_mode: host` check, and `envguard version`.

## [v1.2.0]
- Added SARIF 2.1.0 output (`--sarif`), strict redaction, comment-only `envguard:ignore` with rule scoping, decoupled `ScanStaged`, expanded rules, and Go 1.21 compatibility.

## [v1.1.0]
- Added UTF-16 decoding, safe `--force` hook backups, global `core.hooksPath` warning, `.env` protection from broad `.envguardignore` wildcards, and unit test suite.

## [v1.0.0]
- Initial release of `envguard` CLI.
