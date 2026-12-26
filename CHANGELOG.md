# Changelog

All notable changes to `envguard` are documented in this file.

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
