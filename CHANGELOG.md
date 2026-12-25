# Changelog

All notable changes to `envguard` are documented in this file.

## [v1.4.0] - 2026-12-25

### Security & Detection
- Added CamelCase variable detection (`secretKey`, `apiKey`, `accessToken`, `basicAuth`) while avoiding false positives on words like `author` and `authority`.
- Removed trailing word-boundary constraints on token rules that can legally end with `-` (OpenAI, GitLab, Anthropic, Google, Telegram, Slack, PyPI, SendGrid, JWT).
- Extended `.env` hygiene checks (`.gitignore` verification, `DEBUG=true`, and `.env.example` drift) to all subdirectories (e.g., `backend/.env`), safely skipping submodules.
- Isolated `envguard scan --staged` so `.envguardignore` is read strictly from the Git index rather than unstaged working-directory edits.
- Hardened `envguard init` hook detection to reject non-enforcing invocations such as `envguard scan --staged || true`, `|| :`, `|| exit 0`, piped commands, or trailing `exit 0` without `set -e`.

### Trust & Distribution
- Added `SECURITY.md`, `CHANGELOG.md`, and `.pre-commit-hooks.yaml` for the `pre-commit` framework.
- Pinned GitHub Actions workflows (`actions/checkout` and `actions/setup-go`) to immutable commit SHAs.
- Documented known limitations clearly in `README.md`.

## [v1.3.0]
- Blocked oversized text file bypasses (`>5MB`) with `SCAN-FILE-TOO-LARGE` while skipping oversized binaries.
- Skipped Git submodules and nested Git repositories during `ScanDir` to prevent `git check-ignore` exit 128 failures.
- Added JSON key matching, suffixed env names (`SECRET_KEY=...`), password-only database URLs, dual-threshold entropy for hex secrets, and OpenAI word-boundary filtering.
- Added Azure Storage, DigitalOcean, Postman, and Shopify rules, Docker `network_mode: host` check, and `envguard version`.

## [v1.2.0]
- Added SARIF 2.1.0 output (`--sarif`), strict redaction for weak passwords and short secrets, comment-only `envguard:ignore` with rule scoping, decoupled `ScanStaged` from working tree, expanded detection rules, and aligned `go.mod` to Go 1.21.

## [v1.1.0]
- Added UTF-16 decoding, safe `--force` hook backups, global `core.hooksPath` warning, `.env` protection from broad `.envguardignore` wildcards, and expanded unit test coverage.

## [v1.0.0]
- Initial release of `envguard` CLI.
