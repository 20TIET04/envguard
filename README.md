# envguard

[![CI](https://github.com/20TIET04/envguard/actions/workflows/ci.yml/badge.svg)](https://github.com/20TIET04/envguard/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.21+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**"Is your repo safe to push?"** — A fast, single-binary Go CLI for pre-push readiness checks. `envguard` catches leaked secrets **and** common configuration hygiene mistakes (`.env` files, `.gitignore` gaps, `.env.example` drift, and risky `docker-compose.yml` settings) with clear, actionable fix hints.

## Sample Output

```text
$ envguard scan .
✗ Found 3 issue(s):

1. [HIGH] HYGIENE-ENV-NOT-IGNORED (.gitignore)
   Detail : backend/.env file exists in project but is not listed in .gitignore
   Match  : backend/.env
   Fix    : Add 'backend/.env' to your .gitignore file before committing.

2. [HIGH] HYGIENE-DOCKER-PRIVILEGED (docker-compose.yml:4)
   Detail : Docker container is configured with privileged: true
   Match  : privileged: true
   Fix    : Remove 'privileged: true' and grant only specific Linux capabilities if needed.

3. [CRITICAL] OPENAI-API-KEY (.env:2)
   Detail : OpenAI API Key detected
   Match  : sk-p****F1gH
   Fix    : Move this secret to an ignored .env file or secret manager and rotate the key.
```

## Features

- **Secret Scanning (23 Rules + Dual-Threshold Entropy):** Detects AWS (Access/Temp/Secret keys), Azure Storage, GitHub, GitLab, OpenAI, Anthropic, Google/Firebase, Stripe, Telegram, Slack tokens & webhooks, Discord webhooks, DigitalOcean, Postman, Shopify, npm, PyPI, Hugging Face, SendGrid, JWTs, private keys, and database/AMQP/Redis URLs — plus CamelCase/JSON/env variable detection, multi-secret line scanning, UTF-16 decoding, and dual-threshold Shannon Entropy (hex & mixed secrets) with placeholder filtering.
- **Config Hygiene Across the Whole Repo:**
  - Checks `.env` files at the root **and** in subdirectories (e.g. `backend/.env`) against `.gitignore`.
  - Flags `DEBUG=true` in unignored or staged `.env` files.
  - Detects key drift between `.env` and `.env.example` per directory.
  - Audits `docker-compose.yml` for `privileged: true`, `network_mode: host`, mounted `docker.sock`, and weak/default passwords.
  - Flags oversized text files (>5MB) with `SCAN-FILE-TOO-LARGE` instead of silently bypassing them.
- **Automatic Git Protection:** `envguard init` installs an enforcing `pre-commit` hook (with `.bak` backups on `--force`, rejection of non-enforcing hooks like `|| true`, and warnings for global `core.hooksPath`). `envguard scan --staged` reads both files and `.envguardignore` strictly from the Git index.
- **CI/CD & `pre-commit` Ready:** Strictly redacts secrets across all outputs, supports `--json`, **SARIF 2.1.0 (`--sarif`)**, configurable `--fail-on` thresholds, and the `pre-commit` framework.

## Installation

### From Source (Go 1.21+)

```bash
go install github.com/20TIET04/envguard@latest
```

### Using the `pre-commit` Framework

Add this to your `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/20TIET04/envguard
    rev: v1.4.0
    hooks:
      - id: envguard
```

## Usage

```bash
# Scan the current repository
envguard scan .

# Scan only Git staged files (reads files & .envguardignore from Git index only)
envguard scan --staged

# Output results as JSON (for CI/CD pipelines)
envguard scan --json .

# Output results as SARIF 2.1.0 (for GitHub Code Scanning)
envguard scan --sarif . > envguard.sarif

# Fail only on high or critical findings
envguard scan --fail-on high .

# Install automatic Git pre-commit hook (use --force to overwrite with backup)
envguard init

# Print installed version
envguard version
```

## Ignoring False Positives

- **Single line (comment-only):** Append `envguard:ignore` inside an actual comment (`#`, `//`, `/* */`, `--`, or `<!-- -->`). Directives inside string literals are ignored.
- **Rule-scoped ignore:** Suppress only a specific rule on a line without disabling other checks:

```text
TOKEN="not_a_real_secret_value_12345" # envguard:ignore:HIGH-ENTROPY-SECRET
```

- **Files or directories:** Add glob patterns to `.envguardignore` at the repository root. Broad wildcard or directory patterns will **not** hide sensitive `.env` files unless listed explicitly:

```text
fixtures/
*.mock.json
*_test.go
```

## Known Limitations

`envguard` is designed as a fast local pre-push guardrail and CI check — not a single line of defense. Always pair it with server-side protections such as GitHub Secret Scanning / Push Protection.

- **Git commit history:** Currently scans the working directory or staged index only; historical commits are not scanned yet (planned for `v1.5.0`).
- **Binary files:** Files containing null bytes (`0x00`) in their first 512 bytes (excluding UTF-16 text) are skipped as binary.
- **Oversized text files:** Text files larger than 5MB are not scanned line-by-line; instead, they emit a `SCAN-FILE-TOO-LARGE` finding so they cannot bypass review silently.
- **Submodules & nested repos:** Git submodules and nested Git repositories are skipped during directory scans and should be scanned independently.
- **Hook bypasses:** Local Git hooks can always be bypassed with `git commit --no-verify`, so running `envguard scan .` in CI is strongly recommended.

## Security & Changelog

- Report vulnerabilities privately following [SECURITY.md](SECURITY.md).
- See [CHANGELOG.md](CHANGELOG.md) for release history.

## License

MIT
