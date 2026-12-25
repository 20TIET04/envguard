# envguard

[![CI](https://github.com/20TIET04/envguard/actions/workflows/ci.yml/badge.svg)](https://github.com/20TIET04/envguard/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.21+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A fast, lightweight Go CLI tool that scans repositories for leaked secrets and configuration hygiene issues before you push to GitHub.

## Sample Output

```text
$ envguard scan .
✗ Found 3 issue(s):

1. [HIGH] HYGIENE-ENV-NOT-IGNORED (.gitignore)
   Detail : .env file exists in project but is not listed in .gitignore
   Match  : .env
   Fix    : Add '.env' to your .gitignore file before committing.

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

- **Secret Scanning (23 Rules + Dual-Threshold Entropy):** Detects AWS (Access/Temp/Secret keys), Azure Storage, GitHub, GitLab, OpenAI, Anthropic, Google/Firebase, Stripe, Telegram, Slack tokens & webhooks, Discord webhooks, DigitalOcean, Postman, Shopify, npm, PyPI, Hugging Face, SendGrid, JWTs, private keys, and database/AMQP/Redis URLs (including password-only URLs) — plus multi-secret line scanning, UTF-16 decoding, and dual-threshold Shannon Entropy (for both hex and mixed secrets) with placeholder filtering.
- **Config Hygiene & Scan Integrity:**
  - Ensures `.env` files are listed in `.gitignore`.
  - Flags unsafe `DEBUG=true` settings in unignored or staged `.env` files.
  - Detects key drift between `.env` and `.env.example`.
  - Audits `docker-compose.yml` for `privileged: true`, `network_mode: host`, mounted `docker.sock`, and weak/default passwords.
  - Flags oversized text files (>5MB) with `SCAN-FILE-TOO-LARGE` instead of silently bypassing them, while safely skipping binary files and Git submodules.
- **Automatic Git Protection:** `envguard init` installs a `pre-commit` hook (with automatic `.bak` backup on `--force` and warnings for global `core.hooksPath`). `envguard scan --staged` inspects only the Git index, decoupled from unstaged working-directory files.
- **Safe Output & CI/CD Ready:** Strictly redacts matched secrets and weak passwords across all outputs, supports `--json` and **SARIF 2.1.0 (`--sarif`)** for GitHub Code Scanning, configurable `--fail-on` severity thresholds, comment-only inline ignores, and `.envguardignore`.

## Installation

### From Source (Go 1.21+)

```bash
go install github.com/20TIET04/envguard@latest
```

Or build locally:

```bash
git clone https://github.com/20TIET04/envguard.git
cd envguard
go build -o envguard .
```

## Usage

```bash
# Scan the current repository
envguard scan .

# Scan only Git staged files (Git index only)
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

- **Single line (comment-only):** Append `envguard:ignore` inside an actual comment (`#`, `//`, `/* */`, `--`, or `<!-- -->`). Directives inside string literals are ignored to prevent accidental or intentional bypasses.
- **Rule-scoped ignore:** Suppress only a specific rule on a line without disabling other checks:

```text
TOKEN="not_a_real_secret_value_12345" # envguard:ignore:HIGH-ENTROPY-SECRET
```

- **Files or directories:** Add glob patterns to a `.envguardignore` file at the repository root. Broad wildcard or directory patterns will **not** hide sensitive `.env` files unless the filename is listed explicitly:

```text
fixtures/
*.mock.json
*_test.go
```

## License

MIT
