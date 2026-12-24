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

- **Secret Scanning:** Detects AWS, GitHub, OpenAI, Anthropic, Google/Firebase, Stripe, Telegram, Slack tokens, private keys, and database URLs with embedded credentials — plus Shannon Entropy analysis for unknown high-entropy secrets.
- **Config Hygiene Checks:**
  - Ensures `.env` files are listed in `.gitignore`.
  - Flags unsafe `DEBUG=true` settings in unignored `.env` files.
  - Detects key drift between `.env` and `.env.example`.
  - Audits `docker-compose.yml` for `privileged: true`, mounted `docker.sock`, and weak/default passwords.
- **Automatic Git Protection:** One command (`envguard init`) installs a `pre-commit` hook that scans only staged files and blocks leaks automatically.
- **Safe Output & CI Ready:** Automatically redacts matched secrets in terminal output, supports `--json`, configurable `--fail-on` severity thresholds, inline `envguard:ignore` comments, and `.envguardignore`.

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

# Scan only Git staged files
envguard scan --staged

# Output results as JSON (for CI/CD pipelines)
envguard scan --json .

# Fail only on high or critical findings
envguard scan --fail-on high .

# Install automatic Git pre-commit hook
envguard init
```

## Ignoring False Positives

- **Single line:** Append `envguard:ignore` as a comment on the line.
- **Files or directories:** Add glob patterns to a `.envguardignore` file at the repository root:

```text
fixtures/
*.mock.json
*_test.go
```

## License

MIT
