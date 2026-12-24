# envguard

A fast, lightweight Go CLI tool that scans repositories for leaked secrets and configuration hygiene issues before you push to GitHub.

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
