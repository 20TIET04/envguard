# envguard

[![CI](https://github.com/20TIET04/envguard/actions/workflows/ci.yml/badge.svg)](https://github.com/20TIET04/envguard/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/20TIET04/envguard)](https://github.com/20TIET04/envguard/releases/latest)
[![Go Version](https://img.shields.io/badge/Go-1.24+-00ADD8?logo=go&logoColor=white)](https://go.dev/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**"Is your repo safe to push?"** — A fast, single-binary Go CLI for pre-push readiness checks. `envguard` catches leaked secrets (in working files, staged commits, and Git history) **and** common configuration hygiene mistakes (`.env` / `*.env` / `.envrc` files, `.gitignore` gaps, `.env.example` drift, and risky `docker-compose.yml` settings) with clear, actionable fix hints.

**Verified Releases (`v1.7.1`):** Starting with `v1.7.1`, releases ship 5 platform archives, SHA-256 `checksums.txt`, keyless Cosign signatures (`checksums.txt.sigstore.json`), an SPDX SBOM, and SLSA build provenance attestations. See the [v1.7.1 release](https://github.com/20TIET04/envguard/releases/tag/v1.7.1) for published assets.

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

- **Secret Scanning (32 Rules + Dual-Threshold Entropy):** Detects AWS (Access/Temp/Secret keys), Azure Storage, GitHub, GitLab, OpenAI, Anthropic, Groq, Google/Firebase, Stripe (live keys & `whsec_` webhooks), Twilio, Telegram, Slack tokens & webhooks, Discord webhooks, DigitalOcean, Postman, Shopify, Linear, PlanetScale, Supabase (`sbp_` / `sb_secret_`), Doppler, Grafana (`glsa_` / `glc_`), npm, PyPI, Hugging Face, SendGrid, JWTs, `Authorization` headers (`Bearer`/`Basic`), PEM & ASCII-armored PGP private key blocks (`PGP PRIVATE KEY BLOCK`), and database/AMQP/Redis URLs — plus Go `:=`/CamelCase/JSON/env variable detection, special-character passwords, multi-secret line scanning, UTF-16/UTF-32 decoding, and smart false-positive filtering.
- **Fast, Deterministic Scanning:** Uses a single-pass `dir` walk (deduplicating Git queries and file reads), batched `git cat-file --batch-check` / `--batch` streaming for `--staged` and `--history`, and a bounded deterministic worker pool across `dir`, `--staged`, and `--history` so parallel and serial runs emit identical findings, SARIF output, and baselines.
- **Git History Scanning (`--history`):** Streams unique Git blobs via `git cat-file --batch` across every path where each blob appeared (with per-path oversized polyglot checks), uncovering secrets and `.env` / `.env.*` / `*.env` / `*.env.*` / `.envrc` / `.envrc.*` files committed in past revisions — even after deletion or copying from ignored paths — with `--max-commits` and `--no-ignore`.
- **Incremental Adoption via Baselines (`--baseline`):** Snapshot legacy findings as secret-free SHA-256 fingerprints derived from raw secret hashes (`--write-baseline`) so CI fails on any newly introduced or rotated secret.
- **Config Hygiene Across the Whole Repo:**
  - Checks `.env`, `.env.*`, `*.env`, `*.env.*` (e.g. `prod.env`, `app.env.production`), `.envrc`, and `.envrc.*` files (case-insensitively) at the root **and** in subdirectories against `.gitignore` (with ordered rules, `!` negation, directory prefixes outside Git, `git rm --cached` guidance for force-tracked files, and explicit literal paths in `.envguardignore`) using Go `os.OpenRoot` confinement and raw pre-clean component `os.Lstat` checks so symlinks (including `symdir/..`, symlinked `.git`, and symlinked `$PWD`) are never traversed. Template files whose literal final suffix is `.example`, `.sample`, `.template`, `.dist`, or `.schema` are exempted from filename-only hygiene alerts while still being scanned for real secrets and oversized/NUL-padded payloads.
  - Flags `DEBUG=true` / `*_DEBUG=true` (including `export`, quoted values, and inline comments) in unignored, staged, or historical sensitive `.env*` / `*.env*` / `.envrc*` files (including UTF-16 `.env` files).
  - Detects key drift between `.env` and `.env.example` per directory.
  - Audits `docker-compose.yml` / `compose.yml` with bounded, cycle/DAG-safe `yaml.v3` AST parsing for `privileged: true`, `network_mode: host`, mounted `/var/run/docker.sock` and `/run/docker.sock`, `healthcheck.test`, exposed `ports` (including IPv6 wildcards `[::0]` and bounded `${VAR:-default}` expansion), and weak/default passwords, with automatic fail-closed line-based fallback (`SCAN-YAML-LIMIT-EXCEEDED`) when AST complexity limits are hit.
  - Flags oversized text files (>5MB) with `HIGH` severity `SCAN-FILE-TOO-LARGE` (evaluated per path across all four scan modes) and scans printable text extracted from NUL-padded, polyglot, and NUL-split text/executable files with sanitized warnings on `stderr`.
- **Automatic Git Protection & CI/CD:** `envguard init` installs an enforcing `pre-commit` hook atomically (checking all raw ancestor components of the effective `git rev-parse --git-path hooks` directory for symlinks, verifying containment inside the repository root or verified linked `git worktree` `git rev-parse --git-common-dir` even across `[include]`, `[includeIf]`, and `GIT_CONFIG_*` overrides, refusing global, relative-escaping, tilde-prefixed, or external `core.hooksPath` by default unless `--allow-global` is passed — including inside Git submodules whose `.git` file points outside `repoRoot` without a mutual worktree backlink — verifying/restoring `0755` permissions on Unix, `.bak` backups on `--force`, and resolving `envguard` via `PATH` or fallback binary path), all Git subprocess invocations disable `core.fsmonitor`, `textconv`, and external diff helpers, `envguard scan --staged` reads both files and `.envguardignore` strictly from Git index stage `0`, and the included **GitHub Action** + `pre-commit` hook + **SARIF 2.1.0** (`partialFingerprints`) output enforce checks server-side.

## Installation

### From Source (Go 1.24+)

`go.mod` sets `go 1.24` as the minimum Go module/syntax requirement; CI and release builds use Go `1.26.x`.

```bash
go install github.com/20TIET04/envguard@latest
```

### GitHub Action (CI & SARIF Code Scanning)

Add to `.github/workflows/envguard.yml`:

```yaml
name: envguard
on: [push, pull_request]

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Run envguard
        uses: 20TIET04/envguard@v1.7.1
        with:
          mode: dir # dir, history, or staged
          no-ignore: "true" # Recommended for strict CI enforcement (pair with baseline for legacy findings)
          sarif-file: envguard.sarif

      - name: Upload SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif-file: envguard.sarif
```

### Using the `pre-commit` Framework

Add this to your `.pre-commit-config.yaml`:

```yaml
repos:
  - repo: https://github.com/20TIET04/envguard
    rev: v1.7.1
    hooks:
      - id: envguard
```

## Usage

```bash
# Scan the current repository or a single file
envguard scan .
envguard scan path/to/config.env

# Scan only Git staged files (reads files & .envguardignore from Git index only)
envguard scan --staged

# Scan full Git commit history (optionally ignore .envguardignore and inline ignores, or limit commits)
envguard scan --history .
envguard scan --history --no-ignore --max-commits 100 .

# Create a baseline for an existing repo, then fail only on new or rotated findings
envguard scan --write-baseline .envguard-baseline.json .
envguard scan --baseline .envguard-baseline.json .

# Output results as JSON or SARIF 2.1.0
envguard scan --json .
envguard scan --sarif . > envguard.sarif

# Fail only on high or critical findings
envguard scan --fail-on high .

# Install automatic Git pre-commit hook
# (use --force to overwrite with backup; pass --allow-global to permit a global core.hooksPath)
envguard init
envguard init --allow-global

# Print installed version
envguard version
```

## Exit Codes

| Exit Code | Meaning |
| --------- | ------- |
| `0` | Scan completed successfully with no secrets or config hygiene issues meeting `--fail-on` severity (or command succeeded). |
| `1` | Scan completed and found one or more secrets or configuration hygiene issues meeting `--fail-on` severity. |
| `2` | Operational, input, file I/O, security (e.g. symlink root, symlinked hook/ancestor, or unconfirmed global `core.hooksPath`), or Git error. |

## Ignoring False Positives

- **Single line (language-aware comments only):** Append `envguard:ignore` inside a valid comment for that file type (directives inside string literals, escaped quotes, multiline blocks, or POSIX `--` options are ignored). Pass `--no-ignore` in CI to disable both `.envguardignore` and all inline `envguard:ignore` comments.
- **Rule-scoped ignore:** Suppress only a specific rule on a line without disabling other checks:

```text
TOKEN="not_a_real_secret_value_12345" # envguard:ignore:HIGH-ENTROPY-SECRET
```

- **Files or directories:** Add glob patterns to `.envguardignore` at the repository root. Broad wildcard or directory patterns will **not** hide sensitive `.env` files unless the exact filename or path is listed explicitly (e.g., `fixtures/.env`):

```text
fixtures/
fixtures/.env
*.mock.json
*_test.go
```

## Known Limitations

`envguard` is designed as a fast local pre-push guardrail and CI check — not a single line of defense. Always pair it with server-side protections such as GitHub Secret Scanning / Push Protection.

- **Symlinks:** Symlinked files and directories inside scanned repositories are intentionally skipped, symlink scan roots are rejected with exit code `2`, and symlinked hook paths/ancestors are rejected during `envguard init`.
- **Binary files:** True binary files (such as `.png`, `.jpg`, `.pdf`, `.bin`) are skipped cleanly; files with known text/code/config extensions containing high NUL padding or binary headers are scanned via extracted printable text with a `stderr` warning.
- **Oversized text files:** Text files larger than 5MB are not scanned line-by-line; instead, they emit a `HIGH`-severity `SCAN-FILE-TOO-LARGE` finding so they cannot bypass review silently.
- **Submodules & nested repos:** Git submodules and nested Git repositories are skipped during parent-repo scans and should be scanned independently. Inside a Git submodule (whose `.git` file points outside `repoRoot` without a mutual worktree backlink), read-only `scan`, `--staged`, and `--history` work normally, while `envguard init` requires `--allow-global`.
- **Hook bypasses:** Local Git hooks can always be bypassed with `git commit --no-verify`, so running the `envguard` GitHub Action in CI is strongly recommended.

## Verifying Release Artifacts

> **Note:** Keyless Cosign signatures, SPDX SBOMs, and GitHub build provenance attestations apply starting with **`v1.7.1`** (earlier releases including `v1.7.0` include `checksums.txt` only).

1. **Verify SHA-256 checksums** (covers all platform archives and the SPDX SBOM):

   ```bash
   sha256sum -c checksums.txt
   ```

2. **Verify the keyless Cosign signature on `checksums.txt`** (authenticates the release archives and SBOM transitively via SHA-256):

   ```bash
   cosign verify-blob \
     --bundle checksums.txt.sigstore.json \
     --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
     --certificate-identity-regexp '^https://github\.com/20TIET04/envguard/\.github/workflows/release\.yml@refs/tags/v.*$' \
     checksums.txt
   ```

3. **Verify GitHub build provenance attestations** (signed in-toto provenance via `actions/attest-build-provenance`, corresponding to **SLSA Build Level 2** on GitHub-hosted runners rather than isolated reusable-builder Level 3):

   ```bash
   gh attestation verify <file> --repo 20TIET04/envguard
   ```

   Replace `<file>` with any downloaded release archive (`*.tar.gz` / `*.zip`), the SBOM (`envguard_<tag>_sbom.spdx.json`), or `checksums.txt`.

4. **Inspect the attached SPDX SBOM:**

   ```bash
   jq '{spdxVersion, name, packageCount: (.packages | length), packages: [.packages[] | {name, versionInfo}]}' envguard_<tag>_sbom.spdx.json
   ```

## Security & Changelog

- Report vulnerabilities privately following [SECURITY.md](SECURITY.md).
- See [CHANGELOG.md](CHANGELOG.md) for release history.

## License

MIT
