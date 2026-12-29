# Security Policy

## Supported Versions

Only the latest minor release of `envguard` receives active security fixes.

| Version | Supported |
| ------- | --------- |
| 1.7.x   | Yes       |
| < 1.7.0 | No        |

## Reporting a Vulnerability

If you discover a security vulnerability in `envguard` (such as a secret-redaction leak, scan bypass, or command-injection bug):

1. **Do not** open a public GitHub issue with exploit details or real credentials.
2. Use GitHub's **Private Vulnerability Reporting** ("Report a vulnerability" under the **Security** tab of this repository) to send a private report.
3. Include:
   - Affected version (`envguard version`)
   - Steps to reproduce or a minimal proof-of-concept using dummy/fake tokens
   - Expected vs. actual behavior

We aim to acknowledge reports within 72 hours and ship a fix as promptly as possible.

## Known Limitations

- **JavaScript Regular Expression Literals:** `envguard` uses a fast, line-oriented comment and string tracker rather than a full JavaScript AST/regex lexer. JavaScript regular expression literals that contain quote characters (such as `/'/` or `/"/`) are a known limitation of line-oriented parsing and may confuse quote-state tracking on the same line.

## Verifying Release Artifacts

Starting with the **next release after `v1.7.0`**, every GitHub Release published by `.github/workflows/release.yml` includes SHA-256 checksums (`checksums.txt`), a keyless Sigstore Cosign bundle (`checksums.txt.sigstore.json`), an SPDX JSON SBOM (`envguard_<tag>_sbom.spdx.json`), and GitHub Artifact Attestations.

- **Checksums:** Verify downloaded archives and the SBOM against `checksums.txt`:

  ```bash
  sha256sum -c checksums.txt
  ```

- **Keyless Cosign signature:** Verify `checksums.txt` against the Sigstore bundle issued via GitHub Actions OIDC:

  ```bash
  cosign verify-blob \
    --bundle checksums.txt.sigstore.json \
    --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
    --certificate-identity-regexp '^https://github\.com/20TIET04/envguard/\.github/workflows/release\.yml@refs/tags/v.*$' \
    checksums.txt
  ```

- **Build provenance attestations:** Verify any release archive, SBOM, or `checksums.txt` with the GitHub CLI:

  ```bash
  gh attestation verify <file> --repo 20TIET04/envguard
  ```

  These attestations are produced with GitHub's `actions/attest-build-provenance` on GitHub-hosted runners and provide **SLSA Build Level 2** signed build provenance (hosted build service with authenticated provenance). Achieving SLSA Build Level 3 would require an isolated reusable builder workflow such as `slsa-framework/slsa-github-generator` where the build steps cannot access the provenance-signing control plane.

- **SPDX SBOM inspection:** Inspect included modules and versions in `envguard_<tag>_sbom.spdx.json`:

  ```bash
  jq '{spdxVersion, name, packages: [.packages[] | {name, versionInfo}]}' envguard_<tag>_sbom.spdx.json
  ```
