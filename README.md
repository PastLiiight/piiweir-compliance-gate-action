# PiiWeir PII, HIPAA & PCI Compliance Gate Action

[![CI](https://github.com/PastLiiight/piiweir-compliance-gate-action/actions/workflows/ci.yml/badge.svg)](https://github.com/PastLiiight/piiweir-compliance-gate-action/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-181818.svg)](LICENSE)

100% offline, zero-dependency, self-redacting GitHub Action that blocks PII, GDPR, HIPAA, PCI-DSS v4.0, and SOC 2 data-flow leaks in pull requests—reporting cleanly to **GitHub Job Summary** and **SARIF 2.1.0 (GitHub Code Scanning)** with **zero cloud uploads and zero PR comment spam**.

## What It Catches Deterministically (Zero Self-Leakage)

- **Logs & Console**: `PW-LOG-RAW-BODY` (`req.body`/`req.headers`), `PW-LOG-PII-FIELD` (`email`, `ssn`, `cardNumber`, `diagnosis`), `PW-LOG-ENTITY-DUMP` (respects `sha256()`/`redact()`/`mask()` guards)
- **OpenTelemetry, Sentry & Metrics**: `PW-OTEL-PII-ATTR`, `PW-SENTRY-USER-LEAK` (`sendDefaultPii: true`), `PW-METRIC-HIGH-CARD-PII`
- **DTO Serialization & `toString()`**: `PW-DTO-LOMBOK-TOSTRING`, `PW-DTO-JSON-EXPOSURE` (missing `@JsonIgnore` / `json:"-"`), `PW-DTO-SELECT-STAR-USER`
- **Error Echoes, URLs & Exports**: `PW-ERR-STACK-ECHO`, `PW-EXPORT-PLAINTEXT-PII`, `PW-URL-QUERY-PII`, `PW-CACHE-PII-RESPONSE`
- **Live Regulated Literals**: `PW-LIT-LUHN-PAN` (**real Luhn checksum verification**, zero false positives on random IDs), `PW-LIT-SSN-TAXID`, `PW-LIT-AUTH-CRED`

All PANs, SSNs, IBANs, JWTs, and API tokens are automatically replaced with `[REDACTED_*]` before writing SARIF or `GITHUB_STEP_SUMMARY`.

## Usage (Job Summary + Native GitHub Code Scanning SARIF)

```yaml
name: Privacy & Compliance Gate
on: [pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  pii-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Audit PII, HIPAA & PCI leaks
        uses: PastLiiight/piiweir-compliance-gate-action@v1.0.0
        with:
          mode: diff
          sarif-file: piiweir.sarif.json
          fail-on-critical: "true"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: piiweir.sarif.json
```

## Inputs & Outputs

| Input | Default | Description |
| :--- | :--- | :--- |
| `mode` | `diff` | `diff` (PR/commit diff against base ref) or `workspace` (all source files under `path`) |
| `path` | `.` | Subdirectory or file filter |
| `base-ref` | auto | Explicit git base ref (auto-uses `GITHUB_BASE_REF`, `origin/main`, or `HEAD~1`) |
| `sarif-file` | `piiweir.sarif.json` | Output path for self-redacted SARIF 2.1.0 |
| `fail-on-critical` | `true` | Exit non-zero on `CRITICAL` leaks |
| `write-summary` | `true` | Emit Compliance Matrix & sanitized report to `GITHUB_STEP_SUMMARY` |

Outputs: `verdict` (`PASS` / `WARN` / `BLOCK`), `findings-count`, `critical-count`, `standards-at-risk`, `sarif-file`.

## Catch Leaks Before `git push` (IDE + Zero-Port MCP)

Want real-time Commit Dialog blocking, `.piiweir.yml` custom RE2/J rules, standalone HTML audit evidence reports, and a zero-port `stdio` MCP server for **Claude Code / Cursor / Codex**? Install **[PiiWeir for JetBrains IDEs (#37461)](https://plugins.jetbrains.com/plugin/37461-piiweir--pii-hipaa-pci-data-flow-leak-gate--mcp)** or use our open-source MCP config generator at [`PastLiiight/local-precommit-mcp-gates`](https://github.com/PastLiiight/local-precommit-mcp-gates).

## License

MIT — Copyright (c) 2026 [Past Light](https://pastlight.dev)
