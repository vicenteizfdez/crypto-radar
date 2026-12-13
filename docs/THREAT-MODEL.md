# Threat model

| Asset | Threat | Mitigation |
|---|---|---|
| Scanned code | Secrets leak into the output | Snippets are one line, 160 characters, with string literals replaced by `…` unless they are a known algorithm name; covered by a test |
| User's machine | Executing scanned code | Static analysis only (`ast`); nothing is imported or installed |
| User's machine | Huge or malicious files | 1 MiB per file, virtualenvs and `.git` skipped, symlinks not followed, parse errors do not stop the scan |
| Third-party systems | Probing hosts | No network connections |
| Report reader | False sense of security or alarm | Every finding cites a source and a confidence level; limits are documented |
| Knowledge base | Unsupported or stale claims | A test requires an official source reviewed in the last 12 months; monthly workflow |
| CI supply chain | Compromised GitHub Action | Actions pinned by commit SHA, `contents: read` |

## Design decisions

- Suppressions without a reason do not silence anything.
- `hashlib.md5(..., usedforsecurity=False)` is not reported.
- `random` is only flagged when the statement mentions a secret, with low confidence.

## Not covered

- Data-flow analysis and dynamically built algorithm names.
- An "acceptable" finding does not guarantee correct use (nonce reuse, hard-coded keys).
