# crypto-radar

**Find weak and quantum-vulnerable cryptography in your code.** It tells you why each finding matters and what to replace it with, citing official sources (NIST, IETF, OWASP), and produces a standard **CBOM (CycloneDX 1.6)**.

## Features

- Static scanner for Python (`ast`; nothing is executed): hashes, ciphers and modes, RSA/DH/elliptic curves with key size, PKCS#1 v1.5 padding, low PBKDF2 iterations, non-cryptographic randomness for secrets, disabled TLS verification, TLS versions and JWT issues.
- Each asset is classified as obsolete, weak today, quantum-vulnerable or acceptable.
- Knowledge base of 86 algorithms, protocols and settings, each with an official source and review date.
- CBOM validated against the official schema before it is written.
- Inline suppressions that require a reason: `# crypto-radar: ignore[RULE] reason`.
- CI thresholds: `--fail-on obsolete`, `--fail-on weak_today=3`, and `--baseline` to fail only on new findings.

## Try it

Requires Python 3.12+. CLI output is in Spanish.

```bash
make setup    # creates ~/.venvs/crypto-radar
make check    # ruff, strict mypy and pytest

crypto-radar scan examples/proyecto_python --cbom inventory.cbom.json --json findings.json
```

`examples/proyecto_python` contains deliberately flawed code.

## Limitations

Early-stage project (v0.0.1).

- Python source only: no other languages, dependencies, configuration files or TLS/SSH endpoints.
- No data-flow analysis: it cannot see algorithms chosen at runtime.
- No precision figures or comparison with other tools.
- "Quantum-vulnerable" describes the attack (Shor's algorithm), not a date.

[Verified sources](docs/KB-FUENTES.md) · [Threat model](docs/THREAT-MODEL.md)

## License

Apache-2.0. See [LICENSE](LICENSE). The bundled CycloneDX schema belongs to OWASP CycloneDX (Apache-2.0).
