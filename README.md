# SecAudit — Password & Secrets Auditor

A lightweight, zero-dependency Python cybersecurity tool for:
1. **Password Strength & Entropy Auditing** — Calculates character-pool and Shannon entropy, estimates crack times, detects weak patterns (common passwords, keyboard walks, sequences, repeated characters), and provides actionable recommendations.
2. **Secrets & Credential Scanning** — Scans files and repositories for leaked API keys, tokens, private keys, database URIs with embedded credentials, and high-entropy secret assignments, with automatic secret redaction and CI-friendly exit codes.

## Installation

```bash
# Editable install (recommended for development)
pip install -e .
```

Or run directly without installing:

```bash
PYTHONPATH=src python3 -m secaudit --help
```

## Usage

### 1. Audit a Password

```bash
# Prompt securely without echoing to terminal history
secaudit password --prompt

# Or pass directly / output as JSON
secaudit password "MyP@ssw0rd!2026" --json
```

### 2. Scan a Directory or File for Leaked Secrets

```bash
# Scan current directory
secaudit scan .

# Scan with JSON output and minimum severity filter
secaudit scan /path/to/repo --min-severity HIGH --json

# Exclude additional directories or glob patterns
secaudit scan . --exclude "*.log" --exclude "fixtures"
```

Exit codes for `secaudit scan`:
- `0`: No secrets found
- `1`: One or more secrets detected (useful for CI/CD pipelines or pre-commit hooks)

## Running Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```
