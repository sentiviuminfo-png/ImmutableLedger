# ImmutableLedger.Cli

Standalone offline auditor CLI (`immutable-ledger`) for verifying `ImmutableLedger` `v1` SHA-256 hash chains and optional Ed25519 / ECDSA cryptographic signatures with zero network calls.

## Installation

```bash
dotnet tool install --global ImmutableLedger.Cli
```

## Usage

```bash
# Verify all streams in an exported JSONL ledger bundle
immutable-ledger verify --file ./audit-bundle.jsonl

# Emit deterministic JSON report (exit code 0 = pass, 1 = fail)
immutable-ledger verify --file ./audit-bundle.jsonl --json

# Verify both SHA-256 hash chain and Ed25519 signatures (fail-closed)
immutable-ledger verify \
  --file ./audit-bundle.jsonl \
  --key ed25519:gateway-01:<base64-or-hex-public-key> \
  --require-signatures

# Generate a self-contained offline HTML audit report
immutable-ledger verify \
  --file ./audit-bundle.jsonl \
  --key ed25519:gateway-01:<base64-or-hex-public-key> \
  --require-signatures \
  --format html \
  --out ./audit-report.html
```
