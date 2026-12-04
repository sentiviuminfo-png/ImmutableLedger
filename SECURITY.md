# Security Policy

## Supported Versions

Security fixes are applied to the latest minor release line of `ImmutableLedger` and its storage provider packages:

| Version | Supported |
| :--- | :--- |
| `0.6.x` | Yes |
| `< 0.6.0` | No |

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues.**

If you discover a cryptographic flaw, hash canonicalization bug, SQL injection vector, immutability bypass, or other security vulnerability in `ImmutableLedger`:

1. Use **GitHub Private Vulnerability Reporting** via the repository's **Security → Advisories → Report a vulnerability** button:
   https://github.com/sentiviuminfo-png/ImmutableLedger/security/advisories/new
2. Include as much detail as possible:
   - Affected package(s) and version(s)
   - Minimal reproduction steps or failing test case
   - Expected vs. actual security behavior and potential impact

### What to Expect
- **Acknowledgment**: Within 3 business days.
- **Triage & Fix Plan**: Within 7 business days for confirmed issues.
- **Coordinated Disclosure**: Once a fix is released on NuGet.org, we will publish a GitHub Security Advisory crediting the reporter (unless you prefer to remain anonymous).

## Security Scope & Threat Model Notes

- **In scope**: Hash-chain canonicalization or verification bypasses, sequence/concurrency integrity bugs, SQL/parameterization issues in storage providers, and trigger/schema bypasses within the documented trust model.
- **Out of scope**: Full-disk or privileged root/DBA rewrites of an entire local JSONL/SQLite/standard PostgreSQL database from sequence `1` when no external hash anchoring or Tier 2/3 cryptographic/TEE backend is used (see the *Security Model & Honest Trust Boundaries* section in [README.md](README.md)).
