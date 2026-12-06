# Changelog

All notable changes to `ImmutableLedger` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.7.0] - 2026-12-06

### Added
- **Pre-Append Verification Guard Pipeline (`ImmutableLedger`)**:
  - Added `ILedgerAppendGuard`, `LedgerGuardDecision`, and `LedgerAppendRejectedException`.
  - Added `ImmutableLedgerOptions.AppendGuards` and `FailClosedOnGuardError` (default `true`).
  - `ImmutableLedgerClient.AppendAsync` now evaluates all configured guards in order **before** initializing, locking, reading, hashing, or calling `IImmutableLedgerStore.AppendAsync` (zero store calls on rejection).
- **Zero-Dependency Cryptographic Signature Verifiers (`ImmutableLedger.Security`)**:
  - Added `ILedgerSignatureVerifier`, `LedgerSignatureVerificationResult`, `LedgerSignatureEnvelope` (`<algorithm>:<keyId>:<base64Signature>`), and `LedgerSigningPayload` (`sig-v1` length-prefixed canonical framing).
  - Added pure-managed RFC 8032 `Ed25519SignatureVerifier` (validated against RFC 8032 Section 7.1 Test Vectors 1–3 with strict non-malleability $0 \le S < L$).
  - Added native .NET `EcdsaSignatureVerifier` supporting `ecdsa-p256`, `ecdsa-p384`, and `ecdsa-p521` with PEM import and signing helpers.
  - Added fail-closed `SignatureVerificationAppendGuard`.
- **Assurance Levels & Append-Only Fact Lifecycle (`ImmutableLedger`)**:
  - Added `LedgerAssuranceLevel` (`L1`, `L2`, `L3`, `IsValid`, `TryGetRank`, `MeetsMinimum`).
  - Added `FactRevokedPayload`, `FactSupersededPayload`, `LedgerStreamFactState`, and `LedgerFactLifecycle` (`CreateRevocationRequest`, `CreateSupersedingRequest`, `ResolveStreamState`, and multi-hop `ResolveLatestEffectiveEntry`).
- **Standalone Offline Auditor CLI (`ImmutableLedger.Cli`)**:
  - New .NET global tool (`immutable-ledger`) verifying exported `.jsonl` bundles completely offline with zero network calls.
  - Supports `verify --file <bundle.jsonl>` with `--stream`, `--key`, `--key-file`, `--require-signatures`, `--format <human|json|html>` (`--json` / `--html`), and `-o, --out <path>`.
  - Generates self-contained, XSS-safe offline HTML audit reports highlighting active/superseded/revoked lineage and tampered sequences.
- **Interactive Sample (`samples/VerificationDemo`)**:
  - End-to-end runnable sample demonstrating Ed25519 + ECDSA pre-append guards, fail-closed tamper blocking, revocation/supersession lineage, and PASS/FAIL offline HTML reports.
- **Specification (`SPEC.md`)**:
  - Documented the `sig-v1` canonical signing payload and `<algorithm>:<keyId>:<base64Signature>` envelope format.

### Unchanged
- `v1` SHA-256 hash-chain specification (`Sha256LedgerHashProvider`) and all 3 `SPEC.md` golden vectors remain 100% byte-for-byte compatible.

## [0.6.0] - 2026-04-01

### Added
- Full XML `<summary>` documentation across core public APIs with strict zero-warning builds.
- Repository documentation updates (`README.md`, `AGENTS.md`, `SPEC.md`).
- Live PostgreSQL 16 and SQL Server 2022 immutability integration test workflow.

## [0.5.0] - 2026-03-15

### Added
- Initial multi-package NuGet release: `ImmutableLedger`, `ImmutableLedger.Sqlite`, `ImmutableLedger.SqlServer`, `ImmutableLedger.PostgreSql`, `ImmutableLedger.ImmuDb`, and `ImmutableLedger.AzureConfidentialLedger`.
- Length-prefixed `v1` SHA-256 canonical hash chaining (`SPEC.md` + golden vectors) and BenchmarkDotNet suite.
