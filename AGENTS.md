# AGENTS.md — Guidance for Coding Agents

This file provides repository architecture, non-negotiable invariants, and verification commands for AI coding agents working in `ImmutableLedger`.

## Project Overview

`ImmutableLedger` is a .NET 8+ (`net8.0`, C# 12) multi-package NuGet suite providing a stream-partitioned, SHA-256 hash-chained immutable ledger with pluggable storage backends.

### Package Map
| Project | NuGet Package | Role |
| :--- | :--- | :--- |
| `src/ImmutableLedger` | `ImmutableLedger` | Zero-dependency core: `IImmutableLedger`, `IImmutableLedgerStore`, `ILedgerHashProvider`, `ImmutableLedgerClient`, `Sha256LedgerHashProvider`, `InMemoryImmutableLedgerStore`, `JsonlImmutableLedgerStore`. |
| `src/ImmutableLedger.Sqlite` | `ImmutableLedger.Sqlite` | Tier 1 embedded store (`Microsoft.Data.Sqlite`), WAL + `synchronous=FULL`, `BEFORE UPDATE`/`BEFORE DELETE` triggers. |
| `src/ImmutableLedger.SqlServer` | `ImmutableLedger.SqlServer` | Tier 2 enterprise store (`Microsoft.Data.SqlClient`), native `LEDGER = ON (APPEND_ONLY = ON)` + `INSTEAD OF UPDATE, DELETE` trigger fallback. |
| `src/ImmutableLedger.PostgreSql` | `ImmutableLedger.PostgreSql` | Tier 2 cloud SQL store (`Npgsql`), `BEFORE UPDATE OR DELETE` trigger (`ERRCODE = '42501'`), `timestamp_ticks BIGINT` for lossless 100ns tick round-trip. |
| `src/ImmutableLedger.ImmuDb` | `ImmutableLedger.ImmuDb` | Tier 3 Merkle-verified store (`ImmuDB4Net`), `VerifiedSet`/`VerifiedGet`. |
| `src/ImmutableLedger.AzureConfidentialLedger` | `ImmutableLedger.AzureConfidentialLedger` | Tier 3 hardware TEE store (`Azure.Security.ConfidentialLedger`), maps `StreamId` to `collectionId`. |
| `tests/ImmutableLedger.Tests` | *(not packed)* | xUnit unit tests, `SPEC.md` golden hash vector tests, and env-gated live PostgreSQL / SQL Server integration tests. |
| `benchmarks/ImmutableLedger.Benchmarks` | *(not packed)* | BenchmarkDotNet suite for hashing, append throughput, and stream verification. |

## Non-Negotiable Invariants

1. **Never break `v1` cryptographic hash compatibility**:
   - `Sha256LedgerHashProvider` implements the `v1` length-prefixed canonical SHA-256 format documented in `SPEC.md`.
   - Never alter field ordering, framing (`len:value|`, `-1:|`), `LedgerConstants.GenesisHash`, or UTC ISO-8601 `"O"` formatting in `Sha256LedgerHashProvider`. Any future hash format must be introduced as a new version or separate `ILedgerHashProvider` implementation.
   - All 3 golden vectors in `CryptographicSpecificationTests` must continue to pass byte-for-byte.
2. **Preserve 100-nanosecond UTC tick precision in every storage backend**:
   - `Sha256LedgerHashProvider` hashes `TimestampUtc` with 7 fractional digits (`.NET` `"O"` format).
   - Every `IImmutableLedgerStore` implementation must round-trip `LedgerEntry.TimestampUtc` with full 100ns tick fidelity (e.g., ISO-8601 `TEXT`, `DATETIME2(7)`, `timestamp_ticks BIGINT`, or JSON). Never rely on microsecond-only database timestamp columns alone.
3. **Enforce concurrency & immutability at the store layer**:
   - Every store must enforce uniqueness on `(StreamId, SequenceNumber)` and translate duplicate-sequence violations into `LedgerConcurrencyException` so `ImmutableLedgerClient` can retry cleanly.
   - SQL-based stores must validate schema/table identifiers against strict regexes to prevent SQL injection, and enforce DB-level immutability (triggers or native ledger tables).
4. **Zero compiler warnings**:
   - `Directory.Build.props` sets `<TreatWarningsAsErrors>true</TreatWarningsAsErrors>`, `<Nullable>enable</Nullable>`, `<Deterministic>true</Deterministic>`, and `<GenerateDocumentationFile>true</GenerateDocumentationFile>` for library projects.
   - All new public types and members in `src/ImmutableLedger` must include XML `<summary>` documentation.

## Build, Test & Verification Commands

```bash
# Restore, build, and run unit + specification tests (fast, zero external services)
dotnet restore ImmutableLedger.sln
dotnet build ImmutableLedger.sln -c Release --no-restore
dotnet test ImmutableLedger.sln -c Release --no-build --verbosity normal

# Pack all 6 NuGet packages (.nupkg + .snupkg) into artifacts/packages
dotnet pack ImmutableLedger.sln -c Release --no-build

# Run live database integration tests (optional, requires running DB)
# IMMUTABLELEDGER_PG_CONN="Host=localhost;Port=5432;Database=immutable_ledger_test;Username=ledger_user;Password=..."
# IMMUTABLELEDGER_SQLSERVER_CONN="Server=localhost,1433;Database=master;User Id=sa;Password=...;TrustServerCertificate=True;Encrypt=False;"
dotnet test tests/ImmutableLedger.Tests/ImmutableLedger.Tests.csproj -c Release --filter "FullyQualifiedName~LiveDatabaseIntegrationTests"

# Run benchmarks
dotnet run --project benchmarks/ImmutableLedger.Benchmarks/ImmutableLedger.Benchmarks.csproj -c Release
```

## CI & Release Workflows

- `.github/workflows/ci.yml`: Build, unit test, and pack on every push/PR to `master`/`main`.
- `.github/workflows/integration-tests.yml`: Live PostgreSQL 16 and SQL Server 2022 immutability tests in service containers.
- `.github/workflows/publish-nuget.yml`: Publishes all 6 packages to NuGet.org via **Trusted Publishing (OIDC)** (`NuGet/login@v1`) on GitHub Release publish or manual `workflow_dispatch`.
