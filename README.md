# ImmutableLedger

[![CI](https://github.com/sentiviuminfo-png/ImmutableLedger/actions/workflows/ci.yml/badge.svg)](https://github.com/sentiviuminfo-png/ImmutableLedger/actions/workflows/ci.yml)
[![Integration Tests](https://github.com/sentiviuminfo-png/ImmutableLedger/actions/workflows/integration-tests.yml/badge.svg)](https://github.com/sentiviuminfo-png/ImmutableLedger/actions/workflows/integration-tests.yml)
[![NuGet](https://img.shields.io/nuget/v/ImmutableLedger.svg)](https://www.nuget.org/packages/ImmutableLedger/)
[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)

An independent, stream-partitioned, SHA-256 hash-chained immutable ledger suite for .NET 8+ with pluggable storage tiers — from embedded SQLite to enterprise SQL Server Ledger, PostgreSQL, immudb, and Azure Confidential Ledger.

ImmutableLedger gives .NET applications a single, clean abstraction (`IImmutableLedger`) for recording **tamper-evident, cryptographically verifiable event histories** without forcing a blockchain network or locking you into a single database vendor.

---

## Where Is ImmutableLedger Needed? (Use Cases)

Any domain where you must later prove **what happened, when it happened, who authorized it, and that the record was never silently altered** benefits from an immutable hash-chained ledger:

### 1. Digital Product Passports (DPP) & Supply Chain Provenance

Each physical product, batch, or serialized asset maps naturally to its own `StreamId` (for example, `dpp:gtin-04012345678901:sn-99421`). Every lifecycle milestone is appended as a hash-chained entry:
- **Raw material sourcing & ESG certifications** (linking supporting PDFs/certificates via `contextSnapshotHash`)
- **Manufacturing & quality inspection sign-offs** (signed by factory/QA identity in `authoritySignature`)
- **Customs, logistics & ownership transfers** (verifiable chain of custody across organizations)
- **Maintenance, repair & component replacement** (extending service life with full history)
- **End-of-life recycling & material recovery**

Because each product has an independent stream, you can verify a single product's complete passport in milliseconds (`VerifyStreamAsync`) without scanning unrelated products, and you can export or anchor the stream's `LatestHash` on a QR code, public registry, or external timestamping authority.

### 2. AI Agent & Autonomous Workflow Auditing
When AI agents or automated pipelines take consequential actions (approving invoices, modifying infrastructure, executing trades, sending customer communications), standard application logs are not sufficient for governance. ImmutableLedger records:
- The exact action (`EventType` + `PayloadJson`)
- The acting agent or user (`ActorId`)
- A cryptographic digest of the prompt, inputs, or state (`ContextSnapshotHash`)
- The policy, role, or human approval that authorized it (`AuthoritySignature`)

### 3. Regulated Industries & Compliance (GxP, 21 CFR Part 11, HIPAA, SOC 2, ISO 27001)
Life sciences, healthcare, and regulated SaaS platforms require tamper-evident audit trails for:
- Electronic batch records, lab test results, and clinical trial data provenance
- Access grants, consent changes, and data-disclosure logs
- Quality management sign-offs and SOP approvals

### 4. Financial, Billing & ERP Audit Trails
Complementing mutable operational tables with an append-only ledger stream per account, invoice, or contract provides indisputable evidence for:
- Payment approvals, disbursements, refunds, and credit-limit overrides
- Ledger adjustments and reconciliation checkpoints
- Segregation-of-duties verification

### 5. Security, Configuration & Deployment Change Logs
Track high-privilege operational events where insider tampering is a real threat:
- Production deployment approvals and artifact hashes
- RBAC role changes, API key rotations, and break-glass access sessions
- Compliance policy and feature-flag modifications

### 6. Insurance Claims, Legal Custody & Incident Response
Maintain an unbroken chain of custody for digital evidence, claims adjuster decisions, underwriting snapshots, and security incident timelines.

---

## Packages

| Tier | Package | Backend | Key Capabilities |
| :--- | :--- | :--- | :--- |
| **Core** | `ImmutableLedger` | InMemory & JSONL (zero external deps) | Length-prefixed canonical SHA-256 chaining, stream partitioning, optimistic concurrency retry, full chain verification. |
| **Tier 1 (Embedded)** | `ImmutableLedger.Sqlite` | `Microsoft.Data.Sqlite` | WAL mode (`synchronous=FULL`), `PRIMARY KEY (stream_id, sequence_number)`, DB-level `BEFORE UPDATE` / `BEFORE DELETE` immutability triggers. |
| **Tier 2 (Enterprise SQL)** | `ImmutableLedger.SqlServer` | `Microsoft.Data.SqlClient` | Native SQL Server 2022 / Azure SQL `LEDGER = ON (APPEND_ONLY = ON)` tables + fallback `INSTEAD OF UPDATE, DELETE` trigger mode. |
| **Tier 2 (Cloud SQL)** | `ImmutableLedger.PostgreSql` | `Npgsql` | Append-only schema with `BEFORE UPDATE OR DELETE` trigger (`ERRCODE = '42501'`) and `23505` concurrency handling. |
| **Tier 3 (Merkle DB)** | `ImmutableLedger.ImmuDb` | `ImmuDB4Net` | Merkle-verified `VerifiedSet` / `VerifiedGet` with lexicographically sortable stream keys. |
| **Tier 3 (Hardware TEE)** | `ImmutableLedger.AzureConfidentialLedger` | `Azure.Security.ConfidentialLedger` | Hardware TEE-backed immutability mapping each `StreamId` to a native `collectionId`. |

### Choosing a Storage Tier

- **Unit tests, prototypes, or single-node file logs** -> `ImmutableLedger` (`InMemoryImmutableLedgerStore` / `JsonlImmutableLedgerStore`)
- **Edge devices, desktop apps, or single-instance services** -> `ImmutableLedger.Sqlite`
- **Existing enterprise relational infrastructure** -> `ImmutableLedger.SqlServer` or `ImmutableLedger.PostgreSql`
- **Zero-trust / adversarial-admin environments requiring independent cryptographic or hardware proofs** -> `ImmutableLedger.ImmuDb` or `ImmutableLedger.AzureConfidentialLedger`

---

## Architecture

ImmutableLedger separates **cryptographic chaining & verification** from **physical storage**, allowing applications to start on SQLite or JSONL and graduate to SQL Server Ledger, PostgreSQL, immudb, or Azure Confidential Ledger without changing business code.

```mermaid
flowchart TB
    App["Application / Domain Services"] --> Client["ImmutableLedgerClient (IImmutableLedger)"]
    Client --> Lock["Per-Stream SemaphoreSlim + Optimistic Concurrency Retry"]
    Client --> Hash["ILedgerHashProvider (Sha256LedgerHashProvider)"]
    Client --> Store["IImmutableLedgerStore"]

    Store --> T0["Tier 0: InMemory / JSONL"]
    Store --> T1["Tier 1: SQLite (WAL + Triggers)"]
    Store --> T2A["Tier 2: SQL Server (LEDGER = ON / Triggers)"]
    Store --> T2B["Tier 2: PostgreSQL (BEFORE UPDATE/DELETE Triggers)"]
    Store --> T3A["Tier 3: immudb (Merkle VerifiedSet/Get)"]
    Store --> T3B["Tier 3: Azure Confidential Ledger (Hardware TEE)"]
```

### 1. Stream Partitioning
Every record belongs to a logical `StreamId` (e.g., `dpp:gtin-04012345678901:sn-99421`, `invoice:INV-1042`, `agent:run-001`).
- Each stream maintains its own strictly monotonic `SequenceNumber` starting at `1`.
- Sequence `1` chains from the canonical `LedgerConstants.GenesisHash` (`GENESIS_BLOCK_0000...`).
- Independent streams can be appended concurrently without blocking each other and verified independently.

### 2. Canonical Length-Prefixed SHA-256 Chaining
`Sha256LedgerHashProvider` computes each entry's `EntryHash` over a versioned (`v1`), **length-prefixed** canonical representation of every field:

```text
len:value|  (and -1:| for null optional fields)
```

Fields included in the hash digest (in order):
1. Format version (`v1`)
2. `EntryId` (`Guid`, hyphenated `"D"` format)
3. `StreamId`
4. `SequenceNumber` (invariant culture)
5. `TimestampUtc` (normalized to UTC, ISO-8601 round-trip `"O"` format)
6. `EventType`
7. `PayloadJson`
8. `ContextSnapshotHash` (optional)
9. `ActorId`
10. `AuthoritySignature` (optional)
11. `PreviousEntryHash`

**Why length-prefixing?** Simple delimiter-concatenated hashes (like `a|b|c`) are vulnerable to field-boundary ambiguity if a payload or identifier contains the delimiter. Prefixing each field with its exact character length makes the canonical input unambiguous and collision-resistant across field boundaries.

For the full wire format, golden test vectors, and a standalone zero-dependency Python 3 verifier, see **[SPEC.md](SPEC.md)**.

### 3. Concurrency Model
- **In-process**: `ImmutableLedgerClient` serializes writes per `StreamId` via a `ConcurrentDictionary<string, SemaphoreSlim>` so unrelated streams proceed in parallel.
- **Multi-process / Multi-node**: Storage backends enforce uniqueness on `(StreamId, SequenceNumber)` and throw `LedgerConcurrencyException` on conflict. `ImmutableLedgerClient` automatically reloads the latest stream head, recomputes the next sequence number and hash, and retries up to `ImmutableLedgerOptions.MaxConcurrencyRetries` (default `5`) with linear backoff.

### 4. End-to-End Verification
`VerifyStreamAsync(streamId)` and `VerifyAllAsync()` walk every entry from sequence `1` to the head and report structured `LedgerVerificationIssue` findings for:
- `SequenceGap` — missing, reordered, or deleted entries
- `BrokenPreviousHash` — broken cryptographic link between consecutive entries (or invalid genesis link)
- `InvalidEntryHash` — modified payload, timestamp, actor, or metadata whose recomputed SHA-256 no longer matches `EntryHash`

### 5. Security Model & Honest Trust Boundaries
ImmutableLedger provides **defense in depth**, and it is important to understand what each tier protects against:
- **Application-level hash chaining** guarantees **tamper detection**: any silent edit, insertion, or deletion in a stream breaks verification.
- **Database-level immutability** (SQLite/PostgreSQL triggers, SQL Server `LEDGER = ON`) blocks accidental or unauthorized `UPDATE`/`DELETE` statements at the storage layer.
- **What about a privileged administrator with full OS/DBA access?** On local/self-managed tiers (JSONL, SQLite, standard PostgreSQL), a root admin could theoretically rewrite an entire stream from sequence `1` and recompute all hashes. To defend against privileged-admin rewrites:
  1. Periodically **anchor the stream's `LatestHash`** to an external witness (e.g., an independent WORM bucket, RFC 3161 timestamp authority, or public transparency log), **or**
  2. Use a **Tier 2/3 cryptographic backend** such as SQL Server Ledger with external digest storage, immudb (Merkle proofs), or Azure Confidential Ledger (hardware TEE attestation).

---

## Quick Start

### Example 1: Audit Trail (SQLite)

```csharp
using ImmutableLedger;
using ImmutableLedger.Sqlite;

var store = SqliteImmutableLedgerStore.FromFile("audit-ledger.db");
var ledger = new ImmutableLedgerClient(store);

await ledger.AppendAsync(
    streamId: "decisions:run-001",
    eventType: "PaymentApproved",
    payload: new { InvoiceId = "INV-1042", Amount = 1250.00m },
    actorId: "Agent-AP-01",
    contextSnapshotHash: "sha256:ctx-abc123",
    authoritySignature: "role:AutoApprover");

var verification = await ledger.VerifyStreamAsync("decisions:run-001");
Console.WriteLine($"Valid: {verification.IsValid}, Entries: {verification.EntriesVerified}");
```

### Example 2: Digital Product Passport (DPP) Lifecycle

```csharp
using ImmutableLedger;
using ImmutableLedger.Sqlite;

var store = SqliteImmutableLedgerStore.FromFile("product-passports.db");
var ledger = new ImmutableLedgerClient(store);

const string passportStream = "dpp:gtin-04012345678901:sn-99421";

// 1. Factory mints the product passport
await ledger.AppendAsync(
    streamId: passportStream,
    eventType: "ProductManufactured",
    payload: new
    {
        Gtin = "04012345678901",
        SerialNumber = "99421",
        BatchId = "BATCH-2026-Q4-07",
        CarbonFootprintKgCo2e = 14.2m,
        RecycledContentPercent = 42.5m
    },
    actorId: "org:factory-stuttgart-01",
    contextSnapshotHash: "sha256:bom-and-lca-report-9f8e7d",
    authoritySignature: "cert:iso14067-auditor-eu-118");

// 2. Ownership transfer to distributor
await ledger.AppendAsync(
    streamId: passportStream,
    eventType: "CustodyTransferred",
    payload: new { From = "org:factory-stuttgart-01", To = "org:distributor-nordics", Waybill = "AWB-77410" },
    actorId: "org:factory-stuttgart-01",
    authoritySignature: "sig:ed25519-transfer-01");

// 3. Authorized repair event
await ledger.AppendAsync(
    streamId: passportStream,
    eventType: "ComponentReplaced",
    payload: new { Component = "BatteryModule-B2", Reason = "CapacityBelow80Pct", TechnicianId = "TECH-409" },
    actorId: "org:service-center-oslo",
    contextSnapshotHash: "sha256:diagnostic-report-4c1b2a");

// 4. Regulator or buyer verifies the entire product history
var result = await ledger.VerifyStreamAsync(passportStream);
Console.WriteLine($"Passport valid: {result.IsValid}, Events: {result.EntriesVerified}, Head Hash: {result.LatestHash}");
```

---

## Build, Test, Benchmarks & Pack

```bash
dotnet restore
dotnet test -c Release
dotnet pack -c Release
```

### Independent Cryptographic Verification
See **[SPEC.md](SPEC.md)** for the `v1` canonical hash specification, cross-language golden test vectors (asserted in `CryptographicSpecificationTests`), and a standalone Python 3 script to reproduce digests outside .NET.

### Live Database Integration Tests
GitHub Actions runs live immutability tests against **PostgreSQL 16** (`BEFORE UPDATE OR DELETE` trigger enforcement) and **SQL Server 2022** (native `LEDGER = ON (APPEND_ONLY = ON)` and trigger fallback) via [integration-tests.yml](.github/workflows/integration-tests.yml). You can run them locally by setting `IMMUTABLELEDGER_PG_CONN` or `IMMUTABLELEDGER_SQLSERVER_CONN` before `dotnet test`.

### Benchmarks
Run the BenchmarkDotNet suite (SHA-256 `v1` hashing, InMemory/JSONL/SQLite WAL append throughput, and 1,000-entry stream verification):

```bash
dotnet run --project benchmarks/ImmutableLedger.Benchmarks/ImmutableLedger.Benchmarks.csproj -c Release
```

## Security & Contributing

- Please report security vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
- Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for build and PR guidelines.

## License

Licensed under the [Apache License 2.0](LICENSE).
