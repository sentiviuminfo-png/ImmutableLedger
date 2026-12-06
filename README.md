# ImmutableLedger

[![CI](https://github.com/sentiviuminfo-png/ImmutableLedger/actions/workflows/ci.yml/badge.svg)](https://github.com/sentiviuminfo-png/ImmutableLedger/actions/workflows/ci.yml)
[![Integration Tests](https://github.com/sentiviuminfo-png/ImmutableLedger/actions/workflows/integration-tests.yml/badge.svg)](https://github.com/sentiviuminfo-png/ImmutableLedger/actions/workflows/integration-tests.yml)
[![Tests](https://img.shields.io/badge/Tests-33%20passing-brightgreen.svg)](.github/workflows/ci.yml)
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
| **Core** | `ImmutableLedger` | InMemory & JSONL (zero external deps) | Length-prefixed canonical SHA-256 chaining, pre-append `ILedgerAppendGuard` pipeline, RFC 8032 Ed25519 & ECDSA signature verifiers, `L1`/`L2`/`L3` assurance & revocation helpers, optimistic concurrency retry, full chain verification. |
| **CLI Tool** | `ImmutableLedger.Cli` | Offline JSONL Auditor (`immutable-ledger`) | Standalone .NET global tool for zero-network verification of exported `.jsonl` bundles (SHA-256 chain + optional Ed25519/ECDSA signatures; human, deterministic JSON, and offline HTML reports). |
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
    Client --> Guards["ILedgerAppendGuard Pipeline (Fail-Closed Policy & Ed25519/ECDSA Signatures)"]
    Guards --> Lock["Per-Stream SemaphoreSlim + Optimistic Concurrency Retry"]
    Lock --> Hash["ILedgerHashProvider (Sha256LedgerHashProvider)"]
    Hash --> Store["IImmutableLedgerStore"]

    Store --> T0["Tier 0: InMemory / JSONL"]
    Store --> T1["Tier 1: SQLite (WAL + Triggers)"]
    Store --> T2A["Tier 2: SQL Server (LEDGER = ON / Triggers)"]
    Store --> T2B["Tier 2: PostgreSQL (BEFORE UPDATE/DELETE Triggers)"]
    Store --> T3A["Tier 3: immudb (Merkle VerifiedSet/Get)"]
    Store --> T3B["Tier 3: Azure Confidential Ledger (Hardware TEE)"]
```

### Verification Sequence Flow (Pre-Append & Offline Audit)

```mermaid
sequenceDiagram
    autonumber
    participant Caller as Caller / Gateway
    participant Client as ImmutableLedgerClient
    participant Guard as ILedgerAppendGuard (Ed25519 / ECDSA / Policy)
    participant Hash as Sha256LedgerHashProvider (v1)
    participant Store as IImmutableLedgerStore
    participant Auditor as VerifyStreamAsync / immutable-ledger CLI

    rect rgb(248, 250, 252)
        Note over Caller,Store: 1. Pre-Append Verification (Fail-Closed)
        Caller->>Client: AppendAsync(LedgerAppendRequest + AuthoritySignature)
        Client->>Guard: EvaluateAsync(request)
        alt Invalid signature, policy violation, or guard error
            Guard-->>Client: Deny (code + reason)
            Client-->>Caller: Throw LedgerAppendRejectedException (0 store calls)
        else Allowed
            Guard-->>Client: Allow
            Client->>Store: GetLatestEntryAsync(streamId)
            Store-->>Client: Latest entry (or GenesisHash)
            Client->>Hash: ComputeHash(v1 length-prefixed canonical fields)
            Hash-->>Client: EntryHash (SHA-256)
            Client->>Store: AppendAsync(LedgerEntry)
            Store-->>Client: Persisted (retry on LedgerConcurrencyException)
            Client-->>Caller: Verified & chained LedgerEntry
        end
    end

    rect rgb(240, 253, 244)
        Note over Store,Auditor: 2. Post-Append & Offline Audit Verification
        Auditor->>Store: Read stream 1..N (or load exported .jsonl offline)
        loop For each entry in sequence order
            Auditor->>Auditor: Check SequenceNumber == expected & PreviousEntryHash == prev
            Auditor->>Hash: Recompute v1 SHA-256 digest & compare to EntryHash
            opt Public keys provided / --require-signatures
                Auditor->>Guard: Verify sig-v1 payload against AuthoritySignature
            end
        end
        Auditor->>Auditor: Resolve FactSuperseded / FactRevoked lineage
        Auditor-->>Caller: PASS / FAIL report (Human, JSON, or Offline HTML)
    end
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

### 6. Vision: Verification First, Anchoring Last (Fact Preservation in the Agentic Era)
An immutable ledger **does not make an unverified claim true** — it creates a tamper-evident, time-stamped record of *who* attested to a fact, *what evidence* backed it, and *under what authority* it was approved. **Anchoring comes last, not first.**

In the agentic era, where autonomous AI agents observe external systems, reason probabilistically, and execute high-stakes actions at machine speed, trusting an agent's self-reported log is insufficient. `ImmutableLedger` is designed as the open-source cryptographic foundation for a **verifiable fact-preservation architecture** built on four principles:

1. **Tiered Assurance Before Anchoring**:
   - **L1 (Self-Asserted)**: Authenticated `ActorId` + schema validation, explicitly tagged as uncorroborated.
   - **L2 (Gateway / Policy-Verified)**: Raw tool responses, API payloads, or source documents are captured and hashed (`ContextSnapshotHash`) at an independent gateway/proxy and checked against deterministic policies before anchoring — preventing an agent from forging what it observed.
   - **L3 (Authority / Quorum-Signed)**: Cryptographic verification of `AuthoritySignature` (Ed25519, X.509, eIDAS seal, human-in-the-loop approval, or M-of-N quorum) against trusted issuer keys before sealing — scaling seamlessly to Digital Product Passports, GxP QA releases, and regulated financial approvals.
2. **Corrections Without Erasure**: When a previously anchored fact is later found erroneous or revoked, append a `FactRevoked` / `FactSuperseded` entry referencing the original `EntryId` rather than mutating history.
3. **Privacy-Compatible Immutability (GDPR / PII)**: Anchor **hash-only commitments** (`ContextSnapshotHash` + non-PII metadata) by default, or encrypt sensitive payloads with per-subject/per-stream keys so **crypto-shredding** satisfies erasure requests without breaking the SHA-256 chain.
4. **Zero-Trust Offline Verification**: Because the `v1` hash specification ([SPEC.md](SPEC.md)) and core engine are Apache-2.0 open source, any customer, auditor, or regulator can independently verify receipts and streams offline — without trusting a single vendor.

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

### Example 3: Verification-First Pre-Append Guards & Ed25519 Signatures

Enforce fail-closed cryptographic verification **before** hashing or persisting any entry. If a signature is missing, malformed, unknown, or tampered with, `ImmutableLedgerClient` throws `LedgerAppendRejectedException` with **zero** calls to `IImmutableLedgerStore`.

```csharp
using ImmutableLedger;
using ImmutableLedger.Security;
using ImmutableLedger.Stores;

// 1. Provision or load an Ed25519 key pair (zero external dependencies, RFC 8032 compliant)
var (privateSeed, publicKey) = Ed25519SignatureVerifier.GenerateKeyPair();

var verifier = new Ed25519SignatureVerifier(keyId: "gateway-sg-01", publicKey);
var signatureGuard = new SignatureVerificationAppendGuard(verifier);

var ledger = new ImmutableLedgerClient(
    new JsonlImmutableLedgerStore("verified-agent-audit.jsonl"),
    options: new ImmutableLedgerOptions
    {
        AppendGuards = [signatureGuard],
        FailClosedOnGuardError = true
    });

// 2. Gateway signs the canonical request payload outside the LLM context (L2 assurance)
var unsignedRequest = new LedgerAppendRequest(
    StreamId: "agent:treasury:run-402",
    EventType: "WireTransferSubmitted",
    PayloadJson: """{"beneficiary":"SG-8841","amount":12500.00,"currency":"SGD","assuranceLevel":"L2"}""",
    ActorId: "gateway:mcp-sg-01",
    ContextSnapshotHash: "sha256:raw-tool-response-9a1f");

var signedRequest = unsignedRequest with
{
    AuthoritySignature = Ed25519SignatureVerifier.SignRequest(unsignedRequest, "gateway-sg-01", privateSeed)
};

// Succeeds: guard verifies Ed25519 signature -> client hashes and appends
var entry = await ledger.AppendAsync(signedRequest);

// Fails closed: tampering with payload after signing is rejected BEFORE touching the store
try
{
    await ledger.AppendAsync(signedRequest with
    {
        PayloadJson = """{"beneficiary":"ATTACKER-99","amount":999999.00,"currency":"SGD","assuranceLevel":"L2"}"""
    });
}
catch (LedgerAppendRejectedException ex)
{
    Console.WriteLine($"Blocked by {ex.GuardName} ({ex.Code}): {ex.Reason}");
}

// Post-append cryptographic verification of both hash chain and signature
var chainResult = await ledger.VerifyStreamAsync("agent:treasury:run-402");
var sigResult = await verifier.VerifyEntryAsync(entry);
Console.WriteLine($"Chain valid: {chainResult.IsValid}, Signature valid: {sigResult.IsValid} (key={sigResult.KeyId})");
```

*(NIST ECDSA P-256 / P-384 / P-521 is supported identically via `EcdsaSignatureVerifier` and `EcdsaSignatureVerifier.SignRequest`.)*

### Example 4: Corrections Without Erasure (`FactRevoked` / `FactSuperseded`)

Instead of mutating or deleting history, append structured `FactSuperseded` or `FactRevoked` events and resolve the current effective state with `LedgerFactLifecycle.ResolveStreamState`:

```csharp
using ImmutableLedger;
using ImmutableLedger.Stores;

var ledger = new ImmutableLedgerClient(new InMemoryImmutableLedgerStore());
const string streamId = "dpp:battery:pack-8821";

// Initial declaration -> corrected declaration -> supersession link
var initial = await ledger.AppendAsync(streamId, "CarbonFootprintDeclared", new { KgCo2 = 72.4, AssuranceLevel = LedgerAssuranceLevel.L2 }, "supplier-a");
var corrected = await ledger.AppendAsync(streamId, "CarbonFootprintDeclared", new { KgCo2 = 67.5, AssuranceLevel = LedgerAssuranceLevel.L3 }, "notified-body-tuv");

await ledger.AppendAsync(LedgerFactLifecycle.CreateSupersedingRequest(
    targetEntry: initial,
    replacementEntry: corrected,
    actorId: "notified-body-tuv",
    reason: "Final audited smelter emission factor",
    assuranceLevel: LedgerAssuranceLevel.L3));

// Unverified claim later withdrawn via revocation
var withdrawn = await ledger.AppendAsync(streamId, "RecycledContentClaimed", new { Percent = 40.0, AssuranceLevel = LedgerAssuranceLevel.L1 }, "supplier-a");
await ledger.AppendAsync(LedgerFactLifecycle.CreateRevocationRequest(
    targetEntry: withdrawn,
    actorId: "compliance-lead",
    reason: "Supplier certificate could not be verified",
    assuranceLevel: LedgerAssuranceLevel.L2,
    referenceId: "CASE-2026-09"));

// Chain remains 100% intact across all 5 entries; resolve active lineage
var entries = await ledger.GetStreamAsync(streamId);
var state = LedgerFactLifecycle.ResolveStreamState(entries);

Console.WriteLine($"Active facts: {state.ActiveFactEntries.Count}");                       // 1 (corrected)
Console.WriteLine($"Effective entry for initial: {state.ResolveLatestEffectiveEntry(initial.EntryId)?.EntryId}"); // corrected.EntryId
Console.WriteLine($"Withdrawn revoked: {state.IsRevoked(withdrawn.EntryId)}");           // True
```

### Example 5: Standalone Offline Auditor CLI (`immutable-ledger`)

Third-party auditors and regulators can verify exported `.jsonl` ledger bundles completely offline with zero network calls:

```bash
# Install the .NET global tool
dotnet tool install --global ImmutableLedger.Cli

# Verify SHA-256 hash chains and sequence continuity for all streams
immutable-ledger verify --file ./verified-agent-audit.jsonl

# Verify both hash chains AND Ed25519 / ECDSA signatures (fail-closed) with deterministic JSON output
immutable-ledger verify \
  --file ./verified-agent-audit.jsonl \
  --key ed25519:gateway-sg-01:<base64-or-hex-public-key> \
  --key-file ecdsa-p256:approver-01:./approver-pub.pem \
  --require-signatures \
  --json

# Generate a self-contained, zero-dependency offline HTML audit report (PASS/FAIL + lineage + tamper highlights)
immutable-ledger verify \
  --file ./verified-agent-audit.jsonl \
  --key ed25519:gateway-sg-01:<base64-or-hex-public-key> \
  --require-signatures \
  --format html \
  --out ./audit-report.html
```

Exit codes: `0` = all streams and required signatures valid, `1` = integrity violation / signature failure / missing file, `2` = invalid CLI arguments.

### Try It Locally: Interactive Verification Demo

Run the included end-to-end sample (`samples/VerificationDemo`) to see Ed25519 + ECDSA pre-append guards, fail-closed tamper blocking, `FactSuperseded` / `FactRevoked` lineage, and side-by-side **PASS** vs. **FAIL** offline HTML reports:

```bash
dotnet run --project samples/VerificationDemo
```

This generates:
- `artifacts/demo/audit-report-pass.html` — verified multi-stream ledger with valid Ed25519/ECDSA signatures and active/superseded/revoked badges.
- `artifacts/demo/audit-report-fail.html` — tampered bundle highlighting the exact altered sequence (`InvalidEntryHash`) and signature violation.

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
- See [CHANGELOG.md](CHANGELOG.md) for release history.

## License

Licensed under the [Apache License 2.0](LICENSE).
