# ImmutableLedger

An independent, stream-partitioned, SHA-256 hash-chained immutable ledger suite for .NET 8+ with pluggable storage tiers from embedded SQLite to enterprise SQL Server Ledger, PostgreSQL, immudb, and Azure Confidential Ledger.

## Packages

| Tier | Package | Backend | Key Capabilities |
| :--- | :--- | :--- | :--- |
| **Core** | `ImmutableLedger` | InMemory & JSONL (zero external deps) | Length-prefixed canonical SHA-256 chaining, stream partitioning, optimistic concurrency retry, full chain verification. |
| **Tier 1 (Embedded)** | `ImmutableLedger.Sqlite` | `Microsoft.Data.Sqlite` | WAL mode (`synchronous=FULL`), `PRIMARY KEY (stream_id, sequence_number)`, DB-level `BEFORE UPDATE` / `BEFORE DELETE` immutability triggers. |
| **Tier 2 (Enterprise SQL)** | `ImmutableLedger.SqlServer` | `Microsoft.Data.SqlClient` | Native SQL Server 2022 / Azure SQL `LEDGER = ON (APPEND_ONLY = ON)` tables + fallback `INSTEAD OF UPDATE, DELETE` trigger mode. |
| **Tier 2 (Cloud SQL)** | `ImmutableLedger.PostgreSql` | `Npgsql` | Append-only schema with `BEFORE UPDATE OR DELETE` trigger (`ERRCODE = '42501'`) and `23505` concurrency handling. |
| **Tier 3 (Merkle DB)** | `ImmutableLedger.ImmuDb` | `ImmuDB4Net` | Merkle-verified `VerifiedSet` / `VerifiedGet` with lexicographically sortable stream keys. |
| **Tier 3 (Hardware TEE)** | `ImmutableLedger.AzureConfidentialLedger` | `Azure.Security.ConfidentialLedger` | Hardware TEE-backed immutability mapping each `StreamId` to a native `collectionId`. |

## Quick Start (SQLite)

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

## Build, Test & Pack

```bash
dotnet restore
dotnet test
dotnet pack -c Release
```
