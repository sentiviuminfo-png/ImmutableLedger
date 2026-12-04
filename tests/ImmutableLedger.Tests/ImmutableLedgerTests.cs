using System.Text.Json;
using ImmutableLedger;
using ImmutableLedger.AzureConfidentialLedger;
using ImmutableLedger.Hashing;
using ImmutableLedger.ImmuDb;
using ImmutableLedger.PostgreSql;
using ImmutableLedger.Sqlite;
using ImmutableLedger.SqlServer;
using ImmutableLedger.Stores;
using Microsoft.Data.Sqlite;
using Xunit;

namespace ImmutableLedger.Tests;

public sealed class ImmutableLedgerCoreTests
{
    [Fact]
    public async Task AppendAndVerify_MultiStream_ProducesValidIndependentChains()
    {
        var store = new InMemoryImmutableLedgerStore();
        var ledger = new ImmutableLedgerClient(store);

        var a1 = await ledger.AppendAsync("stream-a", "Created", new { Amount = 100m }, "actor-1", "ctx-1", "sig-1");
        var a2 = await ledger.AppendAsync("stream-a", "Approved", new { Amount = 100m }, "actor-2", "ctx-2", "sig-2");
        var b1 = await ledger.AppendAsync("stream-b", "Flagged", new { Reason = "Variance" }, "actor-3");

        Assert.Equal(1, a1.SequenceNumber);
        Assert.Equal(LedgerConstants.GenesisHash, a1.PreviousEntryHash);
        Assert.Equal(2, a2.SequenceNumber);
        Assert.Equal(a1.EntryHash, a2.PreviousEntryHash);
        Assert.Equal(1, b1.SequenceNumber);
        Assert.Equal(LedgerConstants.GenesisHash, b1.PreviousEntryHash);

        var results = await ledger.VerifyAllAsync();
        Assert.Equal(2, results.Count);
        Assert.All(results, r => Assert.True(r.IsValid));
    }

    [Fact]
    public void Sha256HashProvider_IsImmuneToDelimiterCollision()
    {
        var id = Guid.NewGuid();
        var ts = new DateTime(2026, 12, 4, 0, 0, 0, DateTimeKind.Utc);
        var provider = Sha256LedgerHashProvider.Default;

        var h1 = provider.ComputeHash(id, "s", 1, ts, "ab|c", "d", null, "actor", null, LedgerConstants.GenesisHash);
        var h2 = provider.ComputeHash(id, "s", 1, ts, "ab", "c|d", null, "actor", null, LedgerConstants.GenesisHash);

        Assert.NotEqual(h1, h2);
    }

    [Fact]
    public async Task InMemoryStore_TamperedPayload_DetectedWithExactSequence()
    {
        var store = new InMemoryImmutableLedgerStore();
        var ledger = new ImmutableLedgerClient(store);

        await ledger.AppendAsync("audit", "Step1", new { Rationale = "Verified" }, "agent-1");
        var e2 = await ledger.AppendAsync("audit", "Step2", new { Rationale = "Within limit" }, "agent-1");
        await ledger.AppendAsync("audit", "Step3", new { Rationale = "Disbursed" }, "agent-1");

        Assert.True(store.SimulateTamperForTesting(e2.EntryId, """{"rationale":"FORGED OVERRIDE"}"""));

        var result = await ledger.VerifyStreamAsync("audit");
        Assert.False(result.IsValid);
        var issue = Assert.Single(result.Issues);
        Assert.Equal(2, issue.SequenceNumber);
        Assert.Equal(LedgerVerificationIssueKind.InvalidEntryHash, issue.Kind);
    }

    [Fact]
    public async Task ConcurrentAppends_ToSameStream_MaintainValidHashChain()
    {
        var store = new InMemoryImmutableLedgerStore();
        var ledger = new ImmutableLedgerClient(store);

        var tasks = Enumerable.Range(1, 25)
            .Select(i => ledger.AppendAsync("concurrent-stream", "Tick", new { Index = i }, $"worker-{i % 4}"))
            .ToArray();

        await Task.WhenAll(tasks);

        var verification = await ledger.VerifyStreamAsync("concurrent-stream");
        Assert.True(verification.IsValid);
        Assert.Equal(25, verification.EntriesVerified);
    }

    [Fact]
    public async Task JsonlStore_PersistsToDisk_AndDetectsRawFileTampering()
    {
        var filePath = Path.Combine(Path.GetTempPath(), $"immutable-ledger-{Guid.NewGuid():N}.jsonl");
        try
        {
            var store = new JsonlImmutableLedgerStore(filePath);
            var ledger = new ImmutableLedgerClient(store);

            await ledger.AppendAsync("jsonl-stream", "Init", new { Status = "OK" }, "cli");
            await ledger.AppendAsync("jsonl-stream", "Commit", new { Amount = 500m }, "cli");

            var clean = await new ImmutableLedgerClient(new JsonlImmutableLedgerStore(filePath)).VerifyStreamAsync("jsonl-stream");
            Assert.True(clean.IsValid);
            Assert.Equal(2, clean.EntriesVerified);

            var content = await File.ReadAllTextAsync(filePath);
            await File.WriteAllTextAsync(filePath, content.Replace("500", "999999"));

            var tampered = await new ImmutableLedgerClient(new JsonlImmutableLedgerStore(filePath)).VerifyStreamAsync("jsonl-stream");
            Assert.False(tampered.IsValid);
            Assert.Contains(tampered.Issues, i => i.SequenceNumber == 2 && i.Kind == LedgerVerificationIssueKind.InvalidEntryHash);
        }
        finally
        {
            if (File.Exists(filePath)) File.Delete(filePath);
        }
    }
}

public sealed class SqliteLedgerTierTests
{
    [Fact]
    public async Task SqliteStore_PersistsAcrossInstances_AndEnforcesImmutabilityTriggers()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"immutable-ledger-{Guid.NewGuid():N}.db");
        try
        {
            var store1 = SqliteImmutableLedgerStore.FromFile(dbPath);
            var ledger1 = new ImmutableLedgerClient(store1);

            var e1 = await ledger1.AppendAsync("finance:ap", "InvoiceVerified", new { Amount = 1250m }, "Agent-AP-01", "ctx-hash-1", "sig-1");
            var e2 = await ledger1.AppendAsync("finance:ap", "PaymentDisbursed", new { Amount = 1250m }, "Agent-AP-01", "ctx-hash-2", "sig-2");
            await ledger1.AppendAsync("governance:policy", "PolicyPromoted", new { Version = "2.0" }, "Steward-Jane");

            var store2 = SqliteImmutableLedgerStore.FromFile(dbPath);
            var ledger2 = new ImmutableLedgerClient(store2);
            var allResults = await ledger2.VerifyAllAsync();

            Assert.Equal(2, allResults.Count);
            Assert.All(allResults, r => Assert.True(r.IsValid));
            Assert.Equal(e2.EntryHash, (await ledger2.GetLatestAsync("finance:ap"))?.EntryHash);

            await using (var conn = new SqliteConnection($"Data Source={dbPath}"))
            {
                await conn.OpenAsync();

                await using var updateCmd = conn.CreateCommand();
                updateCmd.CommandText = "UPDATE ledger_entries SET payload_json = '{\"amount\":999999}' WHERE entry_id = $id;";
                updateCmd.Parameters.AddWithValue("$id", e1.EntryId.ToString("D"));

                var updateEx = await Assert.ThrowsAsync<SqliteException>(() => updateCmd.ExecuteNonQueryAsync());
                Assert.Contains("cannot be updated", updateEx.Message, StringComparison.OrdinalIgnoreCase);

                await using var deleteCmd = conn.CreateCommand();
                deleteCmd.CommandText = "DELETE FROM ledger_entries WHERE entry_id = $id;";
                deleteCmd.Parameters.AddWithValue("$id", e1.EntryId.ToString("D"));

                var deleteEx = await Assert.ThrowsAsync<SqliteException>(() => deleteCmd.ExecuteNonQueryAsync());
                Assert.Contains("cannot be deleted", deleteEx.Message, StringComparison.OrdinalIgnoreCase);
            }
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (File.Exists(dbPath)) File.Delete(dbPath);
            if (File.Exists(dbPath + "-wal")) File.Delete(dbPath + "-wal");
            if (File.Exists(dbPath + "-shm")) File.Delete(dbPath + "-shm");
        }
    }

    [Fact]
    public async Task SqliteStore_DuplicateSequence_ThrowsLedgerConcurrencyException()
    {
        var dbPath = Path.Combine(Path.GetTempPath(), $"immutable-ledger-conc-{Guid.NewGuid():N}.db");
        try
        {
            var store = SqliteImmutableLedgerStore.FromFile(dbPath);
            await store.EnsureInitializedAsync();

            var ledger = new ImmutableLedgerClient(store);
            var e1 = await ledger.AppendAsync("s1", "Evt", new { X = 1 }, "actor");

            var duplicate = e1 with { EntryId = Guid.NewGuid() };
            await Assert.ThrowsAsync<LedgerConcurrencyException>(() => store.AppendAsync(duplicate));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            if (File.Exists(dbPath)) File.Delete(dbPath);
            if (File.Exists(dbPath + "-wal")) File.Delete(dbPath + "-wal");
            if (File.Exists(dbPath + "-shm")) File.Delete(dbPath + "-shm");
        }
    }
}

public sealed class EnterpriseAndCryptographicTierTests
{
    [Fact]
    public void SqlServerStore_GeneratesNativeAppendOnlyLedgerDdl_AndFallbackTriggerDdl()
    {
        var nativeStore = new SqlServerImmutableLedgerStore(new SqlServerLedgerOptions
        {
            ConnectionString = "Server=localhost;Database=OntoAudit;Trusted_Connection=True;",
            SchemaName = "audit",
            TableName = "LedgerEntries",
            UseNativeSqlServerLedger = true
        });

        Assert.Equal("SqlServerLedger", nativeStore.ProviderName);
        var nativeDdl = nativeStore.BuildInitializationSql();
        Assert.Contains("LEDGER = ON (APPEND_ONLY = ON)", nativeDdl);
        Assert.Contains("[audit].[LedgerEntries]", nativeDdl);

        var fallbackStore = new SqlServerImmutableLedgerStore(new SqlServerLedgerOptions
        {
            ConnectionString = "Server=localhost;Database=OntoAudit;Trusted_Connection=True;",
            UseNativeSqlServerLedger = false
        });

        Assert.Equal("SqlServer", fallbackStore.ProviderName);
        var fallbackDdl = fallbackStore.BuildInitializationSql();
        Assert.Contains("INSTEAD OF UPDATE, DELETE", fallbackDdl);
    }

    [Fact]
    public void SqlServerStore_RejectsInvalidSqlIdentifier()
    {
        Assert.Throws<ArgumentException>(() => new SqlServerImmutableLedgerStore(new SqlServerLedgerOptions
        {
            ConnectionString = "Server=localhost;Database=Onto;",
            TableName = "LedgerEntries; DROP TABLE Users;--"
        }));
    }

    [Fact]
    public void PostgreSqlStore_GeneratesAppendOnlyTriggerDdl_AndRejectsInvalidIdentifiers()
    {
        var store = new PostgreSqlImmutableLedgerStore(new PostgreSqlLedgerOptions
        {
            ConnectionString = "Host=localhost;Database=onto;Username=onto;Password=secret",
            SchemaName = "audit",
            TableName = "ledger_entries"
        });

        Assert.Equal("PostgreSQL", store.ProviderName);
        var ddl = store.BuildInitializationSql();
        Assert.Contains("BEFORE UPDATE OR DELETE", ddl);
        Assert.Contains("ERRCODE = '42501'", ddl);

        Assert.Throws<ArgumentException>(() => new PostgreSqlImmutableLedgerStore(new PostgreSqlLedgerOptions
        {
            ConnectionString = "Host=localhost;Database=onto;",
            SchemaName = "public; DROP SCHEMA public;--"
        }));
    }

    [Fact]
    public void ImmuDbStore_BuildsLexicographicallySortableKeys()
    {
        var store = new ImmuDbImmutableLedgerStore(new ImmuDbLedgerOptions
        {
            Host = "localhost",
            Port = 3322,
            Username = "immudb",
            Password = "secret",
            KeyPrefix = "onto"
        });

        Assert.Equal("immudb", store.ProviderName);
        var k2 = store.BuildEntryKey("decisions", 2);
        var k10 = store.BuildEntryKey("decisions", 10);
        Assert.True(string.CompareOrdinal(k2, k10) < 0);
        Assert.Equal("onto:head:decisions", store.BuildHeadKey("decisions"));
    }

    [Fact]
    public void AzureConfidentialLedgerStore_ParsesEnvelopeCorrectly()
    {
        var entry = new LedgerEntry(
            EntryId: Guid.NewGuid(),
            StreamId: "gxp:batch-release",
            SequenceNumber: 1,
            TimestampUtc: DateTime.UtcNow,
            EventType: "BatchReleased",
            PayloadJson: """{"batchId":"B-9001"}""",
            ContextSnapshotHash: "ctx-hash",
            ActorId: "QP-Dr-Patel",
            AuthoritySignature: "mfa:verified",
            PreviousEntryHash: LedgerConstants.GenesisHash,
            EntryHash: "abc123");

        var envelope = BinaryData.FromObjectAsJson(new { contents = JsonSerializer.Serialize(entry, new JsonSerializerOptions(JsonSerializerDefaults.Web)) });
        var parsed = AzureConfidentialLedgerStore.ParseLedgerEntryEnvelope(envelope);

        Assert.NotNull(parsed);
        Assert.Equal(entry.EntryId, parsed!.EntryId);
        Assert.Equal(entry.StreamId, parsed.StreamId);
        Assert.Equal(entry.PayloadJson, parsed.PayloadJson);
    }
}
