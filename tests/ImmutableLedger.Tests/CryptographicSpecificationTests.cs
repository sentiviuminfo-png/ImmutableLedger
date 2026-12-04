using ImmutableLedger.Hashing;
using ImmutableLedger.PostgreSql;
using ImmutableLedger.SqlServer;
using ImmutableLedger.Stores;
using Microsoft.Data.SqlClient;
using Npgsql;
using Xunit;

namespace ImmutableLedger.Tests;

/// <summary>
/// Asserts byte-for-byte conformance with SPEC.md cross-language golden test vectors
/// and verifies all integrity violation classes.
/// </summary>
public sealed class CryptographicSpecificationTests
{
    private const string Vector1ExpectedHash = "7e2580afcad1185eef7d07c33b3b57c62af9da217756613e41c31b7cf2d0f359";
    private const string Vector2ExpectedHash = "20fa4a98a7f4a73ca776a38f03c46f71a4b3efdc9823844efd1a6d8865e4c4c5";
    private const string Vector3ExpectedHash = "361afa09e3a353c0d99028a0cdc5b07209cd2eb2d0dc992db5a41cfd8a7b2738";

    [Fact]
    public async Task SpecVectors_1And2_MatchCrossLanguageGoldenHashesEndToEnd()
    {
        var store = new InMemoryImmutableLedgerStore();
        var ledger = new ImmutableLedgerClient(store);

        var e1 = await ledger.AppendAsync(new LedgerAppendRequest(
            StreamId: "dpp:gtin-04012345678901:sn-99421",
            EventType: "ProductManufactured",
            PayloadJson: """{"gtin":"04012345678901","serial":"99421"}""",
            ActorId: "org:factory-stuttgart-01",
            ContextSnapshotHash: null,
            AuthoritySignature: null,
            EntryId: Guid.Parse("11111111-2222-3333-4444-555555555555"),
            TimestampUtc: new DateTime(2026, 1, 15, 10, 30, 0, DateTimeKind.Utc)));

        Assert.Equal(Vector1ExpectedHash, e1.EntryHash);

        var e2 = await ledger.AppendAsync(new LedgerAppendRequest(
            StreamId: "dpp:gtin-04012345678901:sn-99421",
            EventType: "CustodyTransferred",
            PayloadJson: """{"from":"org:factory-stuttgart-01","to":"org:distributor-nordics"}""",
            ActorId: "org:factory-stuttgart-01",
            ContextSnapshotHash: "sha256:waybill-77410",
            AuthoritySignature: "sig:ed25519-transfer-01",
            EntryId: Guid.Parse("66666666-7777-8888-9999-aaaaaaaaaaaa"),
            TimestampUtc: new DateTime(2026, 1, 16, 14, 45, 30, 123, DateTimeKind.Utc)));

        Assert.Equal(Vector1ExpectedHash, e2.PreviousEntryHash);
        Assert.Equal(Vector2ExpectedHash, e2.EntryHash);

        var verification = await ledger.VerifyStreamAsync("dpp:gtin-04012345678901:sn-99421");
        Assert.True(verification.IsValid);
        Assert.Equal(2, verification.EntriesVerified);
        Assert.Equal(Vector2ExpectedHash, verification.LatestHash);
    }

    [Fact]
    public void SpecVector_3_DelimiterInjectionResilience_MatchesGoldenHash()
    {
        var hash = Sha256LedgerHashProvider.Default.ComputeHash(
            entryId: Guid.Parse("bbbbbbbb-cccc-dddd-eeee-ffffffffffff"),
            streamId: "audit:edge|case:1",
            sequenceNumber: 1,
            timestampUtc: new DateTime(2026, 6, 1, 0, 0, 0, DateTimeKind.Utc),
            eventType: "Note|Added:v1",
            payloadJson: """{"note":"a|b:c","currency":"EUR"}""",
            contextSnapshotHash: "ctx|-1:|",
            actorId: "actor:1|2",
            authoritySignature: "sig:3|4",
            previousEntryHash: LedgerConstants.GenesisHash);

        Assert.Equal(Vector3ExpectedHash, hash);
    }

    [Fact]
    public void Sha256HashProvider_NormalizesLocalAndUtcTimestampsIdentically()
    {
        var utc = new DateTime(2026, 3, 20, 12, 0, 0, DateTimeKind.Utc);
        var local = utc.ToLocalTime();
        var id = Guid.Parse("11111111-2222-3333-4444-555555555555");

        var hUtc = Sha256LedgerHashProvider.Default.ComputeHash(
            id, "tz-test", 1, utc, "Ping", "{}", null, "actor", null, LedgerConstants.GenesisHash);
        var hLocal = Sha256LedgerHashProvider.Default.ComputeHash(
            id, "tz-test", 1, local, "Ping", "{}", null, "actor", null, LedgerConstants.GenesisHash);

        Assert.Equal(hUtc, hLocal);
    }

    [Fact]
    public async Task VerifyStream_DetectsSequenceGapAndBrokenPreviousHash()
    {
        var store = new MutableFaultInjectionStore();
        var ledger = new ImmutableLedgerClient(store);

        await ledger.AppendAsync("gap-stream", "Step1", new { Step = 1 }, "actor");
        var e2 = await ledger.AppendAsync("gap-stream", "Step2", new { Step = 2 }, "actor");
        await ledger.AppendAsync("gap-stream", "Step3", new { Step = 3 }, "actor");

        // Delete middle entry to simulate an external storage-level deletion
        store.RemoveEntry(e2.EntryId);

        var result = await ledger.VerifyStreamAsync("gap-stream");
        Assert.False(result.IsValid);
        Assert.Contains(result.Issues, i => i.Kind == LedgerVerificationIssueKind.SequenceGap && i.SequenceNumber == 3);
        Assert.Contains(result.Issues, i => i.Kind == LedgerVerificationIssueKind.BrokenPreviousHash && i.SequenceNumber == 3);
    }

    [Fact]
    public async Task VerifyStream_DetectsMetadataTampering_ActorIdAndAuthoritySignature()
    {
        var store = new MutableFaultInjectionStore();
        var ledger = new ImmutableLedgerClient(store);

        var e1 = await ledger.AppendAsync("meta-stream", "Approved", new { Amount = 500m }, "actor-real", "ctx-1", "sig-real");
        store.ReplaceEntry(e1.EntryId, e1 with { ActorId = "actor-forged", AuthoritySignature = "sig-forged" });

        var result = await ledger.VerifyStreamAsync("meta-stream");
        Assert.False(result.IsValid);
        var issue = Assert.Single(result.Issues);
        Assert.Equal(LedgerVerificationIssueKind.InvalidEntryHash, issue.Kind);
        Assert.Equal(1, issue.SequenceNumber);
    }

    private sealed class MutableFaultInjectionStore : IImmutableLedgerStore
    {
        private readonly List<LedgerEntry> _entries = [];

        public string ProviderName => "FaultInjection";

        public Task EnsureInitializedAsync(CancellationToken ct = default) => Task.CompletedTask;

        public Task AppendAsync(LedgerEntry entry, CancellationToken ct = default)
        {
            _entries.Add(entry);
            return Task.CompletedTask;
        }

        public Task<LedgerEntry?> GetLatestEntryAsync(string streamId, CancellationToken ct = default)
        {
            var latest = _entries
                .Where(e => e.StreamId == streamId)
                .OrderByDescending(e => e.SequenceNumber)
                .FirstOrDefault();
            return Task.FromResult(latest);
        }

        public Task<IReadOnlyList<LedgerEntry>> ReadStreamAsync(string streamId, long fromSequenceNumber = 1, int? maxCount = null, CancellationToken ct = default)
        {
            IEnumerable<LedgerEntry> query = _entries
                .Where(e => e.StreamId == streamId && e.SequenceNumber >= fromSequenceNumber)
                .OrderBy(e => e.SequenceNumber);
            if (maxCount.HasValue) query = query.Take(maxCount.Value);
            return Task.FromResult<IReadOnlyList<LedgerEntry>>(query.ToList());
        }

        public Task<IReadOnlyList<string>> ListStreamsAsync(CancellationToken ct = default)
        {
            var streams = _entries.Select(e => e.StreamId).Distinct(StringComparer.Ordinal).OrderBy(s => s, StringComparer.Ordinal).ToList();
            return Task.FromResult<IReadOnlyList<string>>(streams);
        }

        public void RemoveEntry(Guid entryId) => _entries.RemoveAll(e => e.EntryId == entryId);

        public void ReplaceEntry(Guid entryId, LedgerEntry replacement)
        {
            var idx = _entries.FindIndex(e => e.EntryId == entryId);
            if (idx >= 0) _entries[idx] = replacement;
        }
    }
}

/// <summary>
/// Live database integration tests executed in CI (integration-tests.yml) when
/// IMMUTABLELEDGER_PG_CONN or IMMUTABLELEDGER_SQLSERVER_CONN environment variables are set.
/// </summary>
public sealed class LiveDatabaseIntegrationTests
{
    [Fact]
    public async Task PostgreSql_LiveContainer_AppendsVerifiesAndBlocksMutation()
    {
        var connStr = Environment.GetEnvironmentVariable("IMMUTABLELEDGER_PG_CONN");
        if (string.IsNullOrWhiteSpace(connStr))
        {
            return;
        }

        var tableName = $"ledger_it_{Guid.NewGuid():N}"[..24];
        var store = new PostgreSqlImmutableLedgerStore(new PostgreSqlLedgerOptions
        {
            ConnectionString = connStr,
            SchemaName = "public",
            TableName = tableName,
            EnforceImmutabilityTriggers = true
        });
        var ledger = new ImmutableLedgerClient(store);

        var e1 = await ledger.AppendAsync("dpp:pg-001", "Manufactured", new { Batch = "B1" }, "factory-1", "ctx-1", "sig-1");
        var e2 = await ledger.AppendAsync("dpp:pg-001", "Shipped", new { Carrier = "DHL" }, "factory-1", "ctx-2", "sig-2");

        var verify = await ledger.VerifyStreamAsync("dpp:pg-001");
        Assert.True(verify.IsValid, string.Join("; ", verify.Issues.Select(i => $"{i.Kind}@{i.SequenceNumber}: {i.Message}")));
        Assert.Equal(2, verify.EntriesVerified);
        Assert.Equal(e2.EntryHash, verify.LatestHash);

        await using var conn = new NpgsqlConnection(connStr);
        await conn.OpenAsync();

        await using var updateCmd = new NpgsqlCommand($"UPDATE \"public\".\"{tableName}\" SET payload_json = '{{}}' WHERE entry_id = @id;", conn);
        updateCmd.Parameters.AddWithValue("id", e1.EntryId);
        var updateEx = await Assert.ThrowsAsync<PostgresException>(() => updateCmd.ExecuteNonQueryAsync());
        Assert.Equal("42501", updateEx.SqlState);

        await using var deleteCmd = new NpgsqlCommand($"DELETE FROM \"public\".\"{tableName}\" WHERE entry_id = @id;", conn);
        deleteCmd.Parameters.AddWithValue("id", e1.EntryId);
        var deleteEx = await Assert.ThrowsAsync<PostgresException>(() => deleteCmd.ExecuteNonQueryAsync());
        Assert.Equal("42501", deleteEx.SqlState);
    }

    [Fact]
    public async Task SqlServer_LiveContainer_NativeLedgerAndFallbackTrigger_BlockMutation()
    {
        var connStr = Environment.GetEnvironmentVariable("IMMUTABLELEDGER_SQLSERVER_CONN");
        if (string.IsNullOrWhiteSpace(connStr))
        {
            return;
        }

        var builder = new SqlConnectionStringBuilder(connStr);
        if (string.IsNullOrWhiteSpace(builder.InitialCatalog) ||
            string.Equals(builder.InitialCatalog, "master", StringComparison.OrdinalIgnoreCase))
        {
            const string testDb = "ImmutableLedgerTest";
            await using (var masterConn = new SqlConnection(builder.ConnectionString))
            {
                await masterConn.OpenAsync();
                await using var createDb = new SqlCommand(
                    $"IF DB_ID(N'{testDb}') IS NULL CREATE DATABASE [{testDb}];", masterConn);
                await createDb.ExecuteNonQueryAsync();
            }

            builder.InitialCatalog = testDb;
            connStr = builder.ConnectionString;
        }

        foreach (var useNativeLedger in new[] { true, false })
        {
            var tableName = $"LedgerIt_{Guid.NewGuid():N}"[..24];
            var store = new SqlServerImmutableLedgerStore(new SqlServerLedgerOptions
            {
                ConnectionString = connStr,
                SchemaName = "dbo",
                TableName = tableName,
                UseNativeSqlServerLedger = useNativeLedger
            });
            var ledger = new ImmutableLedgerClient(store);

            var e1 = await ledger.AppendAsync("dpp:sql-001", "Manufactured", new { Batch = "B1" }, "factory-1");
            var e2 = await ledger.AppendAsync("dpp:sql-001", "Shipped", new { Carrier = "UPS" }, "factory-1");

            var verify = await ledger.VerifyStreamAsync("dpp:sql-001");
            Assert.True(verify.IsValid);
            Assert.Equal(2, verify.EntriesVerified);
            Assert.Equal(e2.EntryHash, verify.LatestHash);

            await using var conn = new SqlConnection(connStr);
            await conn.OpenAsync();

            await using var updateCmd = new SqlCommand($"UPDATE [dbo].[{tableName}] SET PayloadJson = N'{{}}' WHERE EntryId = @id;", conn);
            updateCmd.Parameters.AddWithValue("@id", e1.EntryId);
            await Assert.ThrowsAsync<SqlException>(() => updateCmd.ExecuteNonQueryAsync());

            await using var deleteCmd = new SqlCommand($"DELETE FROM [dbo].[{tableName}] WHERE EntryId = @id;", conn);
            deleteCmd.Parameters.AddWithValue("@id", e1.EntryId);
            await Assert.ThrowsAsync<SqlException>(() => deleteCmd.ExecuteNonQueryAsync());
        }
    }
}
