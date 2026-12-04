using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Running;
using ImmutableLedger;
using ImmutableLedger.Hashing;
using ImmutableLedger.Sqlite;
using ImmutableLedger.Stores;
using Microsoft.Data.Sqlite;

BenchmarkRunner.Run<LedgerBenchmarks>();

[MemoryDiagnoser]
public class LedgerBenchmarks
{
    private static readonly Guid FixedId = Guid.Parse("11111111-2222-3333-4444-555555555555");
    private static readonly DateTime FixedUtc = new(2026, 1, 15, 10, 30, 0, DateTimeKind.Utc);
    private const string SamplePayload = """{"gtin":"04012345678901","serial":"99421","carbonKg":14.2}""";

    private string _tempDir = string.Empty;
    private ImmutableLedgerClient _inMemoryClient = null!;
    private ImmutableLedgerClient _jsonlClient = null!;
    private ImmutableLedgerClient _sqliteClient = null!;

    private ImmutableLedgerClient _verifyInMemoryClient = null!;
    private ImmutableLedgerClient _verifySqliteClient = null!;

    [GlobalSetup]
    public void Setup()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"il-bench-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);

        _inMemoryClient = new ImmutableLedgerClient(new InMemoryImmutableLedgerStore());
        _jsonlClient = new ImmutableLedgerClient(new JsonlImmutableLedgerStore(Path.Combine(_tempDir, "append.jsonl")));
        _sqliteClient = new ImmutableLedgerClient(SqliteImmutableLedgerStore.FromFile(Path.Combine(_tempDir, "append.db")));

        _verifyInMemoryClient = new ImmutableLedgerClient(new InMemoryImmutableLedgerStore());
        _verifySqliteClient = new ImmutableLedgerClient(SqliteImmutableLedgerStore.FromFile(Path.Combine(_tempDir, "verify.db")));

        for (var i = 0; i < 1000; i++)
        {
            _verifyInMemoryClient.AppendAsync("verify-1000", "Tick", new { Seq = i }, "bench").GetAwaiter().GetResult();
            _verifySqliteClient.AppendAsync("verify-1000", "Tick", new { Seq = i }, "bench").GetAwaiter().GetResult();
        }
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        SqliteConnection.ClearAllPools();
        if (Directory.Exists(_tempDir))
        {
            Directory.Delete(_tempDir, recursive: true);
        }
    }

    [Benchmark(Description = "SHA-256 v1 ComputeHash")]
    public string ComputeHash_V1() =>
        Sha256LedgerHashProvider.Default.ComputeHash(
            FixedId,
            "dpp:gtin-04012345678901:sn-99421",
            1,
            FixedUtc,
            "ProductManufactured",
            SamplePayload,
            "sha256:ctx-abc123",
            "org:factory-stuttgart-01",
            "sig:ed25519",
            LedgerConstants.GenesisHash);

    [Benchmark(Description = "InMemory AppendAsync")]
    public Task<LedgerEntry> Append_InMemory() =>
        _inMemoryClient.AppendAsync("bench-mem", "Event", new { Value = 42 }, "bench");

    [Benchmark(Description = "JSONL AppendAsync (disk)")]
    public Task<LedgerEntry> Append_Jsonl() =>
        _jsonlClient.AppendAsync("bench-jsonl", "Event", new { Value = 42 }, "bench");

    [Benchmark(Description = "SQLite WAL AppendAsync (disk)")]
    public Task<LedgerEntry> Append_SqliteWal() =>
        _sqliteClient.AppendAsync("bench-sqlite", "Event", new { Value = 42 }, "bench");

    [Benchmark(Description = "InMemory VerifyStream (1,000 entries)")]
    public Task<LedgerVerificationResult> Verify1000_InMemory() =>
        _verifyInMemoryClient.VerifyStreamAsync("verify-1000");

    [Benchmark(Description = "SQLite WAL VerifyStream (1,000 entries)")]
    public Task<LedgerVerificationResult> Verify1000_SqliteWal() =>
        _verifySqliteClient.VerifyStreamAsync("verify-1000");
}
