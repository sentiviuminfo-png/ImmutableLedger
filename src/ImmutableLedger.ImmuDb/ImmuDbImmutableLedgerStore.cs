using System.Globalization;
using System.Text;
using System.Text.Json;
using ImmuDB;

namespace ImmutableLedger.ImmuDb;

public sealed class ImmuDbLedgerOptions
{
    public string Host { get; init; } = "localhost";
    public int Port { get; init; } = 3322;
    public string Database { get; init; } = "defaultdb";
    public required string Username { get; init; }
    public required string Password { get; init; }
    public string KeyPrefix { get; init; } = "immutable_ledger";

    internal void Validate()
    {
        if (string.IsNullOrWhiteSpace(Host))
            throw new ArgumentException("Host must be non-empty.", nameof(Host));
        if (Port <= 0)
            throw new ArgumentOutOfRangeException(nameof(Port), "Port must be positive.");
        if (string.IsNullOrWhiteSpace(Username))
            throw new ArgumentException("Username must be non-empty.", nameof(Username));
        if (Password is null)
            throw new ArgumentNullException(nameof(Password));
        if (string.IsNullOrWhiteSpace(KeyPrefix))
            throw new ArgumentException("KeyPrefix must be non-empty.", nameof(KeyPrefix));
    }
}

public sealed class ImmuDbImmutableLedgerStore : IImmutableLedgerStore, IAsyncDisposable
{
    private static readonly JsonSerializerOptions SerializerOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false
    };

    private readonly ImmuDbLedgerOptions _options;
    private readonly SemaphoreSlim _sessionGate = new(1, 1);
    private ImmuClient? _client;

    public ImmuDbImmutableLedgerStore(ImmuDbLedgerOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _options.Validate();
    }

    public string ProviderName => "immudb";

    public string BuildEntryKey(string streamId, long sequenceNumber) =>
        $"{_options.KeyPrefix}:entries:{streamId}:{sequenceNumber.ToString("D20", CultureInfo.InvariantCulture)}";

    public string BuildHeadKey(string streamId) => $"{_options.KeyPrefix}:head:{streamId}";

    public string BuildStreamRegistryKey(string streamId) => $"{_options.KeyPrefix}:streams:{streamId}";

    public async Task EnsureInitializedAsync(CancellationToken ct = default)
    {
        _ = await GetOpenClientAsync(ct).ConfigureAwait(false);
    }

    public async Task AppendAsync(LedgerEntry entry, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        var client = await GetOpenClientAsync(ct).ConfigureAwait(false);

        var entryKey = BuildEntryKey(entry.StreamId, entry.SequenceNumber);
        var existing = await TryVerifiedGetAsync(client, entryKey).ConfigureAwait(false);
        if (existing is not null)
        {
            throw new LedgerConcurrencyException(entry.StreamId, entry.SequenceNumber);
        }

        var jsonBytes = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(entry, SerializerOptions));
        await client.VerifiedSet(entryKey, jsonBytes).ConfigureAwait(false);
        await client.VerifiedSet(BuildHeadKey(entry.StreamId), jsonBytes).ConfigureAwait(false);
        await client.Set(BuildStreamRegistryKey(entry.StreamId), Encoding.UTF8.GetBytes(entry.StreamId)).ConfigureAwait(false);
    }

    public async Task<LedgerEntry?> GetLatestEntryAsync(string streamId, CancellationToken ct = default)
    {
        var client = await GetOpenClientAsync(ct).ConfigureAwait(false);
        var bytes = await TryVerifiedGetAsync(client, BuildHeadKey(streamId)).ConfigureAwait(false);
        return bytes is null ? null : JsonSerializer.Deserialize<LedgerEntry>(bytes, SerializerOptions);
    }

    public async Task<IReadOnlyList<LedgerEntry>> ReadStreamAsync(
        string streamId,
        long fromSequenceNumber = 1,
        int? maxCount = null,
        CancellationToken ct = default)
    {
        var client = await GetOpenClientAsync(ct).ConfigureAwait(false);
        var prefix = $"{_options.KeyPrefix}:entries:{streamId}:";
        var seekKey = BuildEntryKey(streamId, Math.Max(1, fromSequenceNumber));
        var limit = (ulong)(maxCount ?? int.MaxValue);

        var scanned = await client.Scan(
            seekKey: seekKey,
            prefix: prefix,
            desc: false,
            limit: limit).ConfigureAwait(false);

        var results = new List<LedgerEntry>();
        foreach (var kv in scanned)
        {
            var entry = JsonSerializer.Deserialize<LedgerEntry>(kv.Value, SerializerOptions);
            if (entry is not null && entry.SequenceNumber >= fromSequenceNumber)
            {
                results.Add(entry);
            }
        }

        results.Sort(static (a, b) => a.SequenceNumber.CompareTo(b.SequenceNumber));
        return results;
    }

    public async Task<IReadOnlyList<string>> ListStreamsAsync(CancellationToken ct = default)
    {
        var client = await GetOpenClientAsync(ct).ConfigureAwait(false);
        var prefix = $"{_options.KeyPrefix}:streams:";
        var scanned = await client.Scan(
            seekKey: string.Empty,
            prefix: prefix,
            desc: false,
            limit: (ulong)int.MaxValue).ConfigureAwait(false);

        return scanned
            .Select(kv => Encoding.UTF8.GetString(kv.Value))
            .Distinct(StringComparer.Ordinal)
            .OrderBy(s => s, StringComparer.Ordinal)
            .ToList();
    }

    private async Task<ImmuClient> GetOpenClientAsync(CancellationToken ct)
    {
        if (_client is not null)
        {
            return _client;
        }

        await _sessionGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_client is not null)
            {
                return _client;
            }

            var client = ImmuClient.NewBuilder()
                .WithServerUrl(_options.Host)
                .WithServerPort(_options.Port)
                .Build();

            await client.Open(_options.Username, _options.Password, _options.Database).ConfigureAwait(false);
            _client = client;
            return client;
        }
        finally
        {
            _sessionGate.Release();
        }
    }

    private static async Task<byte[]?> TryVerifiedGetAsync(ImmuClient client, string key)
    {
        try
        {
            var entry = await client.VerifiedGet(key).ConfigureAwait(false);
            return entry?.Value;
        }
        catch (Exception ex) when (ex.Message.Contains("key not found", StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_client is not null)
        {
            await _client.Close().ConfigureAwait(false);
            _client = null;
        }

        _sessionGate.Dispose();
    }
}
