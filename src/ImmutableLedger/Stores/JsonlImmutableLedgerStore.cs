using System.Text;
using System.Text.Json;

namespace ImmutableLedger.Stores;

public sealed class JsonlImmutableLedgerStore : IImmutableLedgerStore
{
    private static readonly JsonSerializerOptions SerializerOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false
    };

    private readonly string _filePath;
    private readonly SemaphoreSlim _fileGate = new(1, 1);

    public JsonlImmutableLedgerStore(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
            throw new ArgumentException("File path must be non-empty.", nameof(filePath));

        _filePath = Path.GetFullPath(filePath);
    }

    public string ProviderName => "JSONL";
    public string FilePath => _filePath;

    public Task EnsureInitializedAsync(CancellationToken ct = default)
    {
        var directory = Path.GetDirectoryName(_filePath);
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        if (!File.Exists(_filePath))
        {
            using var _ = new FileStream(_filePath, FileMode.CreateNew, FileAccess.Write, FileShare.Read);
        }

        return Task.CompletedTask;
    }

    public async Task AppendAsync(LedgerEntry entry, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        await _fileGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var existing = await ReadAllEntriesUnlockedAsync(ct).ConfigureAwait(false);
            if (existing.Any(e => e.StreamId == entry.StreamId && e.SequenceNumber == entry.SequenceNumber))
            {
                throw new LedgerConcurrencyException(entry.StreamId, entry.SequenceNumber);
            }

            var line = JsonSerializer.Serialize(entry, SerializerOptions) + "\n";
            var bytes = Encoding.UTF8.GetBytes(line);

            await using var stream = new FileStream(
                _filePath,
                FileMode.Append,
                FileAccess.Write,
                FileShare.Read,
                bufferSize: 4096,
                useAsync: true);
            await stream.WriteAsync(bytes, ct).ConfigureAwait(false);
            await stream.FlushAsync(ct).ConfigureAwait(false);
        }
        finally
        {
            _fileGate.Release();
        }
    }

    public async Task<LedgerEntry?> GetLatestEntryAsync(string streamId, CancellationToken ct = default)
    {
        await _fileGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var all = await ReadAllEntriesUnlockedAsync(ct).ConfigureAwait(false);
            return all
                .Where(e => string.Equals(e.StreamId, streamId, StringComparison.Ordinal))
                .OrderByDescending(e => e.SequenceNumber)
                .FirstOrDefault();
        }
        finally
        {
            _fileGate.Release();
        }
    }

    public async Task<IReadOnlyList<LedgerEntry>> ReadStreamAsync(
        string streamId,
        long fromSequenceNumber = 1,
        int? maxCount = null,
        CancellationToken ct = default)
    {
        await _fileGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var all = await ReadAllEntriesUnlockedAsync(ct).ConfigureAwait(false);
            IEnumerable<LedgerEntry> query = all
                .Where(e => string.Equals(e.StreamId, streamId, StringComparison.Ordinal) && e.SequenceNumber >= fromSequenceNumber)
                .OrderBy(e => e.SequenceNumber);

            if (maxCount.HasValue)
            {
                query = query.Take(maxCount.Value);
            }

            return query.ToList();
        }
        finally
        {
            _fileGate.Release();
        }
    }

    public async Task<IReadOnlyList<string>> ListStreamsAsync(CancellationToken ct = default)
    {
        await _fileGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var all = await ReadAllEntriesUnlockedAsync(ct).ConfigureAwait(false);
            return all
                .Select(e => e.StreamId)
                .Distinct(StringComparer.Ordinal)
                .OrderBy(s => s, StringComparer.Ordinal)
                .ToList();
        }
        finally
        {
            _fileGate.Release();
        }
    }

    private async Task<List<LedgerEntry>> ReadAllEntriesUnlockedAsync(CancellationToken ct)
    {
        var entries = new List<LedgerEntry>();
        if (!File.Exists(_filePath))
        {
            return entries;
        }

        await using var stream = new FileStream(_filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096, useAsync: true);
        using var reader = new StreamReader(stream, Encoding.UTF8);

        string? line;
        while ((line = await reader.ReadLineAsync(ct).ConfigureAwait(false)) is not null)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            var entry = JsonSerializer.Deserialize<LedgerEntry>(line, SerializerOptions);
            if (entry is not null)
            {
                entries.Add(entry);
            }
        }

        return entries;
    }
}
