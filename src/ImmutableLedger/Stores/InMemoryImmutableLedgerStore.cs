using System.Collections.Concurrent;

namespace ImmutableLedger.Stores;

public sealed class InMemoryImmutableLedgerStore : IImmutableLedgerStore
{
    private readonly ConcurrentDictionary<string, List<LedgerEntry>> _streams = new(StringComparer.Ordinal);
    private readonly object _sync = new();

    public string ProviderName => "InMemory";

    public Task EnsureInitializedAsync(CancellationToken ct = default) => Task.CompletedTask;

    public Task AppendAsync(LedgerEntry entry, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        lock (_sync)
        {
            var list = _streams.GetOrAdd(entry.StreamId, static _ => new List<LedgerEntry>());
            if (list.Any(e => e.SequenceNumber == entry.SequenceNumber))
            {
                throw new LedgerConcurrencyException(entry.StreamId, entry.SequenceNumber);
            }

            list.Add(entry);
        }

        return Task.CompletedTask;
    }

    public Task<LedgerEntry?> GetLatestEntryAsync(string streamId, CancellationToken ct = default)
    {
        lock (_sync)
        {
            if (!_streams.TryGetValue(streamId, out var list) || list.Count == 0)
            {
                return Task.FromResult<LedgerEntry?>(null);
            }

            return Task.FromResult<LedgerEntry?>(list[^1]);
        }
    }

    public Task<IReadOnlyList<LedgerEntry>> ReadStreamAsync(
        string streamId,
        long fromSequenceNumber = 1,
        int? maxCount = null,
        CancellationToken ct = default)
    {
        lock (_sync)
        {
            if (!_streams.TryGetValue(streamId, out var list) || list.Count == 0)
            {
                return Task.FromResult<IReadOnlyList<LedgerEntry>>(Array.Empty<LedgerEntry>());
            }

            IEnumerable<LedgerEntry> query = list
                .Where(e => e.SequenceNumber >= fromSequenceNumber)
                .OrderBy(e => e.SequenceNumber);

            if (maxCount.HasValue)
            {
                query = query.Take(maxCount.Value);
            }

            return Task.FromResult<IReadOnlyList<LedgerEntry>>(query.ToList());
        }
    }

    public Task<IReadOnlyList<string>> ListStreamsAsync(CancellationToken ct = default)
    {
        lock (_sync)
        {
            return Task.FromResult<IReadOnlyList<string>>(_streams.Keys.OrderBy(k => k, StringComparer.Ordinal).ToList());
        }
    }

    public void Reset()
    {
        lock (_sync)
        {
            _streams.Clear();
        }
    }

    public bool SimulateTamperForTesting(Guid entryId, string tamperedPayloadJson)
    {
        lock (_sync)
        {
            foreach (var list in _streams.Values)
            {
                var idx = list.FindIndex(e => e.EntryId == entryId);
                if (idx >= 0)
                {
                    list[idx] = list[idx] with { PayloadJson = tamperedPayloadJson };
                    return true;
                }
            }

            return false;
        }
    }
}
