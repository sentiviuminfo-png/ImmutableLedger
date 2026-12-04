using System.Collections.Concurrent;

namespace ImmutableLedger.Stores;

/// <summary>
/// Thread-safe in-memory <see cref="IImmutableLedgerStore"/> intended for unit testing and local prototyping.
/// </summary>
public sealed class InMemoryImmutableLedgerStore : IImmutableLedgerStore
{
    private readonly ConcurrentDictionary<string, List<LedgerEntry>> _streams = new(StringComparer.Ordinal);
    private readonly object _sync = new();

    /// <inheritdoc />
    public string ProviderName => "InMemory";

    /// <inheritdoc />
    public Task EnsureInitializedAsync(CancellationToken ct = default) => Task.CompletedTask;

    /// <inheritdoc />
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

    /// <inheritdoc />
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

    /// <inheritdoc />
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

    /// <inheritdoc />
    public Task<IReadOnlyList<string>> ListStreamsAsync(CancellationToken ct = default)
    {
        lock (_sync)
        {
            return Task.FromResult<IReadOnlyList<string>>(_streams.Keys.OrderBy(k => k, StringComparer.Ordinal).ToList());
        }
    }

    /// <summary>
    /// Clears all stored streams from memory. Intended for test cleanup.
    /// </summary>
    public void Reset()
    {
        lock (_sync)
        {
            _streams.Clear();
        }
    }

    /// <summary>
    /// Intentionally mutates the stored <see cref="LedgerEntry.PayloadJson"/> of an existing entry without updating its hash,
    /// allowing tests to assert tamper detection via <see cref="IImmutableLedger.VerifyStreamAsync"/>.
    /// </summary>
    /// <param name="entryId">Identifier of the entry to tamper with.</param>
    /// <param name="tamperedPayloadJson">Replacement JSON payload.</param>
    /// <returns><see langword="true"/> if the entry was found and mutated; otherwise <see langword="false"/>.</returns>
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
