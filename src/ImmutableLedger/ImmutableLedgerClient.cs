using System.Collections.Concurrent;
using System.Text.Json;
using ImmutableLedger.Hashing;

namespace ImmutableLedger;

/// <summary>
/// Configuration options for <see cref="ImmutableLedgerClient"/>.
/// </summary>
public sealed class ImmutableLedgerOptions
{
    /// <summary>
    /// Gets or sets the maximum number of retry attempts when an optimistic concurrency conflict occurs on a stream.
    /// Defaults to <c>5</c>.
    /// </summary>
    public int MaxConcurrencyRetries { get; set; } = 5;

    /// <summary>
    /// Gets or sets the <see cref="JsonSerializerOptions"/> used by generic <see cref="IImmutableLedger.AppendAsync{TPayload}"/> calls.
    /// Defaults to compact <see cref="JsonSerializerDefaults.Web"/> serialization.
    /// </summary>
    public JsonSerializerOptions JsonSerializerOptions { get; set; } = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false
    };
}

/// <summary>
/// Thread-safe default implementation of <see cref="IImmutableLedger"/> that coordinates per-stream locking,
/// optimistic concurrency retries, SHA-256 hash chaining, and full stream verification.
/// </summary>
public sealed class ImmutableLedgerClient : IImmutableLedger
{
    private readonly IImmutableLedgerStore _store;
    private readonly ILedgerHashProvider _hashProvider;
    private readonly ImmutableLedgerOptions _options;
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _streamLocks = new(StringComparer.Ordinal);
    private int _initialized;

    /// <summary>
    /// Initializes a new <see cref="ImmutableLedgerClient"/> backed by the specified <paramref name="store"/>.
    /// </summary>
    /// <param name="store">The underlying persistence backend.</param>
    /// <param name="hashProvider">Optional hash provider; defaults to <see cref="Sha256LedgerHashProvider.Default"/>.</param>
    /// <param name="options">Optional client options; defaults to a new <see cref="ImmutableLedgerOptions"/> instance.</param>
    public ImmutableLedgerClient(
        IImmutableLedgerStore store,
        ILedgerHashProvider? hashProvider = null,
        ImmutableLedgerOptions? options = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _hashProvider = hashProvider ?? Sha256LedgerHashProvider.Default;
        _options = options ?? new ImmutableLedgerOptions();
    }

    /// <inheritdoc />
    public string ProviderName => _store.ProviderName;

    /// <inheritdoc />
    public async Task EnsureInitializedAsync(CancellationToken ct = default)
    {
        if (Volatile.Read(ref _initialized) == 1)
        {
            return;
        }

        await _store.EnsureInitializedAsync(ct).ConfigureAwait(false);
        Volatile.Write(ref _initialized, 1);
    }

    /// <inheritdoc />
    public async Task<LedgerEntry> AppendAsync(LedgerAppendRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (string.IsNullOrWhiteSpace(request.StreamId))
            throw new ArgumentException("StreamId must be non-empty.", nameof(request));
        if (string.IsNullOrWhiteSpace(request.EventType))
            throw new ArgumentException("EventType must be non-empty.", nameof(request));
        if (string.IsNullOrWhiteSpace(request.ActorId))
            throw new ArgumentException("ActorId must be non-empty.", nameof(request));
        if (request.PayloadJson is null)
            throw new ArgumentException("PayloadJson cannot be null.", nameof(request));

        await EnsureInitializedAsync(ct).ConfigureAwait(false);

        var gate = _streamLocks.GetOrAdd(request.StreamId, static _ => new SemaphoreSlim(1, 1));
        await gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var maxAttempts = Math.Max(1, _options.MaxConcurrencyRetries + 1);
            for (var attempt = 1; attempt <= maxAttempts; attempt++)
            {
                var latest = await _store.GetLatestEntryAsync(request.StreamId, ct).ConfigureAwait(false);
                var nextSequence = latest is null ? 1L : latest.SequenceNumber + 1L;
                var prevHash = latest is null ? LedgerConstants.GenesisHash : latest.EntryHash;
                var entryId = request.EntryId ?? Guid.NewGuid();
                var timestampUtc = request.TimestampUtc?.ToUniversalTime() ?? DateTime.UtcNow;

                var entryHash = _hashProvider.ComputeHash(
                    entryId,
                    request.StreamId,
                    nextSequence,
                    timestampUtc,
                    request.EventType,
                    request.PayloadJson,
                    request.ContextSnapshotHash,
                    request.ActorId,
                    request.AuthoritySignature,
                    prevHash);

                var entry = new LedgerEntry(
                    EntryId: entryId,
                    StreamId: request.StreamId,
                    SequenceNumber: nextSequence,
                    TimestampUtc: timestampUtc,
                    EventType: request.EventType,
                    PayloadJson: request.PayloadJson,
                    ContextSnapshotHash: request.ContextSnapshotHash,
                    ActorId: request.ActorId,
                    AuthoritySignature: request.AuthoritySignature,
                    PreviousEntryHash: prevHash,
                    EntryHash: entryHash);

                try
                {
                    await _store.AppendAsync(entry, ct).ConfigureAwait(false);
                    return entry;
                }
                catch (LedgerConcurrencyException) when (attempt < maxAttempts)
                {
                    await Task.Delay(TimeSpan.FromMilliseconds(5 * attempt), ct).ConfigureAwait(false);
                }
            }

            throw new LedgerConcurrencyException(
                request.StreamId,
                -1,
                $"Exceeded maximum concurrency retries ({_options.MaxConcurrencyRetries}) appending to stream '{request.StreamId}'.");
        }
        finally
        {
            gate.Release();
        }
    }

    /// <inheritdoc />
    public Task<LedgerEntry> AppendAsync<TPayload>(
        string streamId,
        string eventType,
        TPayload payload,
        string actorId,
        string? contextSnapshotHash = null,
        string? authoritySignature = null,
        CancellationToken ct = default)
    {
        var payloadJson = JsonSerializer.Serialize(payload, _options.JsonSerializerOptions);
        return AppendAsync(new LedgerAppendRequest(
            StreamId: streamId,
            EventType: eventType,
            PayloadJson: payloadJson,
            ActorId: actorId,
            ContextSnapshotHash: contextSnapshotHash,
            AuthoritySignature: authoritySignature), ct);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<LedgerEntry>> GetStreamAsync(
        string streamId,
        long fromSequenceNumber = 1,
        int? maxCount = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(streamId))
            throw new ArgumentException("StreamId must be non-empty.", nameof(streamId));

        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        return await _store.ReadStreamAsync(streamId, fromSequenceNumber, maxCount, ct).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<LedgerEntry?> GetLatestAsync(string streamId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(streamId))
            throw new ArgumentException("StreamId must be non-empty.", nameof(streamId));

        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        return await _store.GetLatestEntryAsync(streamId, ct).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<string>> ListStreamsAsync(CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        return await _store.ListStreamsAsync(ct).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task<LedgerVerificationResult> VerifyStreamAsync(string streamId, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(streamId))
            throw new ArgumentException("StreamId must be non-empty.", nameof(streamId));

        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        var entries = await _store.ReadStreamAsync(streamId, fromSequenceNumber: 1, maxCount: null, ct).ConfigureAwait(false);

        var issues = new List<LedgerVerificationIssue>();
        var expectedSequence = 1L;
        var expectedPreviousHash = LedgerConstants.GenesisHash;
        var latestHash = LedgerConstants.GenesisHash;

        foreach (var entry in entries)
        {
            if (entry.SequenceNumber != expectedSequence)
            {
                issues.Add(new LedgerVerificationIssue(
                    streamId,
                    entry.SequenceNumber,
                    entry.EntryId,
                    LedgerVerificationIssueKind.SequenceGap,
                    $"Expected sequence {expectedSequence} but found {entry.SequenceNumber}."));
            }

            if (!string.Equals(entry.PreviousEntryHash, expectedPreviousHash, StringComparison.Ordinal))
            {
                issues.Add(new LedgerVerificationIssue(
                    streamId,
                    entry.SequenceNumber,
                    entry.EntryId,
                    LedgerVerificationIssueKind.BrokenPreviousHash,
                    $"PreviousEntryHash mismatch at sequence {entry.SequenceNumber}."));
            }

            var recomputed = _hashProvider.ComputeHash(entry);
            if (!string.Equals(recomputed, entry.EntryHash, StringComparison.Ordinal))
            {
                issues.Add(new LedgerVerificationIssue(
                    streamId,
                    entry.SequenceNumber,
                    entry.EntryId,
                    LedgerVerificationIssueKind.InvalidEntryHash,
                    $"Payload or metadata tampering detected at sequence {entry.SequenceNumber}: stored hash does not match recomputed SHA-256."));
            }

            expectedSequence = entry.SequenceNumber + 1;
            expectedPreviousHash = entry.EntryHash;
            latestHash = entry.EntryHash;
        }

        return new LedgerVerificationResult(
            IsValid: issues.Count == 0,
            StreamId: streamId,
            EntriesVerified: entries.Count,
            LatestHash: latestHash,
            Issues: issues);
    }

    /// <inheritdoc />
    public async Task<IReadOnlyList<LedgerVerificationResult>> VerifyAllAsync(CancellationToken ct = default)
    {
        await EnsureInitializedAsync(ct).ConfigureAwait(false);
        var streams = await _store.ListStreamsAsync(ct).ConfigureAwait(false);
        var results = new List<LedgerVerificationResult>(streams.Count);
        foreach (var streamId in streams)
        {
            results.Add(await VerifyStreamAsync(streamId, ct).ConfigureAwait(false));
        }

        return results;
    }
}
