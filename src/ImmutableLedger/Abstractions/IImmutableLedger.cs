namespace ImmutableLedger;

public interface ILedgerHashProvider
{
    string ComputeHash(
        Guid entryId,
        string streamId,
        long sequenceNumber,
        DateTime timestampUtc,
        string eventType,
        string payloadJson,
        string? contextSnapshotHash,
        string actorId,
        string? authoritySignature,
        string previousEntryHash);

    string ComputeHash(LedgerEntry entry) => ComputeHash(
        entry.EntryId,
        entry.StreamId,
        entry.SequenceNumber,
        entry.TimestampUtc,
        entry.EventType,
        entry.PayloadJson,
        entry.ContextSnapshotHash,
        entry.ActorId,
        entry.AuthoritySignature,
        entry.PreviousEntryHash);
}

public interface IImmutableLedgerStore
{
    string ProviderName { get; }
    Task EnsureInitializedAsync(CancellationToken ct = default);
    Task AppendAsync(LedgerEntry entry, CancellationToken ct = default);
    Task<LedgerEntry?> GetLatestEntryAsync(string streamId, CancellationToken ct = default);
    Task<IReadOnlyList<LedgerEntry>> ReadStreamAsync(string streamId, long fromSequenceNumber = 1, int? maxCount = null, CancellationToken ct = default);
    Task<IReadOnlyList<string>> ListStreamsAsync(CancellationToken ct = default);
}

public interface IImmutableLedger
{
    string ProviderName { get; }
    Task EnsureInitializedAsync(CancellationToken ct = default);
    Task<LedgerEntry> AppendAsync(LedgerAppendRequest request, CancellationToken ct = default);
    Task<LedgerEntry> AppendAsync<TPayload>(
        string streamId,
        string eventType,
        TPayload payload,
        string actorId,
        string? contextSnapshotHash = null,
        string? authoritySignature = null,
        CancellationToken ct = default);
    Task<IReadOnlyList<LedgerEntry>> GetStreamAsync(string streamId, long fromSequenceNumber = 1, int? maxCount = null, CancellationToken ct = default);
    Task<LedgerEntry?> GetLatestAsync(string streamId, CancellationToken ct = default);
    Task<IReadOnlyList<string>> ListStreamsAsync(CancellationToken ct = default);
    Task<LedgerVerificationResult> VerifyStreamAsync(string streamId, CancellationToken ct = default);
    Task<IReadOnlyList<LedgerVerificationResult>> VerifyAllAsync(CancellationToken ct = default);
}
