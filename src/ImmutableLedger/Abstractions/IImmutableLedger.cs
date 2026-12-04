namespace ImmutableLedger;

/// <summary>
/// Computes cryptographic digests for <see cref="LedgerEntry"/> records.
/// </summary>
public interface ILedgerHashProvider
{
    /// <summary>
    /// Computes the cryptographic hash for a ledger entry from its canonical fields.
    /// </summary>
    /// <param name="entryId">Unique identifier of the ledger entry.</param>
    /// <param name="streamId">Logical partition / stream identifier.</param>
    /// <param name="sequenceNumber">1-based monotonically increasing sequence number within the stream.</param>
    /// <param name="timestampUtc">Entry timestamp (normalized to UTC).</param>
    /// <param name="eventType">Domain event type name.</param>
    /// <param name="payloadJson">Canonical JSON payload string.</param>
    /// <param name="contextSnapshotHash">Optional hash of the external context, document, or state snapshot.</param>
    /// <param name="actorId">Identifier of the user, service, organization, or agent that created the entry.</param>
    /// <param name="authoritySignature">Optional authorization metadata, role, certificate, or cryptographic signature.</param>
    /// <param name="previousEntryHash">Hash of the preceding entry in the stream, or <see cref="LedgerConstants.GenesisHash"/> for sequence 1.</param>
    /// <returns>A lowercase hexadecimal cryptographic hash string.</returns>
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

    /// <summary>
    /// Computes the cryptographic hash for an existing <see cref="LedgerEntry"/>.
    /// </summary>
    /// <param name="entry">The ledger entry whose hash should be computed.</param>
    /// <returns>A lowercase hexadecimal cryptographic hash string.</returns>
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

/// <summary>
/// Pluggable persistence backend for storing and reading append-only ledger streams.
/// </summary>
public interface IImmutableLedgerStore
{
    /// <summary>
    /// Gets the human-readable name of the storage provider (e.g., <c>SQLite</c>, <c>PostgreSQL</c>, <c>SqlServerLedger</c>).
    /// </summary>
    string ProviderName { get; }

    /// <summary>
    /// Ensures the underlying storage schema, file, or collection is initialized and ready for append operations.
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    Task EnsureInitializedAsync(CancellationToken ct = default);

    /// <summary>
    /// Appends a fully hashed <see cref="LedgerEntry"/> to the backing store.
    /// Implementations must enforce uniqueness on <c>(StreamId, SequenceNumber)</c> and throw
    /// <see cref="LedgerConcurrencyException"/> on conflict.
    /// </summary>
    /// <param name="entry">The immutable entry to persist.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="LedgerConcurrencyException">Thrown when another writer already appended the same sequence number.</exception>
    Task AppendAsync(LedgerEntry entry, CancellationToken ct = default);

    /// <summary>
    /// Returns the most recent (highest sequence number) entry for the specified stream, or <see langword="null"/> if the stream does not exist.
    /// </summary>
    /// <param name="streamId">Logical stream identifier.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The latest <see cref="LedgerEntry"/>, or <see langword="null"/>.</returns>
    Task<LedgerEntry?> GetLatestEntryAsync(string streamId, CancellationToken ct = default);

    /// <summary>
    /// Reads entries from a stream ordered by ascending <see cref="LedgerEntry.SequenceNumber"/>.
    /// </summary>
    /// <param name="streamId">Logical stream identifier.</param>
    /// <param name="fromSequenceNumber">Inclusive 1-based starting sequence number.</param>
    /// <param name="maxCount">Optional maximum number of entries to return.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>Ordered list of ledger entries.</returns>
    Task<IReadOnlyList<LedgerEntry>> ReadStreamAsync(string streamId, long fromSequenceNumber = 1, int? maxCount = null, CancellationToken ct = default);

    /// <summary>
    /// Returns the sorted list of distinct stream identifiers stored in the ledger.
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>Distinct stream identifiers.</returns>
    Task<IReadOnlyList<string>> ListStreamsAsync(CancellationToken ct = default);
}

/// <summary>
/// High-level client for appending cryptographically chained entries to an immutable ledger and verifying stream integrity.
/// </summary>
public interface IImmutableLedger
{
    /// <summary>
    /// Gets the name of the underlying storage provider.
    /// </summary>
    string ProviderName { get; }

    /// <summary>
    /// Ensures the underlying storage backend is initialized. Safe to call multiple times.
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    Task EnsureInitializedAsync(CancellationToken ct = default);

    /// <summary>
    /// Appends a raw JSON entry to a ledger stream, automatically chaining it to the stream's latest hash
    /// and retrying on optimistic concurrency conflicts.
    /// </summary>
    /// <param name="request">Parameters describing the entry to append.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The persisted, cryptographically hashed <see cref="LedgerEntry"/>.</returns>
    Task<LedgerEntry> AppendAsync(LedgerAppendRequest request, CancellationToken ct = default);

    /// <summary>
    /// Serializes <paramref name="payload"/> to JSON and appends it to the specified ledger stream.
    /// </summary>
    /// <typeparam name="TPayload">Type of the domain payload object to serialize.</typeparam>
    /// <param name="streamId">Logical partition / stream identifier.</param>
    /// <param name="eventType">Domain event type name.</param>
    /// <param name="payload">Domain payload object to serialize as JSON.</param>
    /// <param name="actorId">Identifier of the user, service, organization, or agent performing the action.</param>
    /// <param name="contextSnapshotHash">Optional digest of supporting context, input state, or external artifacts.</param>
    /// <param name="authoritySignature">Optional authorization metadata, role, certificate, or cryptographic signature.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The persisted, cryptographically hashed <see cref="LedgerEntry"/>.</returns>
    Task<LedgerEntry> AppendAsync<TPayload>(
        string streamId,
        string eventType,
        TPayload payload,
        string actorId,
        string? contextSnapshotHash = null,
        string? authoritySignature = null,
        CancellationToken ct = default);

    /// <summary>
    /// Reads entries from a stream ordered by ascending sequence number.
    /// </summary>
    /// <param name="streamId">Logical stream identifier.</param>
    /// <param name="fromSequenceNumber">Inclusive 1-based starting sequence number.</param>
    /// <param name="maxCount">Optional maximum number of entries to return.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>Ordered list of ledger entries.</returns>
    Task<IReadOnlyList<LedgerEntry>> GetStreamAsync(string streamId, long fromSequenceNumber = 1, int? maxCount = null, CancellationToken ct = default);

    /// <summary>
    /// Gets the latest entry in the specified stream, or <see langword="null"/> if the stream is empty.
    /// </summary>
    /// <param name="streamId">Logical stream identifier.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The latest <see cref="LedgerEntry"/>, or <see langword="null"/>.</returns>
    Task<LedgerEntry?> GetLatestAsync(string streamId, CancellationToken ct = default);

    /// <summary>
    /// Lists all distinct stream identifiers currently present in the ledger.
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>Distinct stream identifiers.</returns>
    Task<IReadOnlyList<string>> ListStreamsAsync(CancellationToken ct = default);

    /// <summary>
    /// Walks an entire stream from sequence 1 to its head and verifies sequence continuity,
    /// previous-hash linkage, and recomputed entry hashes.
    /// </summary>
    /// <param name="streamId">Logical stream identifier to verify.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A <see cref="LedgerVerificationResult"/> detailing validity and any detected integrity issues.</returns>
    Task<LedgerVerificationResult> VerifyStreamAsync(string streamId, CancellationToken ct = default);

    /// <summary>
    /// Verifies every stream in the ledger.
    /// </summary>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>Verification results for all streams in the ledger.</returns>
    Task<IReadOnlyList<LedgerVerificationResult>> VerifyAllAsync(CancellationToken ct = default);
}
