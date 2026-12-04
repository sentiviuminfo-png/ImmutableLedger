namespace ImmutableLedger;

/// <summary>
/// Well-known constants used across ImmutableLedger streams and verification.
/// </summary>
public static class LedgerConstants
{
    /// <summary>
    /// Canonical genesis hash preceding sequence number 1 of every ledger stream.
    /// </summary>
    public const string GenesisHash = "GENESIS_BLOCK_0000000000000000000000000000000000000000000000000000000000000000";
}

/// <summary>
/// An immutable, cryptographically chained record stored in a ledger stream.
/// </summary>
/// <param name="EntryId">Unique identifier of the ledger entry.</param>
/// <param name="StreamId">Logical partition / stream identifier.</param>
/// <param name="SequenceNumber">1-based monotonically increasing sequence number within the stream.</param>
/// <param name="TimestampUtc">UTC timestamp recorded with 100-nanosecond tick precision.</param>
/// <param name="EventType">Domain event type name.</param>
/// <param name="PayloadJson">Canonical JSON payload string.</param>
/// <param name="ContextSnapshotHash">Optional hash of the external context, document, or state snapshot.</param>
/// <param name="ActorId">Identifier of the user, service, organization, or agent that created the entry.</param>
/// <param name="AuthoritySignature">Optional authorization metadata, role, certificate, or cryptographic signature.</param>
/// <param name="PreviousEntryHash">Hash of the preceding entry in the stream, or <see cref="LedgerConstants.GenesisHash"/> for sequence 1.</param>
/// <param name="EntryHash">Cryptographic digest computed over all entry fields and <paramref name="PreviousEntryHash"/>.</param>
public sealed record LedgerEntry(
    Guid EntryId,
    string StreamId,
    long SequenceNumber,
    DateTime TimestampUtc,
    string EventType,
    string PayloadJson,
    string? ContextSnapshotHash,
    string ActorId,
    string? AuthoritySignature,
    string PreviousEntryHash,
    string EntryHash
);

/// <summary>
/// Input parameters for appending a new entry to an immutable ledger stream.
/// </summary>
/// <param name="StreamId">Logical partition / stream identifier.</param>
/// <param name="EventType">Domain event type name.</param>
/// <param name="PayloadJson">Canonical JSON payload string.</param>
/// <param name="ActorId">Identifier of the user, service, organization, or agent performing the action.</param>
/// <param name="ContextSnapshotHash">Optional digest of supporting context, input state, or external artifacts.</param>
/// <param name="AuthoritySignature">Optional authorization metadata, role, certificate, or cryptographic signature.</param>
/// <param name="EntryId">Optional explicit entry identifier; a new <see cref="Guid"/> is generated when omitted.</param>
/// <param name="TimestampUtc">Optional explicit UTC timestamp; <see cref="DateTime.UtcNow"/> is used when omitted.</param>
public sealed record LedgerAppendRequest(
    string StreamId,
    string EventType,
    string PayloadJson,
    string ActorId,
    string? ContextSnapshotHash = null,
    string? AuthoritySignature = null,
    Guid? EntryId = null,
    DateTime? TimestampUtc = null
);

/// <summary>
/// Classifies an integrity violation detected while verifying a ledger stream.
/// </summary>
public enum LedgerVerificationIssueKind
{
    /// <summary>
    /// One or more sequence numbers are missing, duplicated, or out of order.
    /// </summary>
    SequenceGap,

    /// <summary>
    /// An entry's <see cref="LedgerEntry.PreviousEntryHash"/> does not match the preceding entry's <see cref="LedgerEntry.EntryHash"/> (or <see cref="LedgerConstants.GenesisHash"/> for sequence 1).
    /// </summary>
    BrokenPreviousHash,

    /// <summary>
    /// Recomputing the entry's hash does not match the stored <see cref="LedgerEntry.EntryHash"/>, indicating payload or metadata tampering.
    /// </summary>
    InvalidEntryHash
}

/// <summary>
/// Describes a specific integrity violation detected during ledger verification.
/// </summary>
/// <param name="StreamId">Logical stream identifier where the issue occurred.</param>
/// <param name="SequenceNumber">Sequence number of the offending entry.</param>
/// <param name="EntryId">Unique identifier of the offending entry.</param>
/// <param name="Kind">Classification of the integrity violation.</param>
/// <param name="Message">Human-readable diagnostic description of the violation.</param>
public sealed record LedgerVerificationIssue(
    string StreamId,
    long SequenceNumber,
    Guid EntryId,
    LedgerVerificationIssueKind Kind,
    string Message
);

/// <summary>
/// Result of verifying a single stream or an entire immutable ledger.
/// </summary>
/// <param name="IsValid"><see langword="true"/> if no integrity issues were detected; otherwise <see langword="false"/>.</param>
/// <param name="StreamId">Logical stream identifier that was verified.</param>
/// <param name="EntriesVerified">Total number of entries checked in the stream.</param>
/// <param name="LatestHash">The hash of the last entry in the stream, or <see cref="LedgerConstants.GenesisHash"/> if the stream is empty.</param>
/// <param name="Issues">List of detected integrity violations (empty when <paramref name="IsValid"/> is <see langword="true"/>).</param>
public sealed record LedgerVerificationResult(
    bool IsValid,
    string StreamId,
    long EntriesVerified,
    string LatestHash,
    IReadOnlyList<LedgerVerificationIssue> Issues
);

/// <summary>
/// Thrown when an optimistic concurrency conflict occurs while appending to a stream.
/// </summary>
public sealed class LedgerConcurrencyException : Exception
{
    /// <summary>
    /// Gets the stream identifier where the concurrency conflict occurred.
    /// </summary>
    public string StreamId { get; }

    /// <summary>
    /// Gets the conflicting sequence number (or <c>-1</c> if retry exhaustion occurred).
    /// </summary>
    public long ConflictingSequenceNumber { get; }

    /// <summary>
    /// Initializes a new instance of <see cref="LedgerConcurrencyException"/>.
    /// </summary>
    /// <param name="streamId">Stream identifier where the conflict occurred.</param>
    /// <param name="conflictingSequenceNumber">Conflicting sequence number.</param>
    /// <param name="message">Optional custom error message.</param>
    /// <param name="innerException">Optional underlying storage exception.</param>
    public LedgerConcurrencyException(string streamId, long conflictingSequenceNumber, string? message = null, Exception? innerException = null)
        : base(message ?? $"Concurrency conflict appending sequence {conflictingSequenceNumber} to stream '{streamId}'.", innerException)
    {
        StreamId = streamId;
        ConflictingSequenceNumber = conflictingSequenceNumber;
    }
}

/// <summary>
/// Thrown when an operation attempts to violate ledger immutability.
/// </summary>
public sealed class LedgerImmutabilityException : Exception
{
    /// <summary>
    /// Initializes a new instance of <see cref="LedgerImmutabilityException"/>.
    /// </summary>
    /// <param name="message">Description of the immutability violation.</param>
    /// <param name="innerException">Optional underlying storage exception.</param>
    public LedgerImmutabilityException(string message, Exception? innerException = null)
        : base(message, innerException)
    {
    }
}
