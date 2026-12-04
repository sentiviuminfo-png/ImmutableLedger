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
    SequenceGap,
    BrokenPreviousHash,
    InvalidEntryHash
}

/// <summary>
/// Describes a specific integrity violation detected during ledger verification.
/// </summary>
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
    public string StreamId { get; }
    public long ConflictingSequenceNumber { get; }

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
    public LedgerImmutabilityException(string message, Exception? innerException = null)
        : base(message, innerException)
    {
    }
}
