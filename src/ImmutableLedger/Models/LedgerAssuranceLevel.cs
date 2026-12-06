using System.Text.Json;

namespace ImmutableLedger;

/// <summary>
/// Canonical assurance level identifiers and well-known lifecycle event types for Verification-First ledgers.
/// </summary>
public static class LedgerAssuranceLevel
{
    /// <summary>
    /// Level 1 (Self-Asserted): Claim reported directly by a caller without out-of-band cryptographic or policy verification.
    /// </summary>
    public const string L1 = "L1";

    /// <summary>
    /// Level 2 (Gateway / Policy-Verified): Fact verified by a trusted gateway or pre-append policy guard and signed outside caller control.
    /// </summary>
    public const string L2 = "L2";

    /// <summary>
    /// Level 3 (Authority / Quorum-Signed): Fact attested by an authoritative issuer or M-of-N cryptographic quorum.
    /// </summary>
    public const string L3 = "L3";

    /// <summary>
    /// Canonical JSON metadata property name for recording an entry's assurance level.
    /// </summary>
    public const string MetadataKey = "assuranceLevel";

    /// <summary>
    /// Canonical <see cref="LedgerEntry.EventType"/> for revoking a previously recorded fact without erasing history.
    /// </summary>
    public const string FactRevokedEventType = "FactRevoked";

    /// <summary>
    /// Canonical <see cref="LedgerEntry.EventType"/> for superseding a previously recorded fact with a replacement entry.
    /// </summary>
    public const string FactSupersededEventType = "FactSuperseded";

    /// <summary>
    /// Returns <see langword="true"/> if <paramref name="level"/> is one of the canonical values (<see cref="L1"/>, <see cref="L2"/>, or <see cref="L3"/>).
    /// </summary>
    /// <param name="level">Assurance level string to validate.</param>
    /// <returns><see langword="true"/> if valid; otherwise <see langword="false"/>.</returns>
    public static bool IsValid(string? level) => TryGetRank(level, out _);

    /// <summary>
    /// Attempts to map a canonical assurance level string to its numeric rank (<c>1</c>, <c>2</c>, or <c>3</c>).
    /// </summary>
    /// <param name="level">Assurance level string.</param>
    /// <param name="rank">Numeric rank (<c>1</c> for <see cref="L1"/>, <c>2</c> for <see cref="L2"/>, <c>3</c> for <see cref="L3"/>).</param>
    /// <returns><see langword="true"/> if <paramref name="level"/> is a recognized canonical level; otherwise <see langword="false"/>.</returns>
    public static bool TryGetRank(string? level, out int rank)
    {
        if (string.Equals(level, L1, StringComparison.Ordinal))
        {
            rank = 1;
            return true;
        }

        if (string.Equals(level, L2, StringComparison.Ordinal))
        {
            rank = 2;
            return true;
        }

        if (string.Equals(level, L3, StringComparison.Ordinal))
        {
            rank = 3;
            return true;
        }

        rank = 0;
        return false;
    }

    /// <summary>
    /// Returns <see langword="true"/> if <paramref name="actualLevel"/> meets or exceeds <paramref name="minimumLevel"/>.
    /// Fails closed (returns <see langword="false"/>) if either level is unrecognized.
    /// </summary>
    /// <param name="actualLevel">The level asserted or verified on the entry.</param>
    /// <param name="minimumLevel">The minimum required level.</param>
    /// <returns><see langword="true"/> if both levels are valid and <paramref name="actualLevel"/> is at least <paramref name="minimumLevel"/>.</returns>
    public static bool MeetsMinimum(string? actualLevel, string? minimumLevel) =>
        TryGetRank(actualLevel, out var actualRank)
        && TryGetRank(minimumLevel, out var minRank)
        && actualRank >= minRank;
}

/// <summary>
/// Structured payload for a <see cref="LedgerAssuranceLevel.FactRevokedEventType"/> entry that revokes an earlier fact without mutating or deleting it.
/// </summary>
/// <param name="TargetEntryId">Unique identifier of the revoked <see cref="LedgerEntry"/>.</param>
/// <param name="TargetSequenceNumber">Sequence number of the revoked entry in the same stream.</param>
/// <param name="TargetEntryHash">Cryptographic hash of the revoked entry.</param>
/// <param name="Reason">Human-readable justification for revoking the fact.</param>
/// <param name="AssuranceLevel">Optional canonical assurance level (<c>L1</c>, <c>L2</c>, or <c>L3</c>) of the revocation.</param>
/// <param name="ReferenceId">Optional external ticket, case, or incident reference identifier.</param>
public sealed record FactRevokedPayload(
    Guid TargetEntryId,
    long TargetSequenceNumber,
    string TargetEntryHash,
    string Reason,
    string? AssuranceLevel = null,
    string? ReferenceId = null);

/// <summary>
/// Structured payload for a <see cref="LedgerAssuranceLevel.FactSupersededEventType"/> entry that links an earlier fact to its replacement without erasure.
/// </summary>
/// <param name="TargetEntryId">Unique identifier of the superseded <see cref="LedgerEntry"/>.</param>
/// <param name="TargetSequenceNumber">Sequence number of the superseded entry.</param>
/// <param name="TargetEntryHash">Cryptographic hash of the superseded entry.</param>
/// <param name="ReplacementEntryId">Unique identifier of the replacement <see cref="LedgerEntry"/>.</param>
/// <param name="ReplacementSequenceNumber">Sequence number of the replacement entry.</param>
/// <param name="ReplacementEntryHash">Cryptographic hash of the replacement entry.</param>
/// <param name="Reason">Human-readable justification for superseding the fact.</param>
/// <param name="AssuranceLevel">Optional canonical assurance level (<c>L1</c>, <c>L2</c>, or <c>L3</c>) of the superseding event.</param>
public sealed record FactSupersededPayload(
    Guid TargetEntryId,
    long TargetSequenceNumber,
    string TargetEntryHash,
    Guid ReplacementEntryId,
    long ReplacementSequenceNumber,
    string ReplacementEntryHash,
    string Reason,
    string? AssuranceLevel = null);

/// <summary>
/// Resolved revocation and superseding lineage for a ledger stream.
/// </summary>
public sealed class LedgerStreamFactState
{
    private readonly Dictionary<Guid, LedgerEntry> _entriesById;
    private readonly Dictionary<Guid, FactRevokedPayload> _revocations;
    private readonly Dictionary<Guid, FactSupersededPayload> _supersessions;

    internal LedgerStreamFactState(
        IReadOnlyList<LedgerEntry> allEntries,
        Dictionary<Guid, LedgerEntry> entriesById,
        Dictionary<Guid, FactRevokedPayload> revocations,
        Dictionary<Guid, FactSupersededPayload> supersessions)
    {
        AllEntries = allEntries;
        _entriesById = entriesById;
        _revocations = revocations;
        _supersessions = supersessions;

        ActiveFactEntries = allEntries
            .Where(e => !IsLifecycleControlEvent(e)
                && !_revocations.ContainsKey(e.EntryId)
                && !_supersessions.ContainsKey(e.EntryId))
            .ToList();
    }

    /// <summary>
    /// Gets all entries in sequence order, including lifecycle control events.
    /// </summary>
    public IReadOnlyList<LedgerEntry> AllEntries { get; }

    /// <summary>
    /// Gets domain fact entries that have neither been revoked nor superseded.
    /// </summary>
    public IReadOnlyList<LedgerEntry> ActiveFactEntries { get; }

    /// <summary>
    /// Gets the map of revoked target <see cref="LedgerEntry.EntryId"/> values to their revocation payloads.
    /// </summary>
    public IReadOnlyDictionary<Guid, FactRevokedPayload> Revocations => _revocations;

    /// <summary>
    /// Gets the map of superseded target <see cref="LedgerEntry.EntryId"/> values to their supersession payloads.
    /// </summary>
    public IReadOnlyDictionary<Guid, FactSupersededPayload> Supersessions => _supersessions;

    /// <summary>
    /// Returns <see langword="true"/> if the specified entry has been revoked.
    /// </summary>
    /// <param name="entryId">Entry identifier to check.</param>
    /// <returns><see langword="true"/> if revoked; otherwise <see langword="false"/>.</returns>
    public bool IsRevoked(Guid entryId) => _revocations.ContainsKey(entryId);

    /// <summary>
    /// Returns <see langword="true"/> if the specified entry has been superseded by another entry.
    /// </summary>
    /// <param name="entryId">Entry identifier to check.</param>
    /// <returns><see langword="true"/> if superseded; otherwise <see langword="false"/>.</returns>
    public bool IsSuperseded(Guid entryId) => _supersessions.ContainsKey(entryId);

    /// <summary>
    /// Returns <see langword="true"/> if the specified entry exists in the stream, is not a lifecycle control event,
    /// and is neither revoked nor superseded.
    /// </summary>
    /// <param name="entryId">Entry identifier to check.</param>
    /// <returns><see langword="true"/> if active; otherwise <see langword="false"/>.</returns>
    public bool IsActive(Guid entryId) =>
        _entriesById.TryGetValue(entryId, out var entry)
        && !IsLifecycleControlEvent(entry)
        && !_revocations.ContainsKey(entryId)
        && !_supersessions.ContainsKey(entryId);

    /// <summary>
    /// Follows any chain of <see cref="LedgerAssuranceLevel.FactSupersededEventType"/> links from <paramref name="entryId"/>
    /// to return the latest effective <see cref="LedgerEntry"/>, or <see langword="null"/> if the entry does not exist
    /// or the terminal entry in the chain was revoked.
    /// </summary>
    /// <param name="entryId">Starting entry identifier.</param>
    /// <returns>The latest non-revoked effective <see cref="LedgerEntry"/>, or <see langword="null"/>.</returns>
    public LedgerEntry? ResolveLatestEffectiveEntry(Guid entryId)
    {
        if (!_entriesById.TryGetValue(entryId, out var current))
        {
            return null;
        }

        var visited = new HashSet<Guid> { current.EntryId };
        while (_supersessions.TryGetValue(current.EntryId, out var sup))
        {
            if (!visited.Add(sup.ReplacementEntryId))
            {
                // Defensive cycle break
                break;
            }

            if (!_entriesById.TryGetValue(sup.ReplacementEntryId, out var next))
            {
                return null;
            }

            current = next;
        }

        return _revocations.ContainsKey(current.EntryId) ? null : current;
    }

    private static bool IsLifecycleControlEvent(LedgerEntry entry) =>
        string.Equals(entry.EventType, LedgerAssuranceLevel.FactRevokedEventType, StringComparison.Ordinal)
        || string.Equals(entry.EventType, LedgerAssuranceLevel.FactSupersededEventType, StringComparison.Ordinal);
}

/// <summary>
/// Helpers for creating append-only <see cref="LedgerAssuranceLevel.FactRevokedEventType"/> and
/// <see cref="LedgerAssuranceLevel.FactSupersededEventType"/> requests and traversing revocation/supersession lineage.
/// </summary>
public static class LedgerFactLifecycle
{
    private static readonly JsonSerializerOptions DefaultSerializerOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false
    };

    /// <summary>
    /// Builds a <see cref="LedgerAppendRequest"/> that revokes <paramref name="targetEntry"/> without erasing it.
    /// </summary>
    /// <param name="targetEntry">The previously persisted entry to revoke.</param>
    /// <param name="actorId">Identifier of the actor performing the revocation.</param>
    /// <param name="reason">Human-readable justification for revoking the fact.</param>
    /// <param name="contextSnapshotHash">Optional supporting context digest.</param>
    /// <param name="authoritySignature">Optional authority/cryptographic signature.</param>
    /// <param name="assuranceLevel">Optional canonical assurance level (<c>L1</c>, <c>L2</c>, or <c>L3</c>).</param>
    /// <param name="referenceId">Optional external incident or audit reference identifier.</param>
    /// <param name="serializerOptions">Optional JSON serializer options.</param>
    /// <returns>A ready-to-append <see cref="LedgerAppendRequest"/>.</returns>
    public static LedgerAppendRequest CreateRevocationRequest(
        LedgerEntry targetEntry,
        string actorId,
        string reason,
        string? contextSnapshotHash = null,
        string? authoritySignature = null,
        string? assuranceLevel = null,
        string? referenceId = null,
        JsonSerializerOptions? serializerOptions = null)
    {
        ArgumentNullException.ThrowIfNull(targetEntry);
        if (string.IsNullOrWhiteSpace(actorId))
            throw new ArgumentException("ActorId must be non-empty.", nameof(actorId));
        if (string.IsNullOrWhiteSpace(reason))
            throw new ArgumentException("Revocation reason must be non-empty.", nameof(reason));
        if (assuranceLevel is not null && !LedgerAssuranceLevel.IsValid(assuranceLevel))
            throw new ArgumentException($"Invalid assurance level '{assuranceLevel}'. Expected L1, L2, or L3.", nameof(assuranceLevel));

        var payload = new FactRevokedPayload(
            TargetEntryId: targetEntry.EntryId,
            TargetSequenceNumber: targetEntry.SequenceNumber,
            TargetEntryHash: targetEntry.EntryHash,
            Reason: reason,
            AssuranceLevel: assuranceLevel,
            ReferenceId: referenceId);

        var payloadJson = JsonSerializer.Serialize(payload, serializerOptions ?? DefaultSerializerOptions);
        return new LedgerAppendRequest(
            StreamId: targetEntry.StreamId,
            EventType: LedgerAssuranceLevel.FactRevokedEventType,
            PayloadJson: payloadJson,
            ActorId: actorId,
            ContextSnapshotHash: contextSnapshotHash,
            AuthoritySignature: authoritySignature);
    }

    /// <summary>
    /// Builds a <see cref="LedgerAppendRequest"/> that marks <paramref name="targetEntry"/> as superseded by <paramref name="replacementEntry"/>.
    /// </summary>
    /// <param name="targetEntry">The earlier entry being superseded.</param>
    /// <param name="replacementEntry">The newer entry replacing <paramref name="targetEntry"/> (must belong to the same stream).</param>
    /// <param name="actorId">Identifier of the actor recording the supersession.</param>
    /// <param name="reason">Human-readable justification for superseding the fact.</param>
    /// <param name="contextSnapshotHash">Optional supporting context digest.</param>
    /// <param name="authoritySignature">Optional authority/cryptographic signature.</param>
    /// <param name="assuranceLevel">Optional canonical assurance level (<c>L1</c>, <c>L2</c>, or <c>L3</c>).</param>
    /// <param name="serializerOptions">Optional JSON serializer options.</param>
    /// <returns>A ready-to-append <see cref="LedgerAppendRequest"/>.</returns>
    public static LedgerAppendRequest CreateSupersedingRequest(
        LedgerEntry targetEntry,
        LedgerEntry replacementEntry,
        string actorId,
        string reason,
        string? contextSnapshotHash = null,
        string? authoritySignature = null,
        string? assuranceLevel = null,
        JsonSerializerOptions? serializerOptions = null)
    {
        ArgumentNullException.ThrowIfNull(targetEntry);
        ArgumentNullException.ThrowIfNull(replacementEntry);
        if (!string.Equals(targetEntry.StreamId, replacementEntry.StreamId, StringComparison.Ordinal))
            throw new ArgumentException("TargetEntry and ReplacementEntry must belong to the same stream.", nameof(replacementEntry));
        if (targetEntry.EntryId == replacementEntry.EntryId)
            throw new ArgumentException("An entry cannot supersede itself.", nameof(replacementEntry));
        if (string.IsNullOrWhiteSpace(actorId))
            throw new ArgumentException("ActorId must be non-empty.", nameof(actorId));
        if (string.IsNullOrWhiteSpace(reason))
            throw new ArgumentException("Superseding reason must be non-empty.", nameof(reason));
        if (assuranceLevel is not null && !LedgerAssuranceLevel.IsValid(assuranceLevel))
            throw new ArgumentException($"Invalid assurance level '{assuranceLevel}'. Expected L1, L2, or L3.", nameof(assuranceLevel));

        var payload = new FactSupersededPayload(
            TargetEntryId: targetEntry.EntryId,
            TargetSequenceNumber: targetEntry.SequenceNumber,
            TargetEntryHash: targetEntry.EntryHash,
            ReplacementEntryId: replacementEntry.EntryId,
            ReplacementSequenceNumber: replacementEntry.SequenceNumber,
            ReplacementEntryHash: replacementEntry.EntryHash,
            Reason: reason,
            AssuranceLevel: assuranceLevel);

        var payloadJson = JsonSerializer.Serialize(payload, serializerOptions ?? DefaultSerializerOptions);
        return new LedgerAppendRequest(
            StreamId: targetEntry.StreamId,
            EventType: LedgerAssuranceLevel.FactSupersededEventType,
            PayloadJson: payloadJson,
            ActorId: actorId,
            ContextSnapshotHash: contextSnapshotHash,
            AuthoritySignature: authoritySignature);
    }

    /// <summary>
    /// Evaluates a stream's entries to resolve active facts, revocations, and superseding chains.
    /// Only revocations and supersessions whose target hash matches the referenced entry are applied.
    /// </summary>
    /// <param name="entries">Entries belonging to a stream.</param>
    /// <param name="serializerOptions">Optional JSON serializer options.</param>
    /// <returns>A <see cref="LedgerStreamFactState"/> summarizing active and corrected facts.</returns>
    public static LedgerStreamFactState ResolveStreamState(
        IEnumerable<LedgerEntry> entries,
        JsonSerializerOptions? serializerOptions = null)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var opts = serializerOptions ?? DefaultSerializerOptions;

        var ordered = entries.OrderBy(e => e.SequenceNumber).ToList();
        var entriesById = new Dictionary<Guid, LedgerEntry>(ordered.Count);
        var revocations = new Dictionary<Guid, FactRevokedPayload>();
        var supersessions = new Dictionary<Guid, FactSupersededPayload>();

        foreach (var entry in ordered)
        {
            entriesById[entry.EntryId] = entry;

            if (string.Equals(entry.EventType, LedgerAssuranceLevel.FactRevokedEventType, StringComparison.Ordinal))
            {
                var payload = JsonSerializer.Deserialize<FactRevokedPayload>(entry.PayloadJson, opts);
                if (payload is not null
                    && entriesById.TryGetValue(payload.TargetEntryId, out var target)
                    && string.Equals(target.EntryHash, payload.TargetEntryHash, StringComparison.Ordinal))
                {
                    revocations[payload.TargetEntryId] = payload;
                }
            }
            else if (string.Equals(entry.EventType, LedgerAssuranceLevel.FactSupersededEventType, StringComparison.Ordinal))
            {
                var payload = JsonSerializer.Deserialize<FactSupersededPayload>(entry.PayloadJson, opts);
                if (payload is not null
                    && entriesById.TryGetValue(payload.TargetEntryId, out var target)
                    && string.Equals(target.EntryHash, payload.TargetEntryHash, StringComparison.Ordinal)
                    && entriesById.TryGetValue(payload.ReplacementEntryId, out var replacement)
                    && string.Equals(replacement.EntryHash, payload.ReplacementEntryHash, StringComparison.Ordinal))
                {
                    supersessions[payload.TargetEntryId] = payload;
                }
            }
        }

        return new LedgerStreamFactState(ordered, entriesById, revocations, supersessions);
    }
}
