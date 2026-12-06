namespace ImmutableLedger;

/// <summary>
/// Represents the outcome of evaluating an <see cref="ILedgerAppendGuard"/> against a <see cref="LedgerAppendRequest"/>.
/// </summary>
/// <param name="IsAllowed"><see langword="true"/> if the request passed validation and may proceed; otherwise <see langword="false"/>.</param>
/// <param name="Reason">Human-readable explanation when <paramref name="IsAllowed"/> is <see langword="false"/>.</param>
/// <param name="Code">Optional machine-readable rejection code (for example, <c>INVALID_SIGNATURE</c> or <c>POLICY_DENIED</c>).</param>
/// <param name="GuardName">Optional name of the guard that produced this decision.</param>
public sealed record LedgerGuardDecision(
    bool IsAllowed,
    string? Reason = null,
    string? Code = null,
    string? GuardName = null)
{
    /// <summary>
    /// Creates an allow decision permitting the append operation to continue.
    /// </summary>
    /// <param name="guardName">Optional name of the guard that allowed the request.</param>
    /// <returns>An allowed <see cref="LedgerGuardDecision"/>.</returns>
    public static LedgerGuardDecision Allow(string? guardName = null) =>
        new(IsAllowed: true, Reason: null, Code: null, GuardName: guardName);

    /// <summary>
    /// Creates a fail-closed deny decision rejecting the append operation before hashing or persistence.
    /// </summary>
    /// <param name="reason">Human-readable explanation of why the request was rejected.</param>
    /// <param name="code">Optional machine-readable rejection code.</param>
    /// <param name="guardName">Optional name of the guard that rejected the request.</param>
    /// <returns>A denied <see cref="LedgerGuardDecision"/>.</returns>
    public static LedgerGuardDecision Deny(string reason, string? code = null, string? guardName = null)
    {
        if (string.IsNullOrWhiteSpace(reason))
            throw new ArgumentException("Rejection reason must be non-empty.", nameof(reason));

        return new LedgerGuardDecision(IsAllowed: false, Reason: reason, Code: code, GuardName: guardName);
    }
}

/// <summary>
/// Pre-append verification gate invoked by <see cref="ImmutableLedgerClient.AppendAsync(LedgerAppendRequest, CancellationToken)"/>
/// before hashing or persisting a ledger entry. Implementations should fail closed on invalid, unsigned, or policy-violating requests.
/// </summary>
public interface ILedgerAppendGuard
{
    /// <summary>
    /// Gets the diagnostic name of this append guard.
    /// </summary>
    string Name { get; }

    /// <summary>
    /// Evaluates whether the specified <paramref name="request"/> is permitted to be appended to the ledger.
    /// </summary>
    /// <param name="request">The candidate append request.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A <see cref="LedgerGuardDecision"/> indicating whether the append may proceed.</returns>
    Task<LedgerGuardDecision> EvaluateAsync(LedgerAppendRequest request, CancellationToken ct = default);
}

/// <summary>
/// Thrown when an <see cref="ILedgerAppendGuard"/> rejects a <see cref="LedgerAppendRequest"/> before persistence.
/// </summary>
public sealed class LedgerAppendRejectedException : Exception
{
    /// <summary>
    /// Gets the stream identifier targeted by the rejected request.
    /// </summary>
    public string StreamId { get; }

    /// <summary>
    /// Gets the name of the guard that rejected the request.
    /// </summary>
    public string GuardName { get; }

    /// <summary>
    /// Gets the human-readable reason for rejection.
    /// </summary>
    public string Reason { get; }

    /// <summary>
    /// Gets the optional machine-readable rejection code.
    /// </summary>
    public string? Code { get; }

    /// <summary>
    /// Initializes a new instance of <see cref="LedgerAppendRejectedException"/>.
    /// </summary>
    /// <param name="streamId">Logical stream identifier targeted by the request.</param>
    /// <param name="guardName">Name of the guard that rejected the request.</param>
    /// <param name="reason">Human-readable rejection reason.</param>
    /// <param name="code">Optional machine-readable rejection code.</param>
    /// <param name="innerException">Optional underlying exception when a guard failed closed due to an error.</param>
    public LedgerAppendRejectedException(
        string streamId,
        string guardName,
        string reason,
        string? code = null,
        Exception? innerException = null)
        : base($"Append to stream '{streamId}' rejected by guard '{guardName}': {reason}", innerException)
    {
        StreamId = streamId;
        GuardName = guardName;
        Reason = reason;
        Code = code;
    }
}
