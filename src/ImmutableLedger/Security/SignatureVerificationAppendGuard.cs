namespace ImmutableLedger.Security;

/// <summary>
/// Fail-closed <see cref="ILedgerAppendGuard"/> that cryptographically verifies
/// <see cref="LedgerAppendRequest.AuthoritySignature"/> using one or more registered <see cref="ILedgerSignatureVerifier"/> instances.
/// </summary>
public sealed class SignatureVerificationAppendGuard : ILedgerAppendGuard
{
    private readonly Dictionary<string, ILedgerSignatureVerifier> _verifiers;

    /// <summary>
    /// Initializes a <see cref="SignatureVerificationAppendGuard"/> with one or more signature verifiers.
    /// </summary>
    /// <param name="verifiers">Registered signature verifiers indexed by <see cref="ILedgerSignatureVerifier.Algorithm"/>.</param>
    public SignatureVerificationAppendGuard(params ILedgerSignatureVerifier[] verifiers)
        : this((IEnumerable<ILedgerSignatureVerifier>)verifiers)
    {
    }

    /// <summary>
    /// Initializes a <see cref="SignatureVerificationAppendGuard"/> with one or more signature verifiers.
    /// </summary>
    /// <param name="verifiers">Registered signature verifiers indexed by <see cref="ILedgerSignatureVerifier.Algorithm"/>.</param>
    public SignatureVerificationAppendGuard(IEnumerable<ILedgerSignatureVerifier> verifiers)
    {
        ArgumentNullException.ThrowIfNull(verifiers);
        _verifiers = new Dictionary<string, ILedgerSignatureVerifier>(StringComparer.OrdinalIgnoreCase);

        foreach (var verifier in verifiers)
        {
            if (verifier is null)
                throw new ArgumentException("Verifiers collection cannot contain null entries.", nameof(verifiers));
            if (string.IsNullOrWhiteSpace(verifier.Algorithm))
                throw new ArgumentException("Verifier Algorithm must be non-empty.", nameof(verifiers));

            _verifiers[verifier.Algorithm] = verifier;
        }

        if (_verifiers.Count == 0)
            throw new ArgumentException("At least one ILedgerSignatureVerifier must be provided.", nameof(verifiers));
    }

    /// <inheritdoc />
    public string Name => "SignatureVerificationGuard";

    /// <inheritdoc />
    public async Task<LedgerGuardDecision> EvaluateAsync(LedgerAppendRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);

        if (string.IsNullOrWhiteSpace(request.AuthoritySignature))
        {
            return LedgerGuardDecision.Deny(
                "AuthoritySignature is required by SignatureVerificationGuard.",
                code: "MISSING_SIGNATURE",
                guardName: Name);
        }

        if (!LedgerSignatureEnvelope.TryParse(request.AuthoritySignature, out var envelope) || envelope is null)
        {
            return LedgerGuardDecision.Deny(
                "AuthoritySignature is malformed; expected '<algorithm>:<keyId>:<base64Signature>'.",
                code: "MALFORMED_SIGNATURE",
                guardName: Name);
        }

        if (!_verifiers.TryGetValue(envelope.Algorithm, out var verifier))
        {
            return LedgerGuardDecision.Deny(
                $"No signature verifier is registered for algorithm '{envelope.Algorithm}'.",
                code: "UNSUPPORTED_ALGORITHM",
                guardName: Name);
        }

        var verification = await verifier.VerifyRequestAsync(request, ct).ConfigureAwait(false);
        if (verification is null || !verification.IsValid)
        {
            return LedgerGuardDecision.Deny(
                verification?.FailureReason ?? "Cryptographic signature verification failed.",
                code: "INVALID_SIGNATURE",
                guardName: Name);
        }

        return LedgerGuardDecision.Allow(Name);
    }
}
