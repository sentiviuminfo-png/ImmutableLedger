namespace ImmutableLedger;

/// <summary>
/// Represents the outcome of cryptographically verifying a signature attached to a ledger request or entry.
/// </summary>
/// <param name="IsValid"><see langword="true"/> if the signature is cryptographically valid; otherwise <see langword="false"/>.</param>
/// <param name="Algorithm">The signature algorithm identifier (for example, <c>ed25519</c> or <c>ecdsa-p256</c>).</param>
/// <param name="KeyId">Optional identifier of the key that produced the signature.</param>
/// <param name="FailureReason">Human-readable failure description when <paramref name="IsValid"/> is <see langword="false"/>.</param>
public sealed record LedgerSignatureVerificationResult(
    bool IsValid,
    string Algorithm,
    string? KeyId = null,
    string? FailureReason = null)
{
    /// <summary>
    /// Creates a successful signature verification result.
    /// </summary>
    /// <param name="algorithm">Algorithm identifier.</param>
    /// <param name="keyId">Optional key identifier.</param>
    /// <returns>A valid <see cref="LedgerSignatureVerificationResult"/>.</returns>
    public static LedgerSignatureVerificationResult Valid(string algorithm, string? keyId = null) =>
        new(IsValid: true, Algorithm: algorithm, KeyId: keyId, FailureReason: null);

    /// <summary>
    /// Creates a failed signature verification result.
    /// </summary>
    /// <param name="algorithm">Algorithm identifier.</param>
    /// <param name="failureReason">Explanation of why verification failed.</param>
    /// <param name="keyId">Optional key identifier.</param>
    /// <returns>An invalid <see cref="LedgerSignatureVerificationResult"/>.</returns>
    public static LedgerSignatureVerificationResult Invalid(string algorithm, string failureReason, string? keyId = null) =>
        new(IsValid: false, Algorithm: algorithm, KeyId: keyId, FailureReason: failureReason);
}

/// <summary>
/// Verifies cryptographic signatures over canonical ledger request or entry signing payloads.
/// </summary>
public interface ILedgerSignatureVerifier
{
    /// <summary>
    /// Gets the canonical algorithm identifier supported by this verifier (for example, <c>ed25519</c> or <c>ecdsa-p256</c>).
    /// </summary>
    string Algorithm { get; }

    /// <summary>
    /// Verifies a signature over raw payload bytes using the specified public key.
    /// </summary>
    /// <param name="payload">The canonical UTF-8 bytes that were signed.</param>
    /// <param name="signature">The raw signature bytes.</param>
    /// <param name="publicKey">The public key bytes (format defined by the algorithm implementation).</param>
    /// <returns><see langword="true"/> if the signature is valid for <paramref name="payload"/> and <paramref name="publicKey"/>; otherwise <see langword="false"/>.</returns>
    bool Verify(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey);

    /// <summary>
    /// Verifies the <see cref="LedgerAppendRequest.AuthoritySignature"/> attached to a candidate append request.
    /// </summary>
    /// <param name="request">The candidate append request.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A <see cref="LedgerSignatureVerificationResult"/> describing validity.</returns>
    Task<LedgerSignatureVerificationResult> VerifyRequestAsync(LedgerAppendRequest request, CancellationToken ct = default);

    /// <summary>
    /// Verifies the <see cref="LedgerEntry.AuthoritySignature"/> attached to a persisted ledger entry.
    /// </summary>
    /// <param name="entry">The persisted ledger entry.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>A <see cref="LedgerSignatureVerificationResult"/> describing validity.</returns>
    Task<LedgerSignatureVerificationResult> VerifyEntryAsync(LedgerEntry entry, CancellationToken ct = default);
}
