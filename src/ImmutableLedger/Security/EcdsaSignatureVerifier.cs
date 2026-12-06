using System.Security.Cryptography;

namespace ImmutableLedger.Security;

/// <summary>
/// NIST ECDSA cryptographic signature verifier backed by .NET <see cref="ECDsa"/> (P-256, P-384, or P-521).
/// </summary>
public sealed class EcdsaSignatureVerifier : ILedgerSignatureVerifier
{
    /// <summary>
    /// Canonical algorithm identifier for ECDSA P-256 with SHA-256 (<c>ecdsa-p256</c>).
    /// </summary>
    public const string P256AlgorithmName = "ecdsa-p256";

    /// <summary>
    /// Canonical algorithm identifier for ECDSA P-384 with SHA-384 (<c>ecdsa-p384</c>).
    /// </summary>
    public const string P384AlgorithmName = "ecdsa-p384";

    /// <summary>
    /// Canonical algorithm identifier for ECDSA P-521 with SHA-512 (<c>ecdsa-p521</c>).
    /// </summary>
    public const string P521AlgorithmName = "ecdsa-p521";

    private readonly Func<string, byte[]?> _publicKeyResolver;
    private readonly HashAlgorithmName _hashAlgorithm;
    private readonly DSASignatureFormat _signatureFormat;

    /// <summary>
    /// Initializes an <see cref="EcdsaSignatureVerifier"/> backed by a custom SubjectPublicKeyInfo (SPKI DER) key resolver.
    /// </summary>
    /// <param name="publicKeyResolver">Delegate resolving a <c>keyId</c> to SubjectPublicKeyInfo DER public key bytes.</param>
    /// <param name="algorithm">Algorithm identifier (<c>ecdsa-p256</c>, <c>ecdsa-p384</c>, or <c>ecdsa-p521</c>). Defaults to <c>ecdsa-p256</c>.</param>
    /// <param name="signatureFormat">Expected ECDSA signature encoding. Defaults to <see cref="DSASignatureFormat.IeeeP1363FixedFieldConcatenation"/>.</param>
    public EcdsaSignatureVerifier(
        Func<string, byte[]?> publicKeyResolver,
        string algorithm = P256AlgorithmName,
        DSASignatureFormat signatureFormat = DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
    {
        _publicKeyResolver = publicKeyResolver ?? throw new ArgumentNullException(nameof(publicKeyResolver));
        Algorithm = NormalizeAndValidateAlgorithm(algorithm, out _hashAlgorithm);
        _signatureFormat = signatureFormat;
    }

    /// <summary>
    /// Initializes an <see cref="EcdsaSignatureVerifier"/> from a dictionary of trusted <c>keyId</c> to SPKI DER public keys.
    /// </summary>
    /// <param name="publicKeys">Map of key identifiers to X.509 SubjectPublicKeyInfo DER bytes.</param>
    /// <param name="algorithm">Algorithm identifier (<c>ecdsa-p256</c>, <c>ecdsa-p384</c>, or <c>ecdsa-p521</c>). Defaults to <c>ecdsa-p256</c>.</param>
    /// <param name="signatureFormat">Expected ECDSA signature encoding. Defaults to <see cref="DSASignatureFormat.IeeeP1363FixedFieldConcatenation"/>.</param>
    public EcdsaSignatureVerifier(
        IReadOnlyDictionary<string, byte[]> publicKeys,
        string algorithm = P256AlgorithmName,
        DSASignatureFormat signatureFormat = DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
    {
        ArgumentNullException.ThrowIfNull(publicKeys);
        Algorithm = NormalizeAndValidateAlgorithm(algorithm, out _hashAlgorithm);
        _signatureFormat = signatureFormat;

        var snapshot = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (var kvp in publicKeys)
        {
            if (kvp.Value is null || kvp.Value.Length == 0)
                throw new ArgumentException($"Public key '{kvp.Key}' must be non-empty SubjectPublicKeyInfo DER bytes.", nameof(publicKeys));
            snapshot[kvp.Key] = (byte[])kvp.Value.Clone();
        }

        _publicKeyResolver = keyId => snapshot.TryGetValue(keyId, out var key) ? key : null;
    }

    /// <summary>
    /// Initializes an <see cref="EcdsaSignatureVerifier"/> trusting a single <paramref name="keyId"/> and SPKI DER <paramref name="subjectPublicKeyInfoDer"/>.
    /// </summary>
    /// <param name="keyId">Trusted key identifier.</param>
    /// <param name="subjectPublicKeyInfoDer">X.509 SubjectPublicKeyInfo DER public key bytes.</param>
    /// <param name="algorithm">Algorithm identifier (<c>ecdsa-p256</c>, <c>ecdsa-p384</c>, or <c>ecdsa-p521</c>). Defaults to <c>ecdsa-p256</c>.</param>
    /// <param name="signatureFormat">Expected ECDSA signature encoding. Defaults to <see cref="DSASignatureFormat.IeeeP1363FixedFieldConcatenation"/>.</param>
    public EcdsaSignatureVerifier(
        string keyId,
        byte[] subjectPublicKeyInfoDer,
        string algorithm = P256AlgorithmName,
        DSASignatureFormat signatureFormat = DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
        : this(new Dictionary<string, byte[]>(StringComparer.Ordinal) { [keyId] = subjectPublicKeyInfoDer }, algorithm, signatureFormat)
    {
    }

    /// <inheritdoc />
    public string Algorithm { get; }

    /// <inheritdoc />
    public bool Verify(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
    {
        if (signature.IsEmpty || publicKey.IsEmpty)
        {
            return false;
        }

        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportSubjectPublicKeyInfo(publicKey, out _);
            return ecdsa.VerifyData(payload, signature, _hashAlgorithm, _signatureFormat);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    /// <inheritdoc />
    public Task<LedgerSignatureVerificationResult> VerifyRequestAsync(LedgerAppendRequest request, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        ct.ThrowIfCancellationRequested();
        var payload = LedgerSigningPayload.ComputeBytes(request);
        return Task.FromResult(VerifyEnvelope(payload, request.AuthoritySignature));
    }

    /// <inheritdoc />
    public Task<LedgerSignatureVerificationResult> VerifyEntryAsync(LedgerEntry entry, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        ct.ThrowIfCancellationRequested();
        var payload = LedgerSigningPayload.ComputeBytes(entry);
        return Task.FromResult(VerifyEnvelope(payload, entry.AuthoritySignature));
    }

    /// <summary>
    /// Imports a PEM-encoded ECDSA public key into X.509 SubjectPublicKeyInfo DER bytes.
    /// </summary>
    /// <param name="publicKeyPem">PEM-encoded public key text.</param>
    /// <returns>SubjectPublicKeyInfo DER bytes.</returns>
    public static byte[] ImportPublicKeyFromPem(string publicKeyPem)
    {
        if (string.IsNullOrWhiteSpace(publicKeyPem))
            throw new ArgumentException("PEM public key must be non-empty.", nameof(publicKeyPem));

        using var ecdsa = ECDsa.Create();
        ecdsa.ImportFromPem(publicKeyPem);
        return ecdsa.ExportSubjectPublicKeyInfo();
    }

    /// <summary>
    /// Signs a <see cref="LedgerAppendRequest"/> with an <see cref="ECDsa"/> key and returns a canonical
    /// <c>&lt;algorithm&gt;:&lt;keyId&gt;:&lt;base64&gt;</c> string for <see cref="LedgerAppendRequest.AuthoritySignature"/>.
    /// </summary>
    /// <param name="request">The candidate append request.</param>
    /// <param name="keyId">Key identifier to embed in the signature envelope.</param>
    /// <param name="ecdsa">Private <see cref="ECDsa"/> key instance.</param>
    /// <param name="algorithm">Algorithm identifier (<c>ecdsa-p256</c>, <c>ecdsa-p384</c>, or <c>ecdsa-p521</c>).</param>
    /// <param name="signatureFormat">ECDSA signature encoding format.</param>
    /// <returns>Formatted <see cref="LedgerSignatureEnvelope"/> string.</returns>
    public static string SignRequest(
        LedgerAppendRequest request,
        string keyId,
        ECDsa ecdsa,
        string algorithm = P256AlgorithmName,
        DSASignatureFormat signatureFormat = DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(ecdsa);

        var normalizedAlgorithm = NormalizeAndValidateAlgorithm(algorithm, out var hashAlgorithm);
        var payload = LedgerSigningPayload.ComputeBytes(request);
        var signature = ecdsa.SignData(payload, hashAlgorithm, signatureFormat);
        return LedgerSignatureEnvelope.Format(normalizedAlgorithm, keyId, signature);
    }

    private LedgerSignatureVerificationResult VerifyEnvelope(byte[] payload, string? authoritySignature)
    {
        if (!LedgerSignatureEnvelope.TryParse(authoritySignature, out var envelope) || envelope is null)
        {
            return LedgerSignatureVerificationResult.Invalid(
                Algorithm,
                "AuthoritySignature is missing or not in canonical '<algorithm>:<keyId>:<base64>' format.");
        }

        if (!string.Equals(envelope.Algorithm, Algorithm, StringComparison.OrdinalIgnoreCase))
        {
            return LedgerSignatureVerificationResult.Invalid(
                Algorithm,
                $"Expected algorithm '{Algorithm}' but found '{envelope.Algorithm}'.",
                envelope.KeyId);
        }

        var publicKey = _publicKeyResolver(envelope.KeyId);
        if (publicKey is null)
        {
            return LedgerSignatureVerificationResult.Invalid(
                Algorithm,
                $"Unknown ECDSA key identifier '{envelope.KeyId}'.",
                envelope.KeyId);
        }

        if (!Verify(payload, envelope.SignatureBytes, publicKey))
        {
            return LedgerSignatureVerificationResult.Invalid(
                Algorithm,
                $"ECDSA signature verification failed for key '{envelope.KeyId}'.",
                envelope.KeyId);
        }

        return LedgerSignatureVerificationResult.Valid(Algorithm, envelope.KeyId);
    }

    private static string NormalizeAndValidateAlgorithm(string algorithm, out HashAlgorithmName hashAlgorithm)
    {
        if (string.IsNullOrWhiteSpace(algorithm))
            throw new ArgumentException("Algorithm must be non-empty.", nameof(algorithm));

        var normalized = algorithm.Trim().ToLowerInvariant();
        hashAlgorithm = normalized switch
        {
            P256AlgorithmName => HashAlgorithmName.SHA256,
            P384AlgorithmName => HashAlgorithmName.SHA384,
            P521AlgorithmName => HashAlgorithmName.SHA512,
            _ => throw new ArgumentException(
                $"Unsupported ECDSA algorithm '{algorithm}'. Supported values: '{P256AlgorithmName}', '{P384AlgorithmName}', '{P521AlgorithmName}'.",
                nameof(algorithm))
        };

        return normalized;
    }
}
