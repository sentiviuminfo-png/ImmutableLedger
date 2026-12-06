using System.Numerics;
using System.Security.Cryptography;

namespace ImmutableLedger.Security;

/// <summary>
/// Zero-dependency RFC 8032 Ed25519 cryptographic signature verifier and signing helper for <see cref="ImmutableLedger"/>.
/// </summary>
public sealed class Ed25519SignatureVerifier : ILedgerSignatureVerifier
{
    /// <summary>
    /// Canonical algorithm identifier for Ed25519 signatures (<c>ed25519</c>).
    /// </summary>
    public const string AlgorithmName = "ed25519";

    /// <summary>
    /// Required length in bytes of an Ed25519 public key or private seed.
    /// </summary>
    public const int KeySizeBytes = 32;

    /// <summary>
    /// Required length in bytes of an Ed25519 signature.
    /// </summary>
    public const int SignatureSizeBytes = 64;

    private readonly Func<string, byte[]?> _publicKeyResolver;

    /// <summary>
    /// Initializes an <see cref="Ed25519SignatureVerifier"/> backed by a custom public-key lookup delegate.
    /// </summary>
    /// <param name="publicKeyResolver">Delegate resolving a <c>keyId</c> to a 32-byte Ed25519 public key (or <see langword="null"/> if unknown).</param>
    public Ed25519SignatureVerifier(Func<string, byte[]?> publicKeyResolver)
    {
        _publicKeyResolver = publicKeyResolver ?? throw new ArgumentNullException(nameof(publicKeyResolver));
    }

    /// <summary>
    /// Initializes an <see cref="Ed25519SignatureVerifier"/> from a dictionary of trusted <c>keyId</c> to 32-byte public keys.
    /// </summary>
    /// <param name="publicKeys">Map of key identifiers to 32-byte Ed25519 public keys.</param>
    public Ed25519SignatureVerifier(IReadOnlyDictionary<string, byte[]> publicKeys)
    {
        ArgumentNullException.ThrowIfNull(publicKeys);
        var snapshot = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        foreach (var kvp in publicKeys)
        {
            if (kvp.Value is null || kvp.Value.Length != KeySizeBytes)
                throw new ArgumentException($"Public key '{kvp.Key}' must be exactly {KeySizeBytes} bytes.", nameof(publicKeys));
            snapshot[kvp.Key] = (byte[])kvp.Value.Clone();
        }

        _publicKeyResolver = keyId => snapshot.TryGetValue(keyId, out var key) ? key : null;
    }

    /// <summary>
    /// Initializes an <see cref="Ed25519SignatureVerifier"/> trusting a single <paramref name="keyId"/> and 32-byte <paramref name="publicKey"/>.
    /// </summary>
    /// <param name="keyId">Trusted key identifier.</param>
    /// <param name="publicKey">32-byte Ed25519 public key.</param>
    public Ed25519SignatureVerifier(string keyId, byte[] publicKey)
        : this(new Dictionary<string, byte[]>(StringComparer.Ordinal) { [keyId] = publicKey })
    {
    }

    /// <inheritdoc />
    public string Algorithm => AlgorithmName;

    /// <inheritdoc />
    public bool Verify(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
    {
        if (signature.Length != SignatureSizeBytes || publicKey.Length != KeySizeBytes)
        {
            return false;
        }

        return Ed25519Core.Verify(payload, signature, publicKey);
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
    /// Generates a new cryptographically random 32-byte Ed25519 private seed and its corresponding 32-byte public key.
    /// </summary>
    /// <returns>A tuple containing the 32-byte private seed and 32-byte public key.</returns>
    public static (byte[] PrivateSeed, byte[] PublicKey) GenerateKeyPair()
    {
        var seed = RandomNumberGenerator.GetBytes(KeySizeBytes);
        var publicKey = DerivePublicKey(seed);
        return (seed, publicKey);
    }

    /// <summary>
    /// Derives the 32-byte Ed25519 public key from a 32-byte private seed per RFC 8032 Section 5.1.5.
    /// </summary>
    /// <param name="privateSeed">32-byte private seed.</param>
    /// <returns>32-byte encoded Ed25519 public key.</returns>
    public static byte[] DerivePublicKey(ReadOnlySpan<byte> privateSeed)
    {
        if (privateSeed.Length != KeySizeBytes)
            throw new ArgumentException($"Private seed must be exactly {KeySizeBytes} bytes.", nameof(privateSeed));

        return Ed25519Core.DerivePublicKey(privateSeed);
    }

    /// <summary>
    /// Computes an RFC 8032 Ed25519 64-byte signature over <paramref name="payload"/> using a 32-byte <paramref name="privateSeed"/>.
    /// </summary>
    /// <param name="payload">Raw message bytes to sign.</param>
    /// <param name="privateSeed">32-byte private seed.</param>
    /// <returns>64-byte Ed25519 signature.</returns>
    public static byte[] Sign(ReadOnlySpan<byte> payload, ReadOnlySpan<byte> privateSeed)
    {
        if (privateSeed.Length != KeySizeBytes)
            throw new ArgumentException($"Private seed must be exactly {KeySizeBytes} bytes.", nameof(privateSeed));

        return Ed25519Core.Sign(payload, privateSeed);
    }

    /// <summary>
    /// Signs a <see cref="LedgerAppendRequest"/> and returns a canonical <c>ed25519:&lt;keyId&gt;:&lt;base64&gt;</c>
    /// string suitable for <see cref="LedgerAppendRequest.AuthoritySignature"/>.
    /// </summary>
    /// <param name="request">The request to sign.</param>
    /// <param name="keyId">Key identifier to embed in the signature envelope.</param>
    /// <param name="privateSeed">32-byte Ed25519 private seed.</param>
    /// <returns>Formatted <see cref="LedgerSignatureEnvelope"/> string.</returns>
    public static string SignRequest(LedgerAppendRequest request, string keyId, ReadOnlySpan<byte> privateSeed)
    {
        ArgumentNullException.ThrowIfNull(request);
        var payload = LedgerSigningPayload.ComputeBytes(request);
        var signature = Sign(payload, privateSeed);
        return LedgerSignatureEnvelope.Format(AlgorithmName, keyId, signature);
    }

    private LedgerSignatureVerificationResult VerifyEnvelope(byte[] payload, string? authoritySignature)
    {
        if (!LedgerSignatureEnvelope.TryParse(authoritySignature, out var envelope) || envelope is null)
        {
            return LedgerSignatureVerificationResult.Invalid(
                AlgorithmName,
                "AuthoritySignature is missing or not in canonical '<algorithm>:<keyId>:<base64>' format.");
        }

        if (!string.Equals(envelope.Algorithm, AlgorithmName, StringComparison.OrdinalIgnoreCase))
        {
            return LedgerSignatureVerificationResult.Invalid(
                AlgorithmName,
                $"Expected algorithm '{AlgorithmName}' but found '{envelope.Algorithm}'.",
                envelope.KeyId);
        }

        var publicKey = _publicKeyResolver(envelope.KeyId);
        if (publicKey is null)
        {
            return LedgerSignatureVerificationResult.Invalid(
                AlgorithmName,
                $"Unknown Ed25519 key identifier '{envelope.KeyId}'.",
                envelope.KeyId);
        }

        if (publicKey.Length != KeySizeBytes)
        {
            return LedgerSignatureVerificationResult.Invalid(
                AlgorithmName,
                $"Resolved Ed25519 public key for '{envelope.KeyId}' has invalid length {publicKey.Length} (expected {KeySizeBytes}).",
                envelope.KeyId);
        }

        if (!Verify(payload, envelope.SignatureBytes, publicKey))
        {
            return LedgerSignatureVerificationResult.Invalid(
                AlgorithmName,
                $"Ed25519 signature verification failed for key '{envelope.KeyId}'.",
                envelope.KeyId);
        }

        return LedgerSignatureVerificationResult.Valid(AlgorithmName, envelope.KeyId);
    }

    /// <summary>
    /// Pure-managed RFC 8032 Ed25519 implementation over Curve25519 in extended twisted Edwards coordinates.
    /// </summary>
    private static class Ed25519Core
    {
        // p = 2^255 - 19
        private static readonly BigInteger P = (BigInteger.One << 255) - 19;

        // L = 2^252 + 27742317777372353535851937790883648493
        private static readonly BigInteger L =
            (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493");

        // d = -121665 / 121666 mod p
        private static readonly BigInteger D = Mod(Mod(-121665) * ModInverse(121666));

        // sqrt(-1) = 2^((p-1)/4) mod p
        private static readonly BigInteger SqrtM1 = BigInteger.ModPow(2, (P - 1) / 4, P);

        // (p - 5) / 8
        private static readonly BigInteger PMinus5Div8 = (P - 5) / 8;

        private static readonly ExtendedPoint Neutral = new(BigInteger.Zero, BigInteger.One, BigInteger.One, BigInteger.Zero);
        private static readonly ExtendedPoint BasePoint = CreateBasePoint();

        private readonly record struct ExtendedPoint(BigInteger X, BigInteger Y, BigInteger Z, BigInteger T);

        public static byte[] DerivePublicKey(ReadOnlySpan<byte> privateSeed)
        {
            var h = SHA512.HashData(privateSeed);
            var scalar = ClampScalar(h.AsSpan(0, 32));
            var pointA = ScalarMultiply(BasePoint, scalar);
            return EncodePoint(pointA);
        }

        public static byte[] Sign(ReadOnlySpan<byte> message, ReadOnlySpan<byte> privateSeed)
        {
            var h = SHA512.HashData(privateSeed);
            var s = ClampScalar(h.AsSpan(0, 32));
            var prefix = h.AsSpan(32, 32);
            var publicKey = EncodePoint(ScalarMultiply(BasePoint, s));

            // r = SHA512(prefix || message) mod L
            var rInput = new byte[32 + message.Length];
            prefix.CopyTo(rInput);
            message.CopyTo(rInput.AsSpan(32));
            var r = FromLittleEndianUnsigned(SHA512.HashData(rInput)) % L;

            var encodedR = EncodePoint(ScalarMultiply(BasePoint, r));

            // k = SHA512(R || A || message) mod L
            var kInput = new byte[64 + message.Length];
            encodedR.CopyTo(kInput, 0);
            publicKey.CopyTo(kInput, 32);
            message.CopyTo(kInput.AsSpan(64));
            var k = FromLittleEndianUnsigned(SHA512.HashData(kInput)) % L;

            // S = (r + k * s) mod L
            var bigS = (r + k * s) % L;

            var signature = new byte[SignatureSizeBytes];
            encodedR.CopyTo(signature, 0);
            EncodeLittleEndian32(bigS, signature.AsSpan(32, 32));
            return signature;
        }

        public static bool Verify(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature, ReadOnlySpan<byte> publicKey)
        {
            if (!TryDecodePoint(publicKey, out var pointA))
            {
                return false;
            }

            var encodedR = signature[..32];
            if (!TryDecodePoint(encodedR, out var pointR))
            {
                return false;
            }

            var bigS = FromLittleEndianUnsigned(signature[32..64]);
            if (bigS >= L)
            {
                // Strict RFC 8032 non-malleability check: 0 <= S < L
                return false;
            }

            // k = SHA512(R || A || message) mod L
            var kInput = new byte[64 + message.Length];
            encodedR.CopyTo(kInput.AsSpan(0, 32));
            publicKey.CopyTo(kInput.AsSpan(32, 32));
            message.CopyTo(kInput.AsSpan(64));
            var k = FromLittleEndianUnsigned(SHA512.HashData(kInput)) % L;

            var lhs = ScalarMultiply(BasePoint, bigS);
            var rhs = PointAdd(pointR, ScalarMultiply(pointA, k));
            return PointsEqual(lhs, rhs);
        }

        private static ExtendedPoint CreateBasePoint()
        {
            // By = 4 / 5 mod p
            var by = Mod(4 * ModInverse(5));
            var by2 = Mod(by * by);
            var u = Mod(by2 - 1);
            var v = Mod(D * by2 + 1);
            var bx = RecoverX(u, v, signBit: false)
                ?? throw new InvalidOperationException("Failed to initialize Ed25519 base point.");
            return new ExtendedPoint(bx, by, BigInteger.One, Mod(bx * by));
        }

        private static BigInteger ClampScalar(ReadOnlySpan<byte> hashPrefix)
        {
            Span<byte> clamped = stackalloc byte[32];
            hashPrefix.CopyTo(clamped);
            clamped[0] &= 248;
            clamped[31] &= 127;
            clamped[31] |= 64;
            return FromLittleEndianUnsigned(clamped);
        }

        private static byte[] EncodePoint(ExtendedPoint pt)
        {
            var zInv = ModInverse(pt.Z);
            var x = Mod(pt.X * zInv);
            var y = Mod(pt.Y * zInv);

            var output = new byte[32];
            EncodeLittleEndian32(y, output);
            if (!x.IsEven)
            {
                output[31] |= 0x80;
            }

            return output;
        }

        private static bool TryDecodePoint(ReadOnlySpan<byte> encoded, out ExtendedPoint point)
        {
            point = Neutral;
            if (encoded.Length != 32)
            {
                return false;
            }

            Span<byte> yBytes = stackalloc byte[32];
            encoded.CopyTo(yBytes);
            var signBit = (yBytes[31] & 0x80) != 0;
            yBytes[31] &= 0x7F;

            var y = FromLittleEndianUnsigned(yBytes);
            if (y >= P)
            {
                // Reject non-canonical y encodings
                return false;
            }

            var y2 = Mod(y * y);
            var u = Mod(y2 - 1);
            var v = Mod(D * y2 + 1);
            var x = RecoverX(u, v, signBit);
            if (x is null)
            {
                return false;
            }

            point = new ExtendedPoint(x.Value, y, BigInteger.One, Mod(x.Value * y));
            return true;
        }

        private static BigInteger? RecoverX(BigInteger u, BigInteger v, bool signBit)
        {
            // x = (u * v^3) * (u * v^7)^((p - 5) / 8) mod p
            var v2 = Mod(v * v);
            var v3 = Mod(v2 * v);
            var v7 = Mod(v3 * v3 * v);
            var uv3 = Mod(u * v3);
            var uv7 = Mod(u * v7);
            var x = Mod(uv3 * BigInteger.ModPow(uv7, PMinus5Div8, P));

            var vx2 = Mod(v * x * x);
            if (vx2 != u)
            {
                if (vx2 == Mod(-u))
                {
                    x = Mod(x * SqrtM1);
                }
                else
                {
                    return null;
                }
            }

            if (x.IsZero && signBit)
            {
                // RFC 8032 Section 5.1.3: x == 0 with sign bit 1 is invalid
                return null;
            }

            if (x.IsEven == signBit)
            {
                x = Mod(-x);
            }

            return x;
        }

        private static ExtendedPoint PointAdd(ExtendedPoint p1, ExtendedPoint p2)
        {
            var a = Mod((p1.Y - p1.X) * (p2.Y - p2.X));
            var b = Mod((p1.Y + p1.X) * (p2.Y + p2.X));
            var c = Mod(p1.T * 2 * D * p2.T);
            var d = Mod(p1.Z * 2 * p2.Z);
            var e = Mod(b - a);
            var f = Mod(d - c);
            var g = Mod(d + c);
            var h = Mod(b + a);

            return new ExtendedPoint(
                X: Mod(e * f),
                Y: Mod(g * h),
                Z: Mod(f * g),
                T: Mod(e * h));
        }

        private static ExtendedPoint ScalarMultiply(ExtendedPoint point, BigInteger scalar)
        {
            var result = Neutral;
            var addend = point;
            var k = scalar;

            while (k > BigInteger.Zero)
            {
                if (!k.IsEven)
                {
                    result = PointAdd(result, addend);
                }

                addend = PointAdd(addend, addend);
                k >>= 1;
            }

            return result;
        }

        private static bool PointsEqual(ExtendedPoint p1, ExtendedPoint p2)
        {
            return Mod(p1.X * p2.Z) == Mod(p2.X * p1.Z)
                && Mod(p1.Y * p2.Z) == Mod(p2.Y * p1.Z);
        }

        private static BigInteger Mod(BigInteger value)
        {
            var r = value % P;
            return r.Sign < 0 ? r + P : r;
        }

        private static BigInteger ModInverse(BigInteger value) =>
            BigInteger.ModPow(Mod(value), P - 2, P);

        private static BigInteger FromLittleEndianUnsigned(ReadOnlySpan<byte> bytes) =>
            new(bytes, isUnsigned: true, isBigEndian: false);

        private static void EncodeLittleEndian32(BigInteger value, Span<byte> destination)
        {
            destination.Clear();
            var bytes = value.ToByteArray(isUnsigned: true, isBigEndian: false);
            bytes.AsSpan(0, Math.Min(bytes.Length, 32)).CopyTo(destination);
        }
    }
}
