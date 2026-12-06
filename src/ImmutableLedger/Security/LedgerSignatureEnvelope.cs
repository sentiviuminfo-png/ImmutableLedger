using System.Globalization;
using System.Text;

namespace ImmutableLedger.Security;

/// <summary>
/// Builds deterministic, delimiter-injection-resilient UTF-8 signing payloads for <see cref="LedgerAppendRequest"/>
/// and <see cref="LedgerEntry"/> instances so signatures can be verified both pre-append and offline post-append.
/// </summary>
public static class LedgerSigningPayload
{
    /// <summary>
    /// Canonical signing payload format version.
    /// </summary>
    public const string FormatVersion = "sig-v1";

    /// <summary>
    /// Computes the canonical UTF-8 bytes signed for a candidate <see cref="LedgerAppendRequest"/>.
    /// </summary>
    /// <param name="request">The candidate append request.</param>
    /// <returns>Canonical UTF-8 signing payload bytes.</returns>
    public static byte[] ComputeBytes(LedgerAppendRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return ComputeBytes(
            request.StreamId,
            request.EventType,
            request.PayloadJson,
            request.ContextSnapshotHash,
            request.ActorId);
    }

    /// <summary>
    /// Computes the canonical UTF-8 bytes signed for a persisted <see cref="LedgerEntry"/>.
    /// </summary>
    /// <param name="entry">The persisted ledger entry.</param>
    /// <returns>Canonical UTF-8 signing payload bytes.</returns>
    public static byte[] ComputeBytes(LedgerEntry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        return ComputeBytes(
            entry.StreamId,
            entry.EventType,
            entry.PayloadJson,
            entry.ContextSnapshotHash,
            entry.ActorId);
    }

    /// <summary>
    /// Computes the canonical length-prefixed UTF-8 signing payload from individual entry fields.
    /// </summary>
    /// <param name="streamId">Logical stream identifier.</param>
    /// <param name="eventType">Domain event type name.</param>
    /// <param name="payloadJson">Canonical JSON payload string.</param>
    /// <param name="contextSnapshotHash">Optional external context digest.</param>
    /// <param name="actorId">Identifier of the actor creating the entry.</param>
    /// <returns>Canonical UTF-8 signing payload bytes.</returns>
    public static byte[] ComputeBytes(
        string streamId,
        string eventType,
        string payloadJson,
        string? contextSnapshotHash,
        string actorId)
    {
        var sb = new StringBuilder(256);
        AppendField(sb, FormatVersion);
        AppendField(sb, streamId);
        AppendField(sb, eventType);
        AppendField(sb, payloadJson);
        AppendField(sb, contextSnapshotHash);
        AppendField(sb, actorId);
        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    private static void AppendField(StringBuilder sb, string? value)
    {
        if (value is null)
        {
            sb.Append("-1:|");
            return;
        }

        sb.Append(value.Length.ToString(CultureInfo.InvariantCulture));
        sb.Append(':');
        sb.Append(value);
        sb.Append('|');
    }
}

/// <summary>
/// Represents a structured cryptographic signature stored in <see cref="LedgerAppendRequest.AuthoritySignature"/>
/// or <see cref="LedgerEntry.AuthoritySignature"/> using the canonical format <c>&lt;algorithm&gt;:&lt;keyId&gt;:&lt;base64Signature&gt;</c>.
/// </summary>
/// <param name="Algorithm">Lowercase algorithm identifier (for example, <c>ed25519</c> or <c>ecdsa-p256</c>).</param>
/// <param name="KeyId">Identifier of the signing key.</param>
/// <param name="SignatureBytes">Decoded raw signature bytes.</param>
public sealed record LedgerSignatureEnvelope(
    string Algorithm,
    string KeyId,
    byte[] SignatureBytes)
{
    /// <summary>
    /// Formats a signature envelope into its canonical string representation.
    /// </summary>
    /// <param name="algorithm">Lowercase algorithm identifier (must not contain <c>:</c> or whitespace).</param>
    /// <param name="keyId">Key identifier (must not contain <c>:</c> or whitespace).</param>
    /// <param name="signatureBytes">Raw signature bytes.</param>
    /// <returns>Formatted <c>&lt;algorithm&gt;:&lt;keyId&gt;:&lt;base64Signature&gt;</c> string.</returns>
    public static string Format(string algorithm, string keyId, ReadOnlySpan<byte> signatureBytes)
    {
        if (string.IsNullOrWhiteSpace(algorithm) || algorithm.Contains(':') || algorithm.Any(char.IsWhiteSpace))
            throw new ArgumentException("Algorithm must be non-empty and cannot contain ':' or whitespace.", nameof(algorithm));
        if (string.IsNullOrWhiteSpace(keyId) || keyId.Contains(':') || keyId.Any(char.IsWhiteSpace))
            throw new ArgumentException("KeyId must be non-empty and cannot contain ':' or whitespace.", nameof(keyId));
        if (signatureBytes.IsEmpty)
            throw new ArgumentException("Signature bytes must be non-empty.", nameof(signatureBytes));

        return $"{algorithm.ToLowerInvariant()}:{keyId}:{Convert.ToBase64String(signatureBytes)}";
    }

    /// <summary>
    /// Attempts to parse a canonical <c>&lt;algorithm&gt;:&lt;keyId&gt;:&lt;base64Signature&gt;</c> string.
    /// </summary>
    /// <param name="authoritySignature">The raw <c>AuthoritySignature</c> string.</param>
    /// <param name="envelope">The parsed envelope when successful; otherwise <see langword="null"/>.</param>
    /// <returns><see langword="true"/> if parsing succeeded; otherwise <see langword="false"/>.</returns>
    public static bool TryParse(string? authoritySignature, out LedgerSignatureEnvelope? envelope)
    {
        envelope = null;
        if (string.IsNullOrWhiteSpace(authoritySignature))
        {
            return false;
        }

        var firstColon = authoritySignature.IndexOf(':');
        if (firstColon <= 0)
        {
            return false;
        }

        var secondColon = authoritySignature.IndexOf(':', firstColon + 1);
        if (secondColon <= firstColon + 1 || secondColon >= authoritySignature.Length - 1)
        {
            return false;
        }

        // Ensure there are no extra colons in the base64 segment
        if (authoritySignature.IndexOf(':', secondColon + 1) >= 0)
        {
            return false;
        }

        var algorithm = authoritySignature[..firstColon].Trim().ToLowerInvariant();
        var keyId = authoritySignature[(firstColon + 1)..secondColon].Trim();
        var base64 = authoritySignature[(secondColon + 1)..].Trim();

        if (string.IsNullOrEmpty(algorithm) || string.IsNullOrEmpty(keyId) || string.IsNullOrEmpty(base64))
        {
            return false;
        }

        try
        {
            var sigBytes = Convert.FromBase64String(base64);
            if (sigBytes.Length == 0)
            {
                return false;
            }

            envelope = new LedgerSignatureEnvelope(algorithm, keyId, sigBytes);
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
