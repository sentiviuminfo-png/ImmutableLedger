using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace ImmutableLedger.Hashing;

public sealed class Sha256LedgerHashProvider : ILedgerHashProvider
{
    public static Sha256LedgerHashProvider Default { get; } = new();

    public string ComputeHash(
        Guid entryId,
        string streamId,
        long sequenceNumber,
        DateTime timestampUtc,
        string eventType,
        string payloadJson,
        string? contextSnapshotHash,
        string actorId,
        string? authoritySignature,
        string previousEntryHash)
    {
        var utc = timestampUtc.Kind == DateTimeKind.Utc
            ? timestampUtc
            : timestampUtc.ToUniversalTime();

        var sb = new StringBuilder(512);
        AppendField(sb, "v1");
        AppendField(sb, entryId.ToString("D"));
        AppendField(sb, streamId);
        AppendField(sb, sequenceNumber.ToString(CultureInfo.InvariantCulture));
        AppendField(sb, utc.ToString("O", CultureInfo.InvariantCulture));
        AppendField(sb, eventType);
        AppendField(sb, payloadJson);
        AppendField(sb, contextSnapshotHash);
        AppendField(sb, actorId);
        AppendField(sb, authoritySignature);
        AppendField(sb, previousEntryHash);

        var bytes = SHA256.HashData(Encoding.UTF8.GetBytes(sb.ToString()));
        return Convert.ToHexString(bytes).ToLowerInvariant();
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
