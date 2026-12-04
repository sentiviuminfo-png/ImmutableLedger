using System.Text.Json;
using Azure;
using Azure.Core;
using Azure.Identity;
using Azure.Security.ConfidentialLedger;

namespace ImmutableLedger.AzureConfidentialLedger;

public sealed class AzureConfidentialLedgerOptions
{
    public required Uri LedgerUri { get; init; }
    public TokenCredential? Credential { get; init; }
    public ConfidentialLedgerClientOptions? ClientOptions { get; init; }

    internal void Validate()
    {
        if (LedgerUri is null)
            throw new ArgumentNullException(nameof(LedgerUri));
        if (!LedgerUri.IsAbsoluteUri)
            throw new ArgumentException("LedgerUri must be an absolute URI.", nameof(LedgerUri));
    }
}

public sealed class AzureConfidentialLedgerStore : IImmutableLedgerStore
{
    private static readonly JsonSerializerOptions SerializerOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false
    };

    private readonly ConfidentialLedgerClient _client;

    public AzureConfidentialLedgerStore(AzureConfidentialLedgerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();

        var credential = options.Credential ?? new DefaultAzureCredential();
        _client = options.ClientOptions is null
            ? new ConfidentialLedgerClient(options.LedgerUri, credential)
            : new ConfidentialLedgerClient(options.LedgerUri, credential, options.ClientOptions);
    }

    public AzureConfidentialLedgerStore(ConfidentialLedgerClient client)
    {
        _client = client ?? throw new ArgumentNullException(nameof(client));
    }

    public string ProviderName => "AzureConfidentialLedger";

    public Task EnsureInitializedAsync(CancellationToken ct = default) => Task.CompletedTask;

    public async Task AppendAsync(LedgerEntry entry, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(entry);

        var latest = await GetLatestEntryAsync(entry.StreamId, ct).ConfigureAwait(false);
        var expectedSeq = latest is null ? 1L : latest.SequenceNumber + 1L;
        if (entry.SequenceNumber != expectedSeq)
        {
            throw new LedgerConcurrencyException(
                entry.StreamId,
                entry.SequenceNumber,
                $"Expected next sequence {expectedSeq} for stream '{entry.StreamId}' but received {entry.SequenceNumber}.");
        }

        var serialized = JsonSerializer.Serialize(entry, SerializerOptions);
        var content = RequestContent.Create(new { contents = serialized });

        await _client.PostLedgerEntryAsync(
            waitUntil: WaitUntil.Completed,
            content: content,
            collectionId: entry.StreamId,
            context: new RequestContext { CancellationToken = ct }).ConfigureAwait(false);
    }

    public async Task<LedgerEntry?> GetLatestEntryAsync(string streamId, CancellationToken ct = default)
    {
        try
        {
            var response = await _client.GetCurrentLedgerEntryAsync(
                collectionId: streamId,
                context: new RequestContext { CancellationToken = ct }).ConfigureAwait(false);

            return ParseLedgerEntryEnvelope(response.Content);
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            return null;
        }
    }

    public async Task<IReadOnlyList<LedgerEntry>> ReadStreamAsync(
        string streamId,
        long fromSequenceNumber = 1,
        int? maxCount = null,
        CancellationToken ct = default)
    {
        var results = new List<LedgerEntry>();
        try
        {
            var pages = _client.GetLedgerEntriesAsync(
                collectionId: streamId,
                context: new RequestContext { CancellationToken = ct });

            await foreach (var item in pages.WithCancellation(ct).ConfigureAwait(false))
            {
                var entry = ParseLedgerEntryEnvelope(item);
                if (entry is not null && entry.SequenceNumber >= fromSequenceNumber)
                {
                    results.Add(entry);
                    if (maxCount.HasValue && results.Count >= maxCount.Value)
                    {
                        break;
                    }
                }
            }
        }
        catch (RequestFailedException ex) when (ex.Status == 404)
        {
            return Array.Empty<LedgerEntry>();
        }

        results.Sort(static (a, b) => a.SequenceNumber.CompareTo(b.SequenceNumber));
        return results;
    }

    public async Task<IReadOnlyList<string>> ListStreamsAsync(CancellationToken ct = default)
    {
        var streams = new List<string>();
        var collections = _client.GetCollectionsAsync(context: new RequestContext { CancellationToken = ct });

        await foreach (var item in collections.WithCancellation(ct).ConfigureAwait(false))
        {
            using var doc = JsonDocument.Parse(item.ToMemory());
            if (doc.RootElement.TryGetProperty("collectionId", out var idProp))
            {
                var id = idProp.GetString();
                if (!string.IsNullOrWhiteSpace(id))
                {
                    streams.Add(id);
                }
            }
        }

        streams.Sort(StringComparer.Ordinal);
        return streams;
    }

    public static LedgerEntry? ParseLedgerEntryEnvelope(BinaryData envelopeData)
    {
        using var doc = JsonDocument.Parse(envelopeData.ToMemory());
        if (!doc.RootElement.TryGetProperty("contents", out var contentsProp))
        {
            return null;
        }

        var rawContents = contentsProp.GetString();
        if (string.IsNullOrWhiteSpace(rawContents))
        {
            return null;
        }

        return JsonSerializer.Deserialize<LedgerEntry>(rawContents, SerializerOptions);
    }
}
