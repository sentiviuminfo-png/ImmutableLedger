using System.Text.Json;

namespace ImmutableLedger;

/// <summary>
/// Configuration options for <see cref="ImmutableLedgerClient"/>.
/// </summary>
public sealed class ImmutableLedgerOptions
{
    /// <summary>
    /// Gets or sets the maximum number of retry attempts when an optimistic concurrency conflict occurs on a stream.
    /// Defaults to <c>5</c>.
    /// </summary>
    public int MaxConcurrencyRetries { get; set; } = 5;

    /// <summary>
    /// Gets or sets the <see cref="JsonSerializerOptions"/> used by generic <see cref="IImmutableLedger.AppendAsync{TPayload}"/> calls.
    /// Defaults to compact <see cref="JsonSerializerDefaults.Web"/> serialization.
    /// </summary>
    public JsonSerializerOptions JsonSerializerOptions { get; set; } = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false
    };

    /// <summary>
    /// Gets or sets the ordered list of pre-append verification guards evaluated before hashing or persisting an entry.
    /// Guards execute in sequence; the first denial aborts the append with <see cref="LedgerAppendRejectedException"/>
    /// without invoking <see cref="IImmutableLedgerStore"/>.
    /// </summary>
    public IReadOnlyList<ILedgerAppendGuard> AppendGuards { get; set; } = Array.Empty<ILedgerAppendGuard>();

    /// <summary>
    /// Gets or sets whether unexpected exceptions or null decisions from an <see cref="ILedgerAppendGuard"/>
    /// fail closed as <see cref="LedgerAppendRejectedException"/>. Defaults to <see langword="true"/>.
    /// </summary>
    public bool FailClosedOnGuardError { get; set; } = true;
}
