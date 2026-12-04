using System.Globalization;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;

namespace ImmutableLedger.Sqlite;

public sealed class SqliteLedgerOptions
{
    private static readonly Regex SafeIdentifier = new("^[A-Za-z_][A-Za-z0-9_]*$", RegexOptions.Compiled);

    public required string ConnectionString { get; init; }
    public string TableName { get; init; } = "ledger_entries";
    public bool EnableWalMode { get; init; } = true;
    public bool EnforceImmutabilityTriggers { get; init; } = true;

    internal void Validate()
    {
        if (string.IsNullOrWhiteSpace(ConnectionString))
            throw new ArgumentException("ConnectionString must be non-empty.", nameof(ConnectionString));
        if (!SafeIdentifier.IsMatch(TableName))
            throw new ArgumentException($"Invalid SQLite table name '{TableName}'.", nameof(TableName));
    }
}

public sealed class SqliteImmutableLedgerStore : IImmutableLedgerStore
{
    private readonly SqliteLedgerOptions _options;

    public SqliteImmutableLedgerStore(SqliteLedgerOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _options.Validate();
    }

    public SqliteImmutableLedgerStore(string connectionString)
        : this(new SqliteLedgerOptions { ConnectionString = connectionString })
    {
    }

    public static SqliteImmutableLedgerStore FromFile(string filePath, bool enableWalMode = true)
    {
        if (string.IsNullOrWhiteSpace(filePath))
            throw new ArgumentException("File path must be non-empty.", nameof(filePath));

        var fullPath = Path.GetFullPath(filePath);
        var dir = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var builder = new SqliteConnectionStringBuilder
        {
            DataSource = fullPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Pooling = true
        };

        return new SqliteImmutableLedgerStore(new SqliteLedgerOptions
        {
            ConnectionString = builder.ToString(),
            EnableWalMode = enableWalMode
        });
    }

    public string ProviderName => "SQLite";

    public async Task EnsureInitializedAsync(CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);

        if (_options.EnableWalMode && !IsInMemoryConnection(_options.ConnectionString))
        {
            await using var pragma = conn.CreateCommand();
            pragma.CommandText = "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000;";
            await pragma.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }

        var t = _options.TableName;
        var sql = $"""
            CREATE TABLE IF NOT EXISTS "{t}" (
                entry_id              TEXT    NOT NULL UNIQUE,
                stream_id             TEXT    NOT NULL,
                sequence_number       INTEGER NOT NULL,
                timestamp_utc         TEXT    NOT NULL,
                event_type            TEXT    NOT NULL,
                payload_json          TEXT    NOT NULL,
                context_snapshot_hash TEXT    NULL,
                actor_id              TEXT    NOT NULL,
                authority_signature   TEXT    NULL,
                previous_entry_hash   TEXT    NOT NULL,
                entry_hash            TEXT    NOT NULL,
                PRIMARY KEY (stream_id, sequence_number)
            );
            CREATE INDEX IF NOT EXISTS "idx_{t}_stream_seq" ON "{t}" (stream_id, sequence_number);
            """;

        if (_options.EnforceImmutabilityTriggers)
        {
            sql += $"""

                CREATE TRIGGER IF NOT EXISTS "trg_{t}_no_update"
                BEFORE UPDATE ON "{t}"
                BEGIN
                    SELECT RAISE(ABORT, 'ImmutableLedger entries cannot be updated.');
                END;

                CREATE TRIGGER IF NOT EXISTS "trg_{t}_no_delete"
                BEFORE DELETE ON "{t}"
                BEGIN
                    SELECT RAISE(ABORT, 'ImmutableLedger entries cannot be deleted.');
                END;
                """;
        }

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task AppendAsync(LedgerEntry entry, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            INSERT INTO "{_options.TableName}" (
                entry_id, stream_id, sequence_number, timestamp_utc, event_type,
                payload_json, context_snapshot_hash, actor_id, authority_signature,
                previous_entry_hash, entry_hash
            ) VALUES (
                $entry_id, $stream_id, $sequence_number, $timestamp_utc, $event_type,
                $payload_json, $context_snapshot_hash, $actor_id, $authority_signature,
                $previous_entry_hash, $entry_hash
            );
            """;

        cmd.Parameters.AddWithValue("$entry_id", entry.EntryId.ToString("D"));
        cmd.Parameters.AddWithValue("$stream_id", entry.StreamId);
        cmd.Parameters.AddWithValue("$sequence_number", entry.SequenceNumber);
        cmd.Parameters.AddWithValue("$timestamp_utc", entry.TimestampUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture));
        cmd.Parameters.AddWithValue("$event_type", entry.EventType);
        cmd.Parameters.AddWithValue("$payload_json", entry.PayloadJson);
        cmd.Parameters.AddWithValue("$context_snapshot_hash", (object?)entry.ContextSnapshotHash ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$actor_id", entry.ActorId);
        cmd.Parameters.AddWithValue("$authority_signature", (object?)entry.AuthoritySignature ?? DBNull.Value);
        cmd.Parameters.AddWithValue("$previous_entry_hash", entry.PreviousEntryHash);
        cmd.Parameters.AddWithValue("$entry_hash", entry.EntryHash);

        try
        {
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        catch (SqliteException ex) when (ex.SqliteErrorCode == 19)
        {
            throw new LedgerConcurrencyException(entry.StreamId, entry.SequenceNumber, innerException: ex);
        }
    }

    public async Task<LedgerEntry?> GetLatestEntryAsync(string streamId, CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            SELECT entry_id, stream_id, sequence_number, timestamp_utc, event_type,
                   payload_json, context_snapshot_hash, actor_id, authority_signature,
                   previous_entry_hash, entry_hash
            FROM "{_options.TableName}"
            WHERE stream_id = $stream_id
            ORDER BY sequence_number DESC
            LIMIT 1;
            """;
        cmd.Parameters.AddWithValue("$stream_id", streamId);

        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            return null;
        }

        return MapEntry(reader);
    }

    public async Task<IReadOnlyList<LedgerEntry>> ReadStreamAsync(
        string streamId,
        long fromSequenceNumber = 1,
        int? maxCount = null,
        CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();

        var limitClause = maxCount.HasValue ? "LIMIT $limit" : string.Empty;
        cmd.CommandText = $"""
            SELECT entry_id, stream_id, sequence_number, timestamp_utc, event_type,
                   payload_json, context_snapshot_hash, actor_id, authority_signature,
                   previous_entry_hash, entry_hash
            FROM "{_options.TableName}"
            WHERE stream_id = $stream_id AND sequence_number >= $from_seq
            ORDER BY sequence_number ASC
            {limitClause};
            """;
        cmd.Parameters.AddWithValue("$stream_id", streamId);
        cmd.Parameters.AddWithValue("$from_seq", fromSequenceNumber);
        if (maxCount.HasValue)
        {
            cmd.Parameters.AddWithValue("$limit", maxCount.Value);
        }

        var results = new List<LedgerEntry>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            results.Add(MapEntry(reader));
        }

        return results;
    }

    public async Task<IReadOnlyList<string>> ListStreamsAsync(CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            SELECT DISTINCT stream_id
            FROM "{_options.TableName}"
            ORDER BY stream_id ASC;
            """;

        var streams = new List<string>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            streams.Add(reader.GetString(0));
        }

        return streams;
    }

    private async Task<SqliteConnection> OpenConnectionAsync(CancellationToken ct)
    {
        var conn = new SqliteConnection(_options.ConnectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        return conn;
    }

    private static bool IsInMemoryConnection(string connectionString) =>
        connectionString.Contains(":memory:", StringComparison.OrdinalIgnoreCase) ||
        connectionString.Contains("Mode=Memory", StringComparison.OrdinalIgnoreCase);

    private static LedgerEntry MapEntry(SqliteDataReader reader) =>
        new(
            EntryId: Guid.Parse(reader.GetString(0)),
            StreamId: reader.GetString(1),
            SequenceNumber: reader.GetInt64(2),
            TimestampUtc: DateTime.Parse(reader.GetString(3), CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind).ToUniversalTime(),
            EventType: reader.GetString(4),
            PayloadJson: reader.GetString(5),
            ContextSnapshotHash: reader.IsDBNull(6) ? null : reader.GetString(6),
            ActorId: reader.GetString(7),
            AuthoritySignature: reader.IsDBNull(8) ? null : reader.GetString(8),
            PreviousEntryHash: reader.GetString(9),
            EntryHash: reader.GetString(10));
}
