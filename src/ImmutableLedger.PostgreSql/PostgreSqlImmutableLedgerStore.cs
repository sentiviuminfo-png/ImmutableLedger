using System.Text.RegularExpressions;
using Npgsql;

namespace ImmutableLedger.PostgreSql;

public sealed class PostgreSqlLedgerOptions
{
    private static readonly Regex SafeIdentifier = new("^[A-Za-z_][A-Za-z0-9_]*$", RegexOptions.Compiled);

    public required string ConnectionString { get; init; }
    public string SchemaName { get; init; } = "public";
    public string TableName { get; init; } = "ledger_entries";
    public bool EnforceImmutabilityTriggers { get; init; } = true;

    internal void Validate()
    {
        if (string.IsNullOrWhiteSpace(ConnectionString))
            throw new ArgumentException("ConnectionString must be non-empty.", nameof(ConnectionString));
        if (!SafeIdentifier.IsMatch(SchemaName))
            throw new ArgumentException($"Invalid PostgreSQL schema name '{SchemaName}'.", nameof(SchemaName));
        if (!SafeIdentifier.IsMatch(TableName))
            throw new ArgumentException($"Invalid PostgreSQL table name '{TableName}'.", nameof(TableName));
    }
}

public sealed class PostgreSqlImmutableLedgerStore : IImmutableLedgerStore
{
    private readonly PostgreSqlLedgerOptions _options;

    public PostgreSqlImmutableLedgerStore(PostgreSqlLedgerOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _options.Validate();
    }

    public PostgreSqlImmutableLedgerStore(string connectionString)
        : this(new PostgreSqlLedgerOptions { ConnectionString = connectionString })
    {
    }

    public string ProviderName => "PostgreSQL";

    public string BuildInitializationSql()
    {
        var s = _options.SchemaName;
        var t = _options.TableName;

        var ddl = $"""
            CREATE SCHEMA IF NOT EXISTS "{s}";

            CREATE TABLE IF NOT EXISTS "{s}"."{t}" (
                entry_id              UUID         NOT NULL UNIQUE,
                stream_id             TEXT         NOT NULL,
                sequence_number       BIGINT       NOT NULL,
                timestamp_utc         TIMESTAMPTZ  NOT NULL,
                timestamp_ticks       BIGINT       NOT NULL,
                event_type            TEXT         NOT NULL,
                payload_json          TEXT         NOT NULL,
                context_snapshot_hash TEXT         NULL,
                actor_id              TEXT         NOT NULL,
                authority_signature   TEXT         NULL,
                previous_entry_hash   TEXT         NOT NULL,
                entry_hash            TEXT         NOT NULL,
                PRIMARY KEY (stream_id, sequence_number)
            );
            """;

        if (_options.EnforceImmutabilityTriggers)
        {
            ddl += $"""

                CREATE OR REPLACE FUNCTION "{s}"."fn_{t}_block_mutation"()
                RETURNS trigger AS $$
                BEGIN
                    RAISE EXCEPTION 'ImmutableLedger entries cannot be updated or deleted.'
                        USING ERRCODE = '42501';
                END;
                $$ LANGUAGE plpgsql;

                DROP TRIGGER IF EXISTS "trg_{t}_immutable" ON "{s}"."{t}";
                CREATE TRIGGER "trg_{t}_immutable"
                BEFORE UPDATE OR DELETE ON "{s}"."{t}"
                FOR EACH ROW EXECUTE FUNCTION "{s}"."fn_{t}_block_mutation"();
                """;
        }

        return ddl;
    }

    public async Task EnsureInitializedAsync(CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = new NpgsqlCommand(BuildInitializationSql(), conn);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task AppendAsync(LedgerEntry entry, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);

        var sql = $"""
            INSERT INTO "{_options.SchemaName}"."{_options.TableName}" (
                entry_id, stream_id, sequence_number, timestamp_utc, timestamp_ticks, event_type,
                payload_json, context_snapshot_hash, actor_id, authority_signature,
                previous_entry_hash, entry_hash
            ) VALUES (
                @entry_id, @stream_id, @sequence_number, @timestamp_utc, @timestamp_ticks, @event_type,
                @payload_json, @context_snapshot_hash, @actor_id, @authority_signature,
                @previous_entry_hash, @entry_hash
            );
            """;

        var utc = entry.TimestampUtc.ToUniversalTime();
        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("entry_id", entry.EntryId);
        cmd.Parameters.AddWithValue("stream_id", entry.StreamId);
        cmd.Parameters.AddWithValue("sequence_number", entry.SequenceNumber);
        cmd.Parameters.AddWithValue("timestamp_utc", utc);
        cmd.Parameters.AddWithValue("timestamp_ticks", utc.Ticks);
        cmd.Parameters.AddWithValue("event_type", entry.EventType);
        cmd.Parameters.AddWithValue("payload_json", entry.PayloadJson);
        cmd.Parameters.AddWithValue("context_snapshot_hash", (object?)entry.ContextSnapshotHash ?? DBNull.Value);
        cmd.Parameters.AddWithValue("actor_id", entry.ActorId);
        cmd.Parameters.AddWithValue("authority_signature", (object?)entry.AuthoritySignature ?? DBNull.Value);
        cmd.Parameters.AddWithValue("previous_entry_hash", entry.PreviousEntryHash);
        cmd.Parameters.AddWithValue("entry_hash", entry.EntryHash);

        try
        {
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            throw new LedgerConcurrencyException(entry.StreamId, entry.SequenceNumber, innerException: ex);
        }
    }

    public async Task<LedgerEntry?> GetLatestEntryAsync(string streamId, CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        var sql = $"""
            SELECT entry_id, stream_id, sequence_number, timestamp_ticks, event_type,
                   payload_json, context_snapshot_hash, actor_id, authority_signature,
                   previous_entry_hash, entry_hash
            FROM "{_options.SchemaName}"."{_options.TableName}"
            WHERE stream_id = @stream_id
            ORDER BY sequence_number DESC
            LIMIT 1;
            """;

        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("stream_id", streamId);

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
        var limitClause = maxCount.HasValue ? "LIMIT @max_count" : string.Empty;
        var sql = $"""
            SELECT entry_id, stream_id, sequence_number, timestamp_ticks, event_type,
                   payload_json, context_snapshot_hash, actor_id, authority_signature,
                   previous_entry_hash, entry_hash
            FROM "{_options.SchemaName}"."{_options.TableName}"
            WHERE stream_id = @stream_id AND sequence_number >= @from_seq
            ORDER BY sequence_number ASC
            {limitClause};
            """;

        await using var cmd = new NpgsqlCommand(sql, conn);
        cmd.Parameters.AddWithValue("stream_id", streamId);
        cmd.Parameters.AddWithValue("from_seq", fromSequenceNumber);
        if (maxCount.HasValue)
        {
            cmd.Parameters.AddWithValue("max_count", maxCount.Value);
        }

        var entries = new List<LedgerEntry>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            entries.Add(MapEntry(reader));
        }

        return entries;
    }

    public async Task<IReadOnlyList<string>> ListStreamsAsync(CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        var sql = $"""
            SELECT DISTINCT stream_id
            FROM "{_options.SchemaName}"."{_options.TableName}"
            ORDER BY stream_id ASC;
            """;

        await using var cmd = new NpgsqlCommand(sql, conn);
        var streams = new List<string>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            streams.Add(reader.GetString(0));
        }

        return streams;
    }

    private async Task<NpgsqlConnection> OpenConnectionAsync(CancellationToken ct)
    {
        var conn = new NpgsqlConnection(_options.ConnectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        return conn;
    }

    private static LedgerEntry MapEntry(NpgsqlDataReader reader) =>
        new(
            EntryId: reader.GetGuid(0),
            StreamId: reader.GetString(1),
            SequenceNumber: reader.GetInt64(2),
            TimestampUtc: new DateTime(reader.GetInt64(3), DateTimeKind.Utc),
            EventType: reader.GetString(4),
            PayloadJson: reader.GetString(5),
            ContextSnapshotHash: reader.IsDBNull(6) ? null : reader.GetString(6),
            ActorId: reader.GetString(7),
            AuthoritySignature: reader.IsDBNull(8) ? null : reader.GetString(8),
            PreviousEntryHash: reader.GetString(9),
            EntryHash: reader.GetString(10));
}
