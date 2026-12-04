using System.Data;
using System.Text.RegularExpressions;
using Microsoft.Data.SqlClient;

namespace ImmutableLedger.SqlServer;

public sealed class SqlServerLedgerOptions
{
    private static readonly Regex SafeIdentifier = new("^[A-Za-z_][A-Za-z0-9_]*$", RegexOptions.Compiled);

    public required string ConnectionString { get; init; }
    public string SchemaName { get; init; } = "dbo";
    public string TableName { get; init; } = "LedgerEntries";
    public bool UseNativeSqlServerLedger { get; init; } = true;

    internal void Validate()
    {
        if (string.IsNullOrWhiteSpace(ConnectionString))
            throw new ArgumentException("ConnectionString must be non-empty.", nameof(ConnectionString));
        if (!SafeIdentifier.IsMatch(SchemaName))
            throw new ArgumentException($"Invalid SQL Server schema name '{SchemaName}'.", nameof(SchemaName));
        if (!SafeIdentifier.IsMatch(TableName))
            throw new ArgumentException($"Invalid SQL Server table name '{TableName}'.", nameof(TableName));
    }
}

public sealed class SqlServerImmutableLedgerStore : IImmutableLedgerStore
{
    private readonly SqlServerLedgerOptions _options;

    public SqlServerImmutableLedgerStore(SqlServerLedgerOptions options)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _options.Validate();
    }

    public SqlServerImmutableLedgerStore(string connectionString, bool useNativeSqlServerLedger = true)
        : this(new SqlServerLedgerOptions
        {
            ConnectionString = connectionString,
            UseNativeSqlServerLedger = useNativeSqlServerLedger
        })
    {
    }

    public string ProviderName => _options.UseNativeSqlServerLedger ? "SqlServerLedger" : "SqlServer";

    public string BuildInitializationSql()
    {
        var s = _options.SchemaName;
        var t = _options.TableName;
        var ledgerClause = _options.UseNativeSqlServerLedger
            ? "WITH (SYSTEM_VERSIONING = OFF, LEDGER = ON (APPEND_ONLY = ON))"
            : string.Empty;

        var ddl = $"""
            IF NOT EXISTS (SELECT 1 FROM sys.schemas WHERE name = N'{s}')
            BEGIN
                EXEC(N'CREATE SCHEMA [{s}]');
            END;

            IF OBJECT_ID(N'[{s}].[{t}]', N'U') IS NULL
            BEGIN
                CREATE TABLE [{s}].[{t}] (
                    EntryId             UNIQUEIDENTIFIER NOT NULL,
                    StreamId            NVARCHAR(256)    NOT NULL,
                    SequenceNumber      BIGINT           NOT NULL,
                    TimestampUtc        DATETIME2(7)     NOT NULL,
                    EventType           NVARCHAR(256)    NOT NULL,
                    PayloadJson         NVARCHAR(MAX)    NOT NULL,
                    ContextSnapshotHash NVARCHAR(128)    NULL,
                    ActorId             NVARCHAR(256)    NOT NULL,
                    AuthoritySignature  NVARCHAR(512)    NULL,
                    PreviousEntryHash   CHAR(80)         NOT NULL,
                    EntryHash           CHAR(64)         NOT NULL,
                    CONSTRAINT [PK_{t}] PRIMARY KEY CLUSTERED (StreamId ASC, SequenceNumber ASC),
                    CONSTRAINT [UQ_{t}_EntryId] UNIQUE NONCLUSTERED (EntryId)
                ) {ledgerClause};
            END;
            """;

        if (!_options.UseNativeSqlServerLedger)
        {
            ddl += $"""

                IF OBJECT_ID(N'[{s}].[TR_{t}_Immutable]', N'TR') IS NULL
                BEGIN
                    EXEC(N'
                        CREATE TRIGGER [{s}].[TR_{t}_Immutable]
                        ON [{s}].[{t}]
                        INSTEAD OF UPDATE, DELETE
                        AS
                        BEGIN
                            SET NOCOUNT ON;
                            THROW 51000, ''ImmutableLedger entries cannot be updated or deleted.'', 1;
                        END
                    ');
                END;
                """;
        }

        return ddl;
    }

    public async Task EnsureInitializedAsync(CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand(BuildInitializationSql(), conn);
        await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    public async Task AppendAsync(LedgerEntry entry, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(entry);
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);

        var sql = $"""
            INSERT INTO [{_options.SchemaName}].[{_options.TableName}] (
                EntryId, StreamId, SequenceNumber, TimestampUtc, EventType,
                PayloadJson, ContextSnapshotHash, ActorId, AuthoritySignature,
                PreviousEntryHash, EntryHash
            ) VALUES (
                @EntryId, @StreamId, @SequenceNumber, @TimestampUtc, @EventType,
                @PayloadJson, @ContextSnapshotHash, @ActorId, @AuthoritySignature,
                @PreviousEntryHash, @EntryHash
            );
            """;

        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.Add("@EntryId", SqlDbType.UniqueIdentifier).Value = entry.EntryId;
        cmd.Parameters.Add("@StreamId", SqlDbType.NVarChar, 256).Value = entry.StreamId;
        cmd.Parameters.Add("@SequenceNumber", SqlDbType.BigInt).Value = entry.SequenceNumber;
        cmd.Parameters.Add("@TimestampUtc", SqlDbType.DateTime2, 7).Value = entry.TimestampUtc.ToUniversalTime();
        cmd.Parameters.Add("@EventType", SqlDbType.NVarChar, 256).Value = entry.EventType;
        cmd.Parameters.Add("@PayloadJson", SqlDbType.NVarChar, -1).Value = entry.PayloadJson;
        cmd.Parameters.Add("@ContextSnapshotHash", SqlDbType.NVarChar, 128).Value = (object?)entry.ContextSnapshotHash ?? DBNull.Value;
        cmd.Parameters.Add("@ActorId", SqlDbType.NVarChar, 256).Value = entry.ActorId;
        cmd.Parameters.Add("@AuthoritySignature", SqlDbType.NVarChar, 512).Value = (object?)entry.AuthoritySignature ?? DBNull.Value;
        cmd.Parameters.Add("@PreviousEntryHash", SqlDbType.Char, 80).Value = entry.PreviousEntryHash;
        cmd.Parameters.Add("@EntryHash", SqlDbType.Char, 64).Value = entry.EntryHash;

        try
        {
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        catch (SqlException ex) when (ex.Number is 2601 or 2627)
        {
            throw new LedgerConcurrencyException(entry.StreamId, entry.SequenceNumber, innerException: ex);
        }
    }

    public async Task<LedgerEntry?> GetLatestEntryAsync(string streamId, CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        var sql = $"""
            SELECT TOP (1)
                EntryId, StreamId, SequenceNumber, TimestampUtc, EventType,
                PayloadJson, ContextSnapshotHash, ActorId, AuthoritySignature,
                PreviousEntryHash, EntryHash
            FROM [{_options.SchemaName}].[{_options.TableName}]
            WHERE StreamId = @StreamId
            ORDER BY SequenceNumber DESC;
            """;

        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.Add("@StreamId", SqlDbType.NVarChar, 256).Value = streamId;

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
        var topClause = maxCount.HasValue ? "TOP (@MaxCount)" : string.Empty;
        var sql = $"""
            SELECT {topClause}
                EntryId, StreamId, SequenceNumber, TimestampUtc, EventType,
                PayloadJson, ContextSnapshotHash, ActorId, AuthoritySignature,
                PreviousEntryHash, EntryHash
            FROM [{_options.SchemaName}].[{_options.TableName}]
            WHERE StreamId = @StreamId AND SequenceNumber >= @FromSequence
            ORDER BY SequenceNumber ASC;
            """;

        await using var cmd = new SqlCommand(sql, conn);
        cmd.Parameters.Add("@StreamId", SqlDbType.NVarChar, 256).Value = streamId;
        cmd.Parameters.Add("@FromSequence", SqlDbType.BigInt).Value = fromSequenceNumber;
        if (maxCount.HasValue)
        {
            cmd.Parameters.Add("@MaxCount", SqlDbType.Int).Value = maxCount.Value;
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
            SELECT DISTINCT StreamId
            FROM [{_options.SchemaName}].[{_options.TableName}]
            ORDER BY StreamId ASC;
            """;

        await using var cmd = new SqlCommand(sql, conn);
        var streams = new List<string>();
        await using var reader = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await reader.ReadAsync(ct).ConfigureAwait(false))
        {
            streams.Add(reader.GetString(0));
        }

        return streams;
    }

    public async Task<string?> GenerateDatabaseLedgerDigestAsync(CancellationToken ct = default)
    {
        await using var conn = await OpenConnectionAsync(ct).ConfigureAwait(false);
        await using var cmd = new SqlCommand("EXEC sys.sp_generate_database_ledger_digest;", conn);
        var result = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        return result as string;
    }

    private async Task<SqlConnection> OpenConnectionAsync(CancellationToken ct)
    {
        var conn = new SqlConnection(_options.ConnectionString);
        await conn.OpenAsync(ct).ConfigureAwait(false);
        return conn;
    }

    private static LedgerEntry MapEntry(SqlDataReader reader) =>
        new(
            EntryId: reader.GetGuid(0),
            StreamId: reader.GetString(1),
            SequenceNumber: reader.GetInt64(2),
            TimestampUtc: DateTime.SpecifyKind(reader.GetDateTime(3), DateTimeKind.Utc),
            EventType: reader.GetString(4),
            PayloadJson: reader.GetString(5),
            ContextSnapshotHash: reader.IsDBNull(6) ? null : reader.GetString(6),
            ActorId: reader.GetString(7),
            AuthoritySignature: reader.IsDBNull(8) ? null : reader.GetString(8),
            PreviousEntryHash: reader.GetString(9).TrimEnd(),
            EntryHash: reader.GetString(10).TrimEnd());
}
