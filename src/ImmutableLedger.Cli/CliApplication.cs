using System.Reflection;
using System.Text;
using System.Text.Json;
using ImmutableLedger.Hashing;
using ImmutableLedger.Security;

namespace ImmutableLedger.Cli;

/// <summary>
/// Deterministic report produced by the offline <c>immutable-ledger verify</c> command.
/// </summary>
/// <param name="FilePath">Resolved path of the verified JSONL bundle.</param>
/// <param name="IsValid"><see langword="true"/> if every checked stream, hash link, and required signature passed verification.</param>
/// <param name="TotalStreams">Number of streams verified.</param>
/// <param name="TotalEntries">Total number of entries verified across all checked streams.</param>
/// <param name="SignaturesVerified">Total number of cryptographic signatures verified.</param>
/// <param name="ParseErrors">Any malformed JSONL lines encountered while reading the file.</param>
/// <param name="Streams">Per-stream verification details.</param>
public sealed record CliVerificationReport(
    string FilePath,
    bool IsValid,
    int TotalStreams,
    long TotalEntries,
    long SignaturesVerified,
    IReadOnlyList<string> ParseErrors,
    IReadOnlyList<CliStreamVerificationReport> Streams);

/// <summary>
/// Per-stream verification details included in <see cref="CliVerificationReport"/>.
/// </summary>
/// <param name="StreamId">Logical stream identifier.</param>
/// <param name="IsValid"><see langword="true"/> if the stream hash chain and all verified signatures are valid.</param>
/// <param name="EntriesVerified">Number of entries checked in this stream.</param>
/// <param name="LatestHash">Latest entry hash in the stream, or <see cref="LedgerConstants.GenesisHash"/> when empty.</param>
/// <param name="SignaturesVerified">Number of signatures verified in this stream.</param>
/// <param name="ChainIssues">Hash-chain and sequence integrity violations.</param>
/// <param name="SignatureIssues">Cryptographic signature verification failures.</param>
public sealed record CliStreamVerificationReport(
    string StreamId,
    bool IsValid,
    long EntriesVerified,
    string LatestHash,
    long SignaturesVerified,
    IReadOnlyList<LedgerVerificationIssue> ChainIssues,
    IReadOnlyList<CliSignatureIssue> SignatureIssues);

/// <summary>
/// Describes a signature verification failure on a specific ledger entry.
/// </summary>
/// <param name="StreamId">Logical stream identifier.</param>
/// <param name="SequenceNumber">Sequence number of the offending entry.</param>
/// <param name="EntryId">Unique identifier of the offending entry.</param>
/// <param name="Algorithm">Signature algorithm identifier, if parsed.</param>
/// <param name="KeyId">Signing key identifier, if parsed.</param>
/// <param name="Message">Diagnostic failure description.</param>
public sealed record CliSignatureIssue(
    string StreamId,
    long SequenceNumber,
    Guid EntryId,
    string? Algorithm,
    string? KeyId,
    string Message);

/// <summary>
/// Entry point for the standalone offline <c>immutable-ledger</c> auditor CLI.
/// </summary>
public static class CliApplication
{
    private static readonly JsonSerializerOptions ReadJsonOptions = new(JsonSerializerDefaults.Web);
    private static readonly JsonSerializerOptions OutputJsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true
    };

    /// <summary>
    /// Executes the CLI with the specified arguments and output writers.
    /// Returns exit code <c>0</c> on verification success, <c>1</c> on verification failure, and <c>2</c> on usage/argument errors.
    /// </summary>
    /// <param name="args">Command-line arguments.</param>
    /// <param name="stdout">Standard output writer.</param>
    /// <param name="stderr">Standard error writer.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>Process exit code (<c>0</c> = valid, <c>1</c> = invalid/failed, <c>2</c> = usage error).</returns>
    public static async Task<int> RunAsync(
        string[] args,
        TextWriter stdout,
        TextWriter stderr,
        CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(stdout);
        ArgumentNullException.ThrowIfNull(stderr);

        if (args.Length == 0 || IsHelpFlag(args[0]))
        {
            WriteUsage(stdout);
            return 0;
        }

        if (string.Equals(args[0], "--version", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(args[0], "-v", StringComparison.OrdinalIgnoreCase))
        {
            var version = Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "0.7.0";
            await stdout.WriteLineAsync($"immutable-ledger {version}").ConfigureAwait(false);
            return 0;
        }

        if (!string.Equals(args[0], "verify", StringComparison.OrdinalIgnoreCase))
        {
            await stderr.WriteLineAsync($"Unknown command '{args[0]}'. Expected 'verify'.").ConfigureAwait(false);
            WriteUsage(stderr);
            return 2;
        }

        if (!TryParseVerifyOptions(args[1..], out var options, out var parseError))
        {
            if (parseError == "__HELP__")
            {
                WriteUsage(stdout);
                return 0;
            }

            await stderr.WriteLineAsync($"Argument error: {parseError}").ConfigureAwait(false);
            return 2;
        }

        if (!File.Exists(options!.FilePath))
        {
            await stderr.WriteLineAsync($"File not found: '{options.FilePath}'.").ConfigureAwait(false);
            return 1;
        }

        var verification = await VerifyJsonlFileAsync(options, ct).ConfigureAwait(false);
        var report = verification.Report;

        string outputText;
        switch (options.OutputFormat)
        {
            case CliOutputFormat.Json:
                outputText = JsonSerializer.Serialize(report, OutputJsonOptions);
                break;
            case CliOutputFormat.Html:
                outputText = HtmlReportRenderer.Render(report, verification.EntriesByStream, verification.FactStatesByStream);
                break;
            default:
                var sw = new StringWriter();
                WriteHumanReport(sw, report);
                outputText = sw.ToString();
                break;
        }

        if (!string.IsNullOrWhiteSpace(options.OutputPath))
        {
            var resolvedOut = Path.GetFullPath(options.OutputPath);
            var outDir = Path.GetDirectoryName(resolvedOut);
            if (!string.IsNullOrEmpty(outDir))
            {
                Directory.CreateDirectory(outDir);
            }

            await File.WriteAllTextAsync(resolvedOut, outputText, Encoding.UTF8, ct).ConfigureAwait(false);
            await stdout.WriteLineAsync($"Status: {(report.IsValid ? "PASS" : "FAIL")} | Report written to '{resolvedOut}'").ConfigureAwait(false);
        }
        else
        {
            await stdout.WriteLineAsync(outputText.TrimEnd('\r', '\n')).ConfigureAwait(false);
        }

        return report.IsValid ? 0 : 1;
    }

    private static async Task<VerificationExecution> VerifyJsonlFileAsync(VerifyCommandOptions options, CancellationToken ct)
    {
        var fullPath = Path.GetFullPath(options.FilePath);
        var entries = new List<LedgerEntry>();
        var parseErrors = new List<string>();

        await using (var stream = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 4096, useAsync: true))
        using (var reader = new StreamReader(stream, Encoding.UTF8))
        {
            var lineNumber = 0;
            string? line;
            while ((line = await reader.ReadLineAsync(ct).ConfigureAwait(false)) is not null)
            {
                lineNumber++;
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                try
                {
                    var entry = JsonSerializer.Deserialize<LedgerEntry>(line, ReadJsonOptions);
                    if (entry is null)
                    {
                        parseErrors.Add($"Line {lineNumber}: Deserialized to null LedgerEntry.");
                        continue;
                    }

                    entries.Add(entry);
                }
                catch (JsonException ex)
                {
                    parseErrors.Add($"Line {lineNumber}: Invalid JSON ({ex.Message}).");
                }
            }
        }

        var verifiers = BuildVerifiers(options);
        var checkSignatures = options.RequireSignatures || verifiers.Count > 0;
        ILedgerHashProvider hashProvider = Sha256LedgerHashProvider.Default;

        var grouped = entries
            .Where(e => options.StreamFilter is null || string.Equals(e.StreamId, options.StreamFilter, StringComparison.Ordinal))
            .GroupBy(e => e.StreamId, StringComparer.Ordinal)
            .OrderBy(g => g.Key, StringComparer.Ordinal)
            .ToList();

        var streamReports = new List<CliStreamVerificationReport>(grouped.Count);
        var entriesByStream = new Dictionary<string, IReadOnlyList<LedgerEntry>>(grouped.Count, StringComparer.Ordinal);
        var factStatesByStream = new Dictionary<string, LedgerStreamFactState>(grouped.Count, StringComparer.Ordinal);
        long totalEntries = 0;
        long totalSignaturesVerified = 0;

        foreach (var group in grouped)
        {
            var streamId = group.Key;
            var ordered = group.OrderBy(e => e.SequenceNumber).ToList();
            entriesByStream[streamId] = ordered;
            factStatesByStream[streamId] = LedgerFactLifecycle.ResolveStreamState(ordered);
            var chainIssues = new List<LedgerVerificationIssue>();
            var signatureIssues = new List<CliSignatureIssue>();

            var expectedSequence = 1L;
            var expectedPreviousHash = LedgerConstants.GenesisHash;
            var latestHash = LedgerConstants.GenesisHash;
            long streamSigsVerified = 0;

            foreach (var entry in ordered)
            {
                if (entry.SequenceNumber != expectedSequence)
                {
                    chainIssues.Add(new LedgerVerificationIssue(
                        streamId,
                        entry.SequenceNumber,
                        entry.EntryId,
                        LedgerVerificationIssueKind.SequenceGap,
                        $"Expected sequence {expectedSequence} but found {entry.SequenceNumber}."));
                }

                if (!string.Equals(entry.PreviousEntryHash, expectedPreviousHash, StringComparison.Ordinal))
                {
                    chainIssues.Add(new LedgerVerificationIssue(
                        streamId,
                        entry.SequenceNumber,
                        entry.EntryId,
                        LedgerVerificationIssueKind.BrokenPreviousHash,
                        $"PreviousEntryHash mismatch at sequence {entry.SequenceNumber}."));
                }

                var recomputed = hashProvider.ComputeHash(entry);
                if (!string.Equals(recomputed, entry.EntryHash, StringComparison.Ordinal))
                {
                    chainIssues.Add(new LedgerVerificationIssue(
                        streamId,
                        entry.SequenceNumber,
                        entry.EntryId,
                        LedgerVerificationIssueKind.InvalidEntryHash,
                        $"Payload or metadata tampering detected at sequence {entry.SequenceNumber}: stored hash does not match recomputed SHA-256."));
                }

                if (checkSignatures)
                {
                    var hasSignature = !string.IsNullOrWhiteSpace(entry.AuthoritySignature);
                    if (!hasSignature)
                    {
                        if (options.RequireSignatures)
                        {
                            signatureIssues.Add(new CliSignatureIssue(
                                streamId,
                                entry.SequenceNumber,
                                entry.EntryId,
                                null,
                                null,
                                "Missing required AuthoritySignature."));
                        }
                    }
                    else if (!LedgerSignatureEnvelope.TryParse(entry.AuthoritySignature, out var envelope) || envelope is null)
                    {
                        if (options.RequireSignatures)
                        {
                            signatureIssues.Add(new CliSignatureIssue(
                                streamId,
                                entry.SequenceNumber,
                                entry.EntryId,
                                null,
                                null,
                                "AuthoritySignature is not in canonical '<algorithm>:<keyId>:<base64>' format."));
                        }
                    }
                    else if (!verifiers.TryGetValue(envelope.Algorithm, out var verifier))
                    {
                        signatureIssues.Add(new CliSignatureIssue(
                            streamId,
                            entry.SequenceNumber,
                            entry.EntryId,
                            envelope.Algorithm,
                            envelope.KeyId,
                            $"No public key configured for algorithm '{envelope.Algorithm}'."));
                    }
                    else
                    {
                        var sigResult = await verifier.VerifyEntryAsync(entry, ct).ConfigureAwait(false);
                        streamSigsVerified++;
                        if (!sigResult.IsValid)
                        {
                            signatureIssues.Add(new CliSignatureIssue(
                                streamId,
                                entry.SequenceNumber,
                                entry.EntryId,
                                envelope.Algorithm,
                                envelope.KeyId,
                                sigResult.FailureReason ?? "Signature verification failed."));
                        }
                    }
                }

                expectedSequence = entry.SequenceNumber + 1;
                expectedPreviousHash = entry.EntryHash;
                latestHash = entry.EntryHash;
            }

            totalEntries += ordered.Count;
            totalSignaturesVerified += streamSigsVerified;

            streamReports.Add(new CliStreamVerificationReport(
                StreamId: streamId,
                IsValid: chainIssues.Count == 0 && signatureIssues.Count == 0,
                EntriesVerified: ordered.Count,
                LatestHash: latestHash,
                SignaturesVerified: streamSigsVerified,
                ChainIssues: chainIssues,
                SignatureIssues: signatureIssues));
        }

        if (options.StreamFilter is not null && streamReports.Count == 0)
        {
            parseErrors.Add($"Stream '{options.StreamFilter}' was not found in '{fullPath}'.");
        }

        var isValid = parseErrors.Count == 0 && streamReports.All(s => s.IsValid);
        var report = new CliVerificationReport(
            FilePath: fullPath,
            IsValid: isValid,
            TotalStreams: streamReports.Count,
            TotalEntries: totalEntries,
            SignaturesVerified: totalSignaturesVerified,
            ParseErrors: parseErrors,
            Streams: streamReports);

        return new VerificationExecution(report, entriesByStream, factStatesByStream);
    }

    private static Dictionary<string, ILedgerSignatureVerifier> BuildVerifiers(VerifyCommandOptions options)
    {
        var ed25519Keys = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        var ecdsaKeysByAlg = new Dictionary<string, Dictionary<string, byte[]>>(StringComparer.OrdinalIgnoreCase);

        foreach (var spec in options.Keys)
        {
            if (string.Equals(spec.Algorithm, Ed25519SignatureVerifier.AlgorithmName, StringComparison.OrdinalIgnoreCase))
            {
                ed25519Keys[spec.KeyId] = spec.PublicKeyBytes;
            }
            else
            {
                if (!ecdsaKeysByAlg.TryGetValue(spec.Algorithm, out var map))
                {
                    map = new Dictionary<string, byte[]>(StringComparer.Ordinal);
                    ecdsaKeysByAlg[spec.Algorithm] = map;
                }

                map[spec.KeyId] = spec.PublicKeyBytes;
            }
        }

        var verifiers = new Dictionary<string, ILedgerSignatureVerifier>(StringComparer.OrdinalIgnoreCase);
        if (ed25519Keys.Count > 0)
        {
            verifiers[Ed25519SignatureVerifier.AlgorithmName] = new Ed25519SignatureVerifier(ed25519Keys);
        }

        foreach (var kvp in ecdsaKeysByAlg)
        {
            verifiers[kvp.Key] = new EcdsaSignatureVerifier(kvp.Value, kvp.Key);
        }

        return verifiers;
    }

    private static bool TryParseVerifyOptions(string[] args, out VerifyCommandOptions? options, out string? error)
    {
        options = null;
        error = null;

        string? filePath = null;
        string? streamFilter = null;
        string? outputPath = null;
        var outputFormat = CliOutputFormat.Human;
        var requireSignatures = false;
        var keys = new List<PublicKeySpec>();

        for (var i = 0; i < args.Length; i++)
        {
            var arg = args[i];
            if (IsHelpFlag(arg))
            {
                error = "__HELP__";
                return false;
            }

            switch (arg)
            {
                case "--file":
                case "-f":
                    if (!TryConsumeValue(args, ref i, arg, out filePath, out error)) return false;
                    break;
                case "--stream":
                case "-s":
                    if (!TryConsumeValue(args, ref i, arg, out streamFilter, out error)) return false;
                    break;
                case "--out":
                case "-o":
                    if (!TryConsumeValue(args, ref i, arg, out outputPath, out error)) return false;
                    break;
                case "--format":
                    if (!TryConsumeValue(args, ref i, arg, out var format, out error)) return false;
                    if (string.Equals(format, "json", StringComparison.OrdinalIgnoreCase))
                    {
                        outputFormat = CliOutputFormat.Json;
                    }
                    else if (string.Equals(format, "html", StringComparison.OrdinalIgnoreCase))
                    {
                        outputFormat = CliOutputFormat.Html;
                    }
                    else if (string.Equals(format, "human", StringComparison.OrdinalIgnoreCase))
                    {
                        outputFormat = CliOutputFormat.Human;
                    }
                    else
                    {
                        error = $"Unsupported --format value '{format}'. Expected 'human', 'json', or 'html'.";
                        return false;
                    }

                    break;
                case "--json":
                    outputFormat = CliOutputFormat.Json;
                    break;
                case "--html":
                    outputFormat = CliOutputFormat.Html;
                    break;
                case "--require-signatures":
                    requireSignatures = true;
                    break;
                case "--key":
                case "-k":
                    if (!TryConsumeValue(args, ref i, arg, out var keyArg, out error)) return false;
                    if (!TryParseKeySpec(keyArg!, isFilePath: false, out var inlineSpec, out error)) return false;
                    keys.Add(inlineSpec!);
                    break;
                case "--key-file":
                    if (!TryConsumeValue(args, ref i, arg, out var keyFileArg, out error)) return false;
                    if (!TryParseKeySpec(keyFileArg!, isFilePath: true, out var fileSpec, out error)) return false;
                    keys.Add(fileSpec!);
                    break;
                default:
                    error = $"Unrecognized option '{arg}'.";
                    return false;
            }
        }

        if (string.IsNullOrWhiteSpace(filePath))
        {
            error = "Missing required option '--file <bundle.jsonl>'.";
            return false;
        }

        options = new VerifyCommandOptions(filePath, streamFilter, outputPath, outputFormat, requireSignatures, keys);
        return true;
    }

    private static bool TryParseKeySpec(string raw, bool isFilePath, out PublicKeySpec? spec, out string? error)
    {
        spec = null;
        error = null;

        var firstColon = raw.IndexOf(':');
        if (firstColon <= 0)
        {
            error = $"Invalid key specification '{raw}'. Expected '<algorithm>:<keyId>:<{(isFilePath ? "path" : "base64OrHex")}>'.";
            return false;
        }

        var secondColon = raw.IndexOf(':', firstColon + 1);
        if (secondColon <= firstColon + 1 || secondColon >= raw.Length - 1)
        {
            error = $"Invalid key specification '{raw}'. Expected '<algorithm>:<keyId>:<{(isFilePath ? "path" : "base64OrHex")}>'.";
            return false;
        }

        var algorithm = raw[..firstColon].Trim().ToLowerInvariant();
        var keyId = raw[(firstColon + 1)..secondColon].Trim();
        var value = raw[(secondColon + 1)..].Trim();

        if (algorithm is not (Ed25519SignatureVerifier.AlgorithmName
            or EcdsaSignatureVerifier.P256AlgorithmName
            or EcdsaSignatureVerifier.P384AlgorithmName
            or EcdsaSignatureVerifier.P521AlgorithmName))
        {
            error = $"Unsupported key algorithm '{algorithm}'. Supported: ed25519, ecdsa-p256, ecdsa-p384, ecdsa-p521.";
            return false;
        }

        byte[] keyBytes;
        try
        {
            if (isFilePath)
            {
                if (!File.Exists(value))
                {
                    error = $"Key file not found: '{value}'.";
                    return false;
                }

                var content = File.ReadAllText(value, Encoding.UTF8).Trim();
                if (content.Contains("BEGIN PUBLIC KEY", StringComparison.Ordinal))
                {
                    keyBytes = EcdsaSignatureVerifier.ImportPublicKeyFromPem(content);
                }
                else
                {
                    keyBytes = DecodeKeyMaterial(content);
                }
            }
            else
            {
                keyBytes = DecodeKeyMaterial(value);
            }
        }
        catch (Exception ex)
        {
            error = $"Failed to decode public key for '{algorithm}:{keyId}': {ex.Message}";
            return false;
        }

        if (algorithm == Ed25519SignatureVerifier.AlgorithmName && keyBytes.Length != Ed25519SignatureVerifier.KeySizeBytes)
        {
            error = $"Ed25519 public key for '{keyId}' must be 32 bytes (decoded {keyBytes.Length} bytes).";
            return false;
        }

        spec = new PublicKeySpec(algorithm, keyId, keyBytes);
        return true;
    }

    private static byte[] DecodeKeyMaterial(string material)
    {
        var trimmed = material.Trim();
        if (trimmed.Length == 64 && trimmed.All(Uri.IsHexDigit))
        {
            return Convert.FromHexString(trimmed);
        }

        return Convert.FromBase64String(trimmed);
    }

    private static bool TryConsumeValue(string[] args, ref int index, string flag, out string? value, out string? error)
    {
        if (index + 1 >= args.Length)
        {
            value = null;
            error = $"Option '{flag}' requires a value.";
            return false;
        }

        value = args[++index];
        error = null;
        return true;
    }

    private static bool IsHelpFlag(string arg) =>
        string.Equals(arg, "--help", StringComparison.OrdinalIgnoreCase)
        || string.Equals(arg, "-h", StringComparison.OrdinalIgnoreCase)
        || string.Equals(arg, "help", StringComparison.OrdinalIgnoreCase);

    private static void WriteHumanReport(TextWriter writer, CliVerificationReport report)
    {
        writer.WriteLine($"Status:     {(report.IsValid ? "PASS" : "FAIL")}");
        writer.WriteLine($"File:       {report.FilePath}");
        writer.WriteLine($"Streams:    {report.TotalStreams}");
        writer.WriteLine($"Entries:    {report.TotalEntries}");
        writer.WriteLine($"Signatures: {report.SignaturesVerified} verified");

        if (report.ParseErrors.Count > 0)
        {
            writer.WriteLine();
            writer.WriteLine("Parse Errors:");
            foreach (var err in report.ParseErrors)
            {
                writer.WriteLine($"  - {err}");
            }
        }

        foreach (var stream in report.Streams)
        {
            writer.WriteLine();
            writer.WriteLine($"Stream '{stream.StreamId}': {(stream.IsValid ? "VALID" : "INVALID")} ({stream.EntriesVerified} entries, head={stream.LatestHash})");
            foreach (var issue in stream.ChainIssues)
            {
                writer.WriteLine($"  [CHAIN:{issue.Kind}] seq={issue.SequenceNumber} id={issue.EntryId}: {issue.Message}");
            }

            foreach (var sigIssue in stream.SignatureIssues)
            {
                writer.WriteLine($"  [SIGNATURE] seq={sigIssue.SequenceNumber} id={sigIssue.EntryId}: {sigIssue.Message}");
            }
        }
    }

    private static void WriteUsage(TextWriter writer)
    {
        writer.WriteLine("ImmutableLedger Offline Auditor CLI (v1 SHA-256 + Ed25519/ECDSA)");
        writer.WriteLine();
        writer.WriteLine("Usage:");
        writer.WriteLine("  immutable-ledger verify --file <bundle.jsonl> [options]");
        writer.WriteLine();
        writer.WriteLine("Options:");
        writer.WriteLine("  -f, --file <path>                 Path to the JSONL ledger export file (required).");
        writer.WriteLine("  -s, --stream <streamId>           Verify only the specified stream.");
        writer.WriteLine("      --format <human|json|html>    Output format (default: human).");
        writer.WriteLine("      --json                        Shorthand for --format json.");
        writer.WriteLine("      --html                        Shorthand for --format html.");
        writer.WriteLine("  -o, --out <path>                  Write the verification report to a file instead of stdout.");
        writer.WriteLine("  -k, --key <alg:keyId:base64|hex>  Trusted public key (repeatable; ed25519, ecdsa-p256, ecdsa-p384, ecdsa-p521).");
        writer.WriteLine("      --key-file <alg:keyId:path>   Trusted public key loaded from a PEM, Base64, or hex file (repeatable).");
        writer.WriteLine("      --require-signatures          Fail closed if any entry lacks a valid verified signature.");
        writer.WriteLine("  -v, --version                     Display CLI version.");
        writer.WriteLine("  -h, --help                        Display this help text.");
    }

    private enum CliOutputFormat
    {
        Human,
        Json,
        Html
    }

    private sealed record PublicKeySpec(string Algorithm, string KeyId, byte[] PublicKeyBytes);

    private sealed record VerificationExecution(
        CliVerificationReport Report,
        IReadOnlyDictionary<string, IReadOnlyList<LedgerEntry>> EntriesByStream,
        IReadOnlyDictionary<string, LedgerStreamFactState> FactStatesByStream);

    private sealed record VerifyCommandOptions(
        string FilePath,
        string? StreamFilter,
        string? OutputPath,
        CliOutputFormat OutputFormat,
        bool RequireSignatures,
        IReadOnlyList<PublicKeySpec> Keys);
}
