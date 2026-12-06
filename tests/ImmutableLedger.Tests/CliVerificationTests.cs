using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using ImmutableLedger.Cli;
using ImmutableLedger.Security;
using ImmutableLedger.Stores;
using Xunit;

namespace ImmutableLedger.Tests;

/// <summary>
/// End-to-end tests for the standalone offline auditor CLI (<c>immutable-ledger verify</c>)
/// against clean, signed, and tampered JSONL ledger bundles.
/// </summary>
public sealed class CliVerificationTests
{
    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    [Fact]
    public async Task CliVerify_CleanMultiStreamJsonl_ReturnsZeroAndDeterministicJsonReport()
    {
        var tempFile = CreateTempFilePath(".jsonl");
        try
        {
            var store = new JsonlImmutableLedgerStore(tempFile);
            var ledger = new ImmutableLedgerClient(store);

            await ledger.AppendAsync("order:sg-1001", "OrderCreated", new { Total = 1200.50m, Currency = "SGD" }, "svc-orders");
            await ledger.AppendAsync("order:sg-1001", "OrderApproved", new { Approver = "cfo@company.sg" }, "svc-approvals");
            await ledger.AppendAsync("agent:mcp-42", "ToolInvoked", new { Tool = "fetch_balance" }, "gateway-01");

            var stdout = new StringWriter();
            var stderr = new StringWriter();
            var exitCode = await CliApplication.RunAsync(["verify", "--file", tempFile, "--json"], stdout, stderr);

            Assert.Equal(0, exitCode);
            Assert.Equal(string.Empty, stderr.ToString());

            var report = JsonSerializer.Deserialize<CliVerificationReport>(stdout.ToString(), JsonOptions);
            Assert.NotNull(report);
            Assert.True(report.IsValid);
            Assert.Equal(2, report.TotalStreams);
            Assert.Equal(3, report.TotalEntries);
            Assert.Empty(report.ParseErrors);
            Assert.All(report.Streams, s => Assert.True(s.IsValid));
        }
        finally
        {
            TryDeleteFile(tempFile);
        }
    }

    [Fact]
    public async Task CliVerify_TamperedPayloadAndDeletedEntry_ReturnsOneWithIssues()
    {
        var tempFile = CreateTempFilePath(".jsonl");
        try
        {
            var store = new JsonlImmutableLedgerStore(tempFile);
            var ledger = new ImmutableLedgerClient(store);

            await ledger.AppendAsync("audit:tamper", "Step1", new { Amount = 100 }, "actor-1");
            await ledger.AppendAsync("audit:tamper", "Step2", new { Amount = 200 }, "actor-1");
            await ledger.AppendAsync("audit:tamper", "Step3", new { Amount = 300 }, "actor-1");

            // Tamper payload in line 1 and delete line 2
            var lines = await File.ReadAllLinesAsync(tempFile);
            lines[0] = lines[0].Replace("100", "999", StringComparison.Ordinal);
            await File.WriteAllLinesAsync(tempFile, [lines[0], lines[2]]);

            var stdout = new StringWriter();
            var stderr = new StringWriter();
            var exitCode = await CliApplication.RunAsync(["verify", "--file", tempFile, "--format", "json"], stdout, stderr);

            Assert.Equal(1, exitCode);
            var report = JsonSerializer.Deserialize<CliVerificationReport>(stdout.ToString(), JsonOptions);
            Assert.NotNull(report);
            Assert.False(report.IsValid);

            var stream = Assert.Single(report.Streams);
            Assert.False(stream.IsValid);
            Assert.Contains(stream.ChainIssues, i => i.Kind == LedgerVerificationIssueKind.InvalidEntryHash && i.SequenceNumber == 1);
            Assert.Contains(stream.ChainIssues, i => i.Kind == LedgerVerificationIssueKind.SequenceGap && i.SequenceNumber == 3);
            Assert.Contains(stream.ChainIssues, i => i.Kind == LedgerVerificationIssueKind.BrokenPreviousHash && i.SequenceNumber == 3);
        }
        finally
        {
            TryDeleteFile(tempFile);
        }
    }

    [Fact]
    public async Task CliVerify_SignedBundle_Ed25519AndEcdsaKeyFile_VerifiesOfflineAndFailsClosed()
    {
        var tempFile = CreateTempFilePath(".jsonl");
        var pemFile = CreateTempFilePath(".pem");
        try
        {
            var (edSeed, edPub) = Ed25519SignatureVerifier.GenerateKeyPair();
            using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            await File.WriteAllTextAsync(pemFile, ecdsa.ExportSubjectPublicKeyInfoPem());

            var store = new JsonlImmutableLedgerStore(tempFile);
            var ledger = new ImmutableLedgerClient(store);

            var r1 = new LedgerAppendRequest("agent:run-9", "ToolResultCaptured", """{"status":"ok"}""", "gw-01");
            await ledger.AppendAsync(r1 with
            {
                AuthoritySignature = Ed25519SignatureVerifier.SignRequest(r1, "gw-key-1", edSeed)
            });

            var r2 = new LedgerAppendRequest("agent:run-9", "HumanSignoff", """{"approved":true}""", "auditor-1");
            await ledger.AppendAsync(r2 with
            {
                AuthoritySignature = EcdsaSignatureVerifier.SignRequest(r2, "auditor-key-1", ecdsa)
            });

            var edKeyArg = $"ed25519:gw-key-1:{Convert.ToBase64String(edPub)}";
            var ecKeyFileArg = $"ecdsa-p256:auditor-key-1:{pemFile}";

            // Valid keys + --require-signatures -> PASS (exit 0)
            var stdout = new StringWriter();
            var stderr = new StringWriter();
            var exitCode = await CliApplication.RunAsync(
                ["verify", "--file", tempFile, "--key", edKeyArg, "--key-file", ecKeyFileArg, "--require-signatures", "--json"],
                stdout,
                stderr);

            Assert.Equal(0, exitCode);
            var report = JsonSerializer.Deserialize<CliVerificationReport>(stdout.ToString(), JsonOptions);
            Assert.NotNull(report);
            Assert.True(report.IsValid);
            Assert.Equal(2, report.SignaturesVerified);

            // Missing ECDSA key -> FAIL (exit 1)
            var failOut = new StringWriter();
            var failErr = new StringWriter();
            var failCode = await CliApplication.RunAsync(
                ["verify", "--file", tempFile, "--key", edKeyArg, "--require-signatures", "--json"],
                failOut,
                failErr);

            Assert.Equal(1, failCode);
            var failReport = JsonSerializer.Deserialize<CliVerificationReport>(failOut.ToString(), JsonOptions);
            Assert.NotNull(failReport);
            Assert.False(failReport.IsValid);
            Assert.Contains(failReport.Streams[0].SignatureIssues, i => i.KeyId == "auditor-key-1");
        }
        finally
        {
            TryDeleteFile(tempFile);
            TryDeleteFile(pemFile);
        }
    }

    [Fact]
    public async Task CliVerify_MissingFileAndInvalidArgs_ReturnExpectedExitCodes()
    {
        var out1 = new StringWriter();
        var err1 = new StringWriter();
        var missingCode = await CliApplication.RunAsync(["verify", "--file", Path.Combine(Path.GetTempPath(), $"{Guid.NewGuid():N}.jsonl")], out1, err1);
        Assert.Equal(1, missingCode);
        Assert.Contains("File not found", err1.ToString());

        var out2 = new StringWriter();
        var err2 = new StringWriter();
        var usageCode = await CliApplication.RunAsync(["verify"], out2, err2);
        Assert.Equal(2, usageCode);
        Assert.Contains("--file", err2.ToString());

        var out3 = new StringWriter();
        var err3 = new StringWriter();
        var helpCode = await CliApplication.RunAsync(["--help"], out3, err3);
        Assert.Equal(0, helpCode);
        Assert.Contains("immutable-ledger verify", out3.ToString());
    }

    [Fact]
    public async Task CliProcess_ExecutesCompiledToolBinaryEndToEnd()
    {
        var tempFile = CreateTempFilePath(".jsonl");
        try
        {
            var store = new JsonlImmutableLedgerStore(tempFile);
            var ledger = new ImmutableLedgerClient(store);
            await ledger.AppendAsync("cli:e2e", "Initialized", new { Env = "offline" }, "auditor");

            var cliDll = Path.Combine(AppContext.BaseDirectory, "ImmutableLedger.Cli.dll");
            Assert.True(File.Exists(cliDll), $"Expected compiled CLI assembly at '{cliDll}'.");

            var psi = new ProcessStartInfo("dotnet", $"\"{cliDll}\" verify --file \"{tempFile}\"")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false
            };

            using var process = Process.Start(psi)!;
            var output = await process.StandardOutput.ReadToEndAsync();
            var error = await process.StandardError.ReadToEndAsync();
            await process.WaitForExitAsync();

            Assert.Equal(0, process.ExitCode);
            Assert.Equal(string.Empty, error);
            Assert.Contains("Status:     PASS", output);
            Assert.Contains("Stream 'cli:e2e': VALID", output);
        }
        finally
        {
            TryDeleteFile(tempFile);
        }
    }

    [Fact]
    public async Task CliVerify_HtmlReport_WritesOfflineFile_EncodesUntrustedContent_AndHighlightsTampering()
    {
        var tempFile = CreateTempFilePath(".jsonl");
        var passHtml = CreateTempFilePath(".html");
        var failHtml = CreateTempFilePath(".html");
        try
        {
            var store = new JsonlImmutableLedgerStore(tempFile);
            var ledger = new ImmutableLedgerClient(store);

            // Include HTML-special characters to verify strict XSS encoding
            const string xssStream = "stream:<script>alert(1)</script>";
            var e1 = await ledger.AppendAsync(xssStream, "FactRecorded", new { Value = 10 }, "actor<admin>");
            var e2 = await ledger.AppendAsync(xssStream, "FactRecorded", new { Value = 20 }, "actor<admin>");
            await ledger.AppendAsync(LedgerFactLifecycle.CreateSupersedingRequest(e1, e2, "auditor", "Correction"));
            await ledger.AppendAsync(LedgerFactLifecycle.CreateRevocationRequest(e2, "auditor", "Withdrawn"));

            var stdout = new StringWriter();
            var stderr = new StringWriter();
            var exitCode = await CliApplication.RunAsync(
                ["verify", "--file", tempFile, "--format", "html", "--out", passHtml],
                stdout,
                stderr);

            Assert.Equal(0, exitCode);
            Assert.True(File.Exists(passHtml));
            var html = await File.ReadAllTextAsync(passHtml);
            Assert.Contains("<!DOCTYPE html>", html);
            Assert.Contains(">PASS<", html);
            Assert.Contains("Superseded", html);
            Assert.Contains("Revoked", html);
            // Must be HTML-encoded, never raw script tag
            Assert.DoesNotContain("<script>alert(1)</script>", html);
            Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", html);

            // Tamper with entry 1 and verify FAIL HTML report highlights the error row
            var lines = await File.ReadAllLinesAsync(tempFile);
            lines[0] = lines[0].Replace(":10}", ":99}", StringComparison.Ordinal);
            await File.WriteAllLinesAsync(tempFile, lines);

            var failCode = await CliApplication.RunAsync(
                ["verify", "--file", tempFile, "--html", "--out", failHtml],
                new StringWriter(),
                new StringWriter());

            Assert.Equal(1, failCode);
            var tamperedHtml = await File.ReadAllTextAsync(failHtml);
            Assert.Contains(">FAIL<", tamperedHtml);
            Assert.Contains("row-error", tamperedHtml);
            Assert.Contains("InvalidEntryHash", tamperedHtml);
        }
        finally
        {
            TryDeleteFile(tempFile);
            TryDeleteFile(passHtml);
            TryDeleteFile(failHtml);
        }
    }

    private static string CreateTempFilePath(string extension) =>
        Path.Combine(Path.GetTempPath(), $"immutable_ledger_cli_{Guid.NewGuid():N}{extension}");

    private static void TryDeleteFile(string path)
    {
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }
}
