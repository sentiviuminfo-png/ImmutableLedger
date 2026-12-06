using System.Security.Cryptography;
using ImmutableLedger;
using ImmutableLedger.Cli;
using ImmutableLedger.Security;
using ImmutableLedger.Stores;

var outputDir = Path.GetFullPath(args.Length > 0 ? args[0] : Path.Combine("artifacts", "demo"));
Directory.CreateDirectory(outputDir);

var cleanBundlePath = Path.Combine(outputDir, "audit-bundle.jsonl");
var tamperedBundlePath = Path.Combine(outputDir, "audit-bundle-tampered.jsonl");
var passReportPath = Path.Combine(outputDir, "audit-report-pass.html");
var failReportPath = Path.Combine(outputDir, "audit-report-fail.html");
var ecdsaPemPath = Path.Combine(outputDir, "approver-pub.pem");

if (File.Exists(cleanBundlePath)) File.Delete(cleanBundlePath);

Console.WriteLine("=== ImmutableLedger Verification-First Interactive Demo ===");
Console.WriteLine($"Output directory: {outputDir}");
Console.WriteLine();

// 1. Provision Ed25519 (gateway) and ECDSA P-256 (human approver) keys
var (edSeed, edPub) = Ed25519SignatureVerifier.GenerateKeyPair();
using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
await File.WriteAllTextAsync(ecdsaPemPath, ecdsa.ExportSubjectPublicKeyInfoPem());

var edVerifier = new Ed25519SignatureVerifier("gateway-sg-01", edPub);
var ecVerifier = new EcdsaSignatureVerifier("treasury-approver-01", ecdsa.ExportSubjectPublicKeyInfo());
var guard = new SignatureVerificationAppendGuard(edVerifier, ecVerifier);

var ledger = new ImmutableLedgerClient(
    new JsonlImmutableLedgerStore(cleanBundlePath),
    options: new ImmutableLedgerOptions
    {
        AppendGuards = [guard],
        FailClosedOnGuardError = true
    });

// 2. Append L2 gateway-signed AI agent tool call
Console.WriteLine("[1/5] Appending Ed25519-signed AI agent tool call (L2)...");
var toolCall = new LedgerAppendRequest(
    StreamId: "agent:treasury:session-402",
    EventType: "WireTransferProposed",
    PayloadJson: """{"beneficiary":"SG-8841-ACCOUNTS","amount":12500.00,"currency":"SGD","assuranceLevel":"L2"}""",
    ActorId: "gateway:mcp-sg-01",
    ContextSnapshotHash: "sha256:raw-tool-io-8c4a12");
await ledger.AppendAsync(toolCall with
{
    AuthoritySignature = Ed25519SignatureVerifier.SignRequest(toolCall, "gateway-sg-01", edSeed)
});

// 3. Demonstrate fail-closed rejection of a tampered/prompt-injected claim
Console.WriteLine("[2/5] Testing fail-closed guard against tampered payload (expected rejection)...");
try
{
    var forged = toolCall with
    {
        PayloadJson = """{"beneficiary":"ATTACKER-999","amount":999999.00,"currency":"SGD","assuranceLevel":"L2"}""",
        AuthoritySignature = Ed25519SignatureVerifier.SignRequest(toolCall, "gateway-sg-01", edSeed)
    };
    await ledger.AppendAsync(forged);
}
catch (LedgerAppendRejectedException ex)
{
    Console.WriteLine($"      BLOCKED before store write -> [{ex.Code}] {ex.Reason}");
}

// 4. Append L3 human approval + Digital Product Passport correction & revocation
Console.WriteLine("[3/5] Appending ECDSA-signed L3 approval and DPP supersession/revocation events...");
var approval = new LedgerAppendRequest(
    StreamId: "agent:treasury:session-402",
    EventType: "HumanQuorumApproved",
    PayloadJson: """{"decision":"approved","approverRole":"TreasuryDirector","assuranceLevel":"L3"}""",
    ActorId: "user:treasury.director@company.sg",
    ContextSnapshotHash: "sha256:approval-ticket-991");
await ledger.AppendAsync(approval with
{
    AuthoritySignature = EcdsaSignatureVerifier.SignRequest(approval, "treasury-approver-01", ecdsa)
});

const string dppStream = "dpp:battery:pack-8821";
var dppInitial = new LedgerAppendRequest(
    StreamId: dppStream,
    EventType: "CarbonFootprintDeclared",
    PayloadJson: """{"kgCo2e":72.4,"assuranceLevel":"L2"}""",
    ActorId: "supplier:cell-plant-04");
var e1 = await ledger.AppendAsync(dppInitial with
{
    AuthoritySignature = Ed25519SignatureVerifier.SignRequest(dppInitial, "gateway-sg-01", edSeed)
});

var dppCorrected = new LedgerAppendRequest(
    StreamId: dppStream,
    EventType: "CarbonFootprintDeclared",
    PayloadJson: """{"kgCo2e":67.5,"assuranceLevel":"L3"}""",
    ActorId: "auditor:tuv-nord-eu");
var e2 = await ledger.AppendAsync(dppCorrected with
{
    AuthoritySignature = EcdsaSignatureVerifier.SignRequest(dppCorrected, "treasury-approver-01", ecdsa)
});

var supersedeReq = LedgerFactLifecycle.CreateSupersedingRequest(
    e1, e2, "auditor:tuv-nord-eu", "Audited smelter emission factor correction", assuranceLevel: LedgerAssuranceLevel.L3);
await ledger.AppendAsync(supersedeReq with
{
    AuthoritySignature = EcdsaSignatureVerifier.SignRequest(supersedeReq, "treasury-approver-01", ecdsa)
});

var dppClaim = new LedgerAppendRequest(
    StreamId: dppStream,
    EventType: "RecycledContentClaimed",
    PayloadJson: """{"percent":40.0,"assuranceLevel":"L1"}""",
    ActorId: "supplier:cell-plant-04");
var eBad = await ledger.AppendAsync(dppClaim with
{
    AuthoritySignature = Ed25519SignatureVerifier.SignRequest(dppClaim, "gateway-sg-01", edSeed)
});

var revokeReq = LedgerFactLifecycle.CreateRevocationRequest(
    eBad, "auditor:tuv-nord-eu", "Unverified supplier declaration withdrawn", assuranceLevel: LedgerAssuranceLevel.L2, referenceId: "CASE-2026-09");
await ledger.AppendAsync(revokeReq with
{
    AuthoritySignature = EcdsaSignatureVerifier.SignRequest(revokeReq, "treasury-approver-01", ecdsa)
});

// 5. Generate PASS HTML report via offline CLI
var edKeyArg = $"ed25519:gateway-sg-01:{Convert.ToBase64String(edPub)}";
var ecKeyFileArg = $"ecdsa-p256:treasury-approver-01:{ecdsaPemPath}";

Console.WriteLine("[4/5] Running offline auditor CLI -> generating PASS HTML report...");
var passExit = await CliApplication.RunAsync(
    ["verify", "--file", cleanBundlePath, "--key", edKeyArg, "--key-file", ecKeyFileArg, "--require-signatures", "--format", "html", "--out", passReportPath],
    Console.Out,
    Console.Error);
Console.WriteLine($"      CLI exit code: {passExit}");

// 6. Tamper with a copy of the JSONL bundle and generate FAIL HTML report
Console.WriteLine("[5/5] Tampering with a copy of the JSONL bundle -> generating FAIL HTML report...");
var lines = await File.ReadAllLinesAsync(cleanBundlePath);
lines[0] = lines[0].Replace("12500.00", "92500.00", StringComparison.Ordinal);
await File.WriteAllLinesAsync(tamperedBundlePath, lines);

var failExit = await CliApplication.RunAsync(
    ["verify", "--file", tamperedBundlePath, "--key", edKeyArg, "--key-file", ecKeyFileArg, "--require-signatures", "--format", "html", "--out", failReportPath],
    Console.Out,
    Console.Error);
Console.WriteLine($"      CLI exit code: {failExit}");
Console.WriteLine();
Console.WriteLine("Open these self-contained offline HTML reports in your browser:");
Console.WriteLine($"  PASS report: {passReportPath}");
Console.WriteLine($"  FAIL report: {failReportPath}");
