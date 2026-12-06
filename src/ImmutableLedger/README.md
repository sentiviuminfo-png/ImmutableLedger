# ImmutableLedger

An independent, zero-dependency, stream-partitioned, SHA-256 hash-chained immutable ledger for .NET 8+ with pre-append verification guards (`ILedgerAppendGuard`), RFC 8032 Ed25519 / NIST ECDSA signature verifiers, `L1`/`L2`/`L3` assurance metadata, and append-only revocation/supersession helpers (`FactRevoked` / `FactSuperseded`).

## Quick Example: Pre-Append Ed25519 Verification & Chain Verification

```csharp
using ImmutableLedger;
using ImmutableLedger.Security;
using ImmutableLedger.Stores;

var (privateSeed, publicKey) = Ed25519SignatureVerifier.GenerateKeyPair();
var verifier = new Ed25519SignatureVerifier("gateway-01", publicKey);

var ledger = new ImmutableLedgerClient(
    new JsonlImmutableLedgerStore("audit.jsonl"),
    options: new ImmutableLedgerOptions
    {
        AppendGuards = [new SignatureVerificationAppendGuard(verifier)]
    });

var request = new LedgerAppendRequest(
    StreamId: "agent:run-001",
    EventType: "PaymentApproved",
    PayloadJson: """{"invoiceId":"INV-1042","amount":1250.00,"assuranceLevel":"L2"}""",
    ActorId: "gateway:mcp-01");

var signed = request with
{
    AuthoritySignature = Ed25519SignatureVerifier.SignRequest(request, "gateway-01", privateSeed)
};

var entry = await ledger.AppendAsync(signed);
var chain = await ledger.VerifyStreamAsync("agent:run-001");
var sig = await verifier.VerifyEntryAsync(entry);
```

See the full repository documentation, storage tiers (`Sqlite`, `SqlServer`, `PostgreSql`, `ImmuDb`, `AzureConfidentialLedger`), offline auditor CLI (`ImmutableLedger.Cli`), and `v1` cryptographic specification (`SPEC.md`) at https://github.com/sentiviuminfo-png/ImmutableLedger.
