using System.Security.Cryptography;
using System.Text;
using ImmutableLedger.Security;
using ImmutableLedger.Stores;
using Xunit;

namespace ImmutableLedger.Tests;

/// <summary>
/// Unit and integration tests for v0.7.0 Verification-First primitives:
/// ILedgerAppendGuard, Ed25519/ECDSA signature verifiers, LedgerAssuranceLevel, and FactRevoked/FactSuperseded lineage.
/// </summary>
public sealed class AppendGuardAndSignatureTests
{
    // RFC 8032 Section 7.1 TEST 1 (empty message)
    [Fact]
    public void Ed25519_Rfc8032_TestVector1_EmptyMessage_MatchesByteForByte()
    {
        var seed = Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        var expectedPub = Convert.FromHexString("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        var expectedSig = Convert.FromHexString(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");

        var actualPub = Ed25519SignatureVerifier.DerivePublicKey(seed);
        Assert.Equal(expectedPub, actualPub);

        var actualSig = Ed25519SignatureVerifier.Sign(ReadOnlySpan<byte>.Empty, seed);
        Assert.Equal(expectedSig, actualSig);

        var verifier = new Ed25519SignatureVerifier("rfc-v1", actualPub);
        Assert.True(verifier.Verify(ReadOnlySpan<byte>.Empty, actualSig, actualPub));
    }

    // RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
    [Fact]
    public void Ed25519_Rfc8032_TestVector2_SingleByteMessage_MatchesByteForByte()
    {
        var seed = Convert.FromHexString("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        var expectedPub = Convert.FromHexString("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c");
        var msg = Convert.FromHexString("72");
        var expectedSig = Convert.FromHexString(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");

        var actualPub = Ed25519SignatureVerifier.DerivePublicKey(seed);
        Assert.Equal(expectedPub, actualPub);

        var actualSig = Ed25519SignatureVerifier.Sign(msg, seed);
        Assert.Equal(expectedSig, actualSig);

        var verifier = new Ed25519SignatureVerifier("rfc-v2", actualPub);
        Assert.True(verifier.Verify(msg, actualSig, actualPub));
    }

    // RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf82)
    [Fact]
    public void Ed25519_Rfc8032_TestVector3_TwoByteMessage_MatchesByteForByte()
    {
        var seed = Convert.FromHexString("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
        var expectedPub = Convert.FromHexString("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025");
        var msg = Convert.FromHexString("af82");
        var expectedSig = Convert.FromHexString(
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac" +
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a");

        var actualPub = Ed25519SignatureVerifier.DerivePublicKey(seed);
        Assert.Equal(expectedPub, actualPub);

        var actualSig = Ed25519SignatureVerifier.Sign(msg, seed);
        Assert.Equal(expectedSig, actualSig);

        var verifier = new Ed25519SignatureVerifier("rfc-v3", actualPub);
        Assert.True(verifier.Verify(msg, actualSig, actualPub));

        // Flip 1 bit in signature -> must fail
        var tamperedSig = (byte[])actualSig.Clone();
        tamperedSig[63] ^= 0x01;
        Assert.False(verifier.Verify(msg, tamperedSig, actualPub));

        // Non-canonical S >= L (all 0xFF in S) -> must fail
        var malleableSig = (byte[])actualSig.Clone();
        for (var i = 32; i < 64; i++) malleableSig[i] = 0xFF;
        Assert.False(verifier.Verify(msg, malleableSig, actualPub));
    }

    [Fact]
    public void SpecSigV1_CanonicalPreimage_MatchesSpecificationExactBytes()
    {
        var request = new LedgerAppendRequest(
            StreamId: "agent:treasury:run-402",
            EventType: "WireTransferSubmitted",
            PayloadJson: """{"amount":12500,"currency":"SGD"}""",
            ActorId: "gateway:mcp-sg-01",
            ContextSnapshotHash: "sha256:ctx-9a1f");

        const string expectedPreimage =
            """6:sig-v1|22:agent:treasury:run-402|21:WireTransferSubmitted|33:{"amount":12500,"currency":"SGD"}|15:sha256:ctx-9a1f|17:gateway:mcp-sg-01|""";

        var actualPreimage = Encoding.UTF8.GetString(LedgerSigningPayload.ComputeBytes(request));
        Assert.Equal(expectedPreimage, actualPreimage);
    }

    [Fact]
    public async Task AppendGuard_ValidEd25519AndEcdsaSignatures_SucceedAndVerifyPostAppend()
    {
        var (edSeed, edPub) = Ed25519SignatureVerifier.GenerateKeyPair();
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecdsaPubPem = ecdsa.ExportSubjectPublicKeyInfoPem();
        var ecdsaPubDer = EcdsaSignatureVerifier.ImportPublicKeyFromPem(ecdsaPubPem);

        var edVerifier = new Ed25519SignatureVerifier("gw-ed-01", edPub);
        var ecdsaVerifier = new EcdsaSignatureVerifier("approver-ec-01", ecdsaPubDer, EcdsaSignatureVerifier.P256AlgorithmName);
        var guard = new SignatureVerificationAppendGuard(edVerifier, ecdsaVerifier);

        var store = new InMemoryImmutableLedgerStore();
        var ledger = new ImmutableLedgerClient(store, options: new ImmutableLedgerOptions
        {
            AppendGuards = [guard]
        });

        var req1Base = new LedgerAppendRequest(
            StreamId: "agent:payments:session-104",
            EventType: "ToolCallExecuted",
            PayloadJson: """{"tool":"wire_transfer","amount":4500.00,"currency":"SGD","assuranceLevel":"L2"}""",
            ActorId: "gateway:mcp-sg-01",
            ContextSnapshotHash: "sha256:req-ctx-01");
        var req1 = req1Base with
        {
            AuthoritySignature = Ed25519SignatureVerifier.SignRequest(req1Base, "gw-ed-01", edSeed)
        };

        var entry1 = await ledger.AppendAsync(req1);
        var verify1 = await edVerifier.VerifyEntryAsync(entry1);
        Assert.True(verify1.IsValid);
        Assert.Equal("gw-ed-01", verify1.KeyId);

        var req2Base = new LedgerAppendRequest(
            StreamId: "agent:payments:session-104",
            EventType: "ComplianceQuorumApproved",
            PayloadJson: """{"decision":"approved","assuranceLevel":"L3"}""",
            ActorId: "approver:treasury-director",
            ContextSnapshotHash: "sha256:approval-ctx-02");
        var req2 = req2Base with
        {
            AuthoritySignature = EcdsaSignatureVerifier.SignRequest(req2Base, "approver-ec-01", ecdsa)
        };

        var entry2 = await ledger.AppendAsync(req2);
        var verify2 = await ecdsaVerifier.VerifyEntryAsync(entry2);
        Assert.True(verify2.IsValid);
        Assert.Equal("approver-ec-01", verify2.KeyId);

        var streamCheck = await ledger.VerifyStreamAsync("agent:payments:session-104");
        Assert.True(streamCheck.IsValid);
        Assert.Equal(2, streamCheck.EntriesVerified);
    }

    [Fact]
    public async Task AppendGuard_RejectingClaim_PerformsZeroCallsToStore()
    {
        var (edSeed, edPub) = Ed25519SignatureVerifier.GenerateKeyPair();
        var edVerifier = new Ed25519SignatureVerifier("gw-01", edPub);
        var guard = new SignatureVerificationAppendGuard(edVerifier);

        var spyStore = new SpyImmutableLedgerStore();
        var ledger = new ImmutableLedgerClient(spyStore, options: new ImmutableLedgerOptions
        {
            AppendGuards = [guard]
        });

        // 1. Missing signature -> rejected before store
        var missingEx = await Assert.ThrowsAsync<LedgerAppendRejectedException>(() =>
            ledger.AppendAsync(new LedgerAppendRequest("stream-a", "ToolCall", "{}", "actor-1", AuthoritySignature: null)));
        Assert.Equal("MISSING_SIGNATURE", missingEx.Code);
        Assert.Equal(0, spyStore.AppendCalls);
        Assert.Equal(0, spyStore.ReadCalls);

        // 2. Tampered payload after signing -> rejected before store
        var original = new LedgerAppendRequest("stream-a", "ToolCall", """{"amount":100}""", "actor-1");
        var validSig = Ed25519SignatureVerifier.SignRequest(original, "gw-01", edSeed);
        var tampered = original with { PayloadJson = """{"amount":999999}""", AuthoritySignature = validSig };

        var invalidEx = await Assert.ThrowsAsync<LedgerAppendRejectedException>(() => ledger.AppendAsync(tampered));
        Assert.Equal("INVALID_SIGNATURE", invalidEx.Code);
        Assert.Equal(0, spyStore.AppendCalls);
        Assert.Equal(0, spyStore.ReadCalls);

        // 3. Unknown keyId -> rejected before store
        var unknownKeyReq = original with
        {
            AuthoritySignature = Ed25519SignatureVerifier.SignRequest(original, "untrusted-key", edSeed)
        };
        var unknownEx = await Assert.ThrowsAsync<LedgerAppendRejectedException>(() => ledger.AppendAsync(unknownKeyReq));
        Assert.Equal("INVALID_SIGNATURE", unknownEx.Code);
        Assert.Equal(0, spyStore.AppendCalls);
    }

    [Fact]
    public async Task AppendGuard_FailsClosedOnUnhandledExceptionAndNullDecision()
    {
        var spyStore = new SpyImmutableLedgerStore();

        var throwingLedger = new ImmutableLedgerClient(spyStore, options: new ImmutableLedgerOptions
        {
            AppendGuards = [new ThrowingGuard()],
            FailClosedOnGuardError = true
        });

        var errEx = await Assert.ThrowsAsync<LedgerAppendRejectedException>(() =>
            throwingLedger.AppendAsync("stream-err", "Event", new { Ok = true }, "actor"));
        Assert.Equal("GUARD_ERROR", errEx.Code);
        Assert.IsType<InvalidOperationException>(errEx.InnerException);
        Assert.Equal(0, spyStore.AppendCalls);

        var nullDecisionLedger = new ImmutableLedgerClient(spyStore, options: new ImmutableLedgerOptions
        {
            AppendGuards = [new NullDecisionGuard()]
        });

        var nullEx = await Assert.ThrowsAsync<LedgerAppendRejectedException>(() =>
            nullDecisionLedger.AppendAsync("stream-null", "Event", new { Ok = true }, "actor"));
        Assert.Equal("GUARD_NULL_DECISION", nullEx.Code);
        Assert.Equal(0, spyStore.AppendCalls);
    }

    [Fact]
    public async Task FactLifecycle_RevocationAndSupersedingChainTraversal_PreservesImmutability()
    {
        Assert.True(LedgerAssuranceLevel.IsValid(LedgerAssuranceLevel.L1));
        Assert.True(LedgerAssuranceLevel.IsValid(LedgerAssuranceLevel.L2));
        Assert.True(LedgerAssuranceLevel.IsValid(LedgerAssuranceLevel.L3));
        Assert.False(LedgerAssuranceLevel.IsValid("L4"));
        Assert.True(LedgerAssuranceLevel.MeetsMinimum(LedgerAssuranceLevel.L3, LedgerAssuranceLevel.L2));
        Assert.False(LedgerAssuranceLevel.MeetsMinimum(LedgerAssuranceLevel.L1, LedgerAssuranceLevel.L2));
        Assert.False(LedgerAssuranceLevel.MeetsMinimum("UNKNOWN", LedgerAssuranceLevel.L1));

        var store = new InMemoryImmutableLedgerStore();
        var ledger = new ImmutableLedgerClient(store);
        const string streamId = "dpp:battery:pack-8821";

        // Fact 1 (initial carbon footprint) -> superseded by Fact 2 -> superseded by Fact 3
        var f1 = await ledger.AppendAsync(streamId, "CarbonFootprintDeclared", new { KgCo2 = 72.4, AssuranceLevel = LedgerAssuranceLevel.L2 }, "supplier-a");
        var f2 = await ledger.AppendAsync(streamId, "CarbonFootprintDeclared", new { KgCo2 = 68.1, AssuranceLevel = LedgerAssuranceLevel.L2 }, "supplier-a");
        await ledger.AppendAsync(LedgerFactLifecycle.CreateSupersedingRequest(
            f1, f2, "auditor-eu-01", "Updated smelter emission factor", assuranceLevel: LedgerAssuranceLevel.L3));

        var f3 = await ledger.AppendAsync(streamId, "CarbonFootprintDeclared", new { KgCo2 = 67.5, AssuranceLevel = LedgerAssuranceLevel.L3 }, "notified-body-tuv");
        await ledger.AppendAsync(LedgerFactLifecycle.CreateSupersedingRequest(
            f2, f3, "notified-body-tuv", "Final certified audit value", assuranceLevel: LedgerAssuranceLevel.L3));

        // Separate fact that gets revoked completely
        var badFact = await ledger.AppendAsync(streamId, "RecycledContentClaimed", new { Percent = 40.0, AssuranceLevel = LedgerAssuranceLevel.L1 }, "supplier-a");
        await ledger.AppendAsync(LedgerFactLifecycle.CreateRevocationRequest(
            badFact, "compliance-lead", "Unverified supplier declaration withdrawn", assuranceLevel: LedgerAssuranceLevel.L2, referenceId: "CASE-2026-09"));

        // Hash chain remains 100% intact across all 7 entries (no erasure)
        var verify = await ledger.VerifyStreamAsync(streamId);
        Assert.True(verify.IsValid);
        Assert.Equal(7, verify.EntriesVerified);

        var entries = await ledger.GetStreamAsync(streamId);
        var state = LedgerFactLifecycle.ResolveStreamState(entries);

        Assert.True(state.IsSuperseded(f1.EntryId));
        Assert.True(state.IsSuperseded(f2.EntryId));
        Assert.True(state.IsActive(f3.EntryId));
        Assert.True(state.IsRevoked(badFact.EntryId));
        Assert.False(state.IsActive(badFact.EntryId));

        // Multi-hop chain traversal: f1 -> f2 -> f3
        var effective = state.ResolveLatestEffectiveEntry(f1.EntryId);
        Assert.NotNull(effective);
        Assert.Equal(f3.EntryId, effective.EntryId);

        // Revoked fact resolves to null
        Assert.Null(state.ResolveLatestEffectiveEntry(badFact.EntryId));

        // Only f3 remains active
        var active = Assert.Single(state.ActiveFactEntries);
        Assert.Equal(f3.EntryId, active.EntryId);
    }

    private sealed class ThrowingGuard : ILedgerAppendGuard
    {
        public string Name => "ThrowingPolicyGuard";

        public Task<LedgerGuardDecision> EvaluateAsync(LedgerAppendRequest request, CancellationToken ct = default) =>
            throw new InvalidOperationException("Policy store unreachable");
    }

    private sealed class NullDecisionGuard : ILedgerAppendGuard
    {
        public string Name => "NullDecisionGuard";

        public Task<LedgerGuardDecision> EvaluateAsync(LedgerAppendRequest request, CancellationToken ct = default) =>
            Task.FromResult<LedgerGuardDecision>(null!);
    }

    private sealed class SpyImmutableLedgerStore : IImmutableLedgerStore
    {
        public int AppendCalls { get; private set; }
        public int ReadCalls { get; private set; }

        public string ProviderName => "SpyStore";

        public Task EnsureInitializedAsync(CancellationToken ct = default) => Task.CompletedTask;

        public Task AppendAsync(LedgerEntry entry, CancellationToken ct = default)
        {
            AppendCalls++;
            return Task.CompletedTask;
        }

        public Task<LedgerEntry?> GetLatestEntryAsync(string streamId, CancellationToken ct = default)
        {
            ReadCalls++;
            return Task.FromResult<LedgerEntry?>(null);
        }

        public Task<IReadOnlyList<LedgerEntry>> ReadStreamAsync(string streamId, long fromSequenceNumber = 1, int? maxCount = null, CancellationToken ct = default)
        {
            ReadCalls++;
            return Task.FromResult<IReadOnlyList<LedgerEntry>>(Array.Empty<LedgerEntry>());
        }

        public Task<IReadOnlyList<string>> ListStreamsAsync(CancellationToken ct = default) =>
            Task.FromResult<IReadOnlyList<string>>(Array.Empty<string>());
    }
}
