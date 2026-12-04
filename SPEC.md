# ImmutableLedger Cryptographic Hash-Chain Specification (`v1`)

This document defines the exact canonical encoding and SHA-256 hashing algorithm implemented by `Sha256LedgerHashProvider` (`v1`). Any independent auditor or verifier in any language (Python, Go, Rust, Node.js, OpenSSL) can verify `ImmutableLedger` entries without depending on .NET.

---

## 1. Constants

| Name | Value |
| :--- | :--- |
| Format Version | `v1` |
| Hash Algorithm | `SHA-256` (FIPS 180-4) |
| Digest Encoding | 64-character lowercase hexadecimal (`0-9a-f`) |
| Genesis Hash (`LedgerConstants.GenesisHash`) | `GENESIS_BLOCK_0000000000000000000000000000000000000000000000000000000000000000` (78 chars) |

---

## 2. Field Encoding Rules

Each field is serialized as a **length-prefixed frame**:

- If the field value is `null`:
  ```text
  -1:|
  ```
- If the field value is non-null:
  ```text
  <length>:<value>|
  ```
  where `<length>` is the base-10 string length of `<value>` (specifically .NET UTF-16 code unit count, which equals character count for all BMP/ASCII characters).

All 11 frames are concatenated in exact order with no extra separators, encoded as **UTF-8 bytes** (no BOM), hashed with **SHA-256**, and formatted as lowercase hex.

### Canonical Field Order (`v1`)

| # | Field | Format | Nullable? |
| :--- | :--- | :--- | :--- |
| 1 | `Version` | Literal `"v1"` | No |
| 2 | `EntryId` | Lowercase hyphenated UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, .NET `"D"` format) | No |
| 3 | `StreamId` | Exact stream identifier string | No |
| 4 | `SequenceNumber` | Base-10 signed 64-bit integer, invariant culture (`1`, `2`, ...) | No |
| 5 | `TimestampUtc` | UTC ISO-8601 round-trip format with 7 fractional digits (`yyyy-MM-ddTHH:mm:ss.fffffffZ`, .NET `"O"` format) | No |
| 6 | `EventType` | Exact event type string | No |
| 7 | `PayloadJson` | Exact UTF-8 JSON payload string as stored | No |
| 8 | `ContextSnapshotHash` | Context digest or `null` | Yes |
| 9 | `ActorId` | Exact actor identifier string | No |
| 10 | `AuthoritySignature` | Authority/signature metadata or `null` | Yes |
| 11 | `PreviousEntryHash` | `GenesisHash` for sequence `1`, otherwise the preceding entry's `EntryHash` | No |

---

## 3. Chain Verification Rules

A stream is valid if and only if, iterating entries in ascending `SequenceNumber` order:

1. **No Sequence Gaps** (`SequenceGap`): Entry *i* (1-based) has `SequenceNumber == i`.
2. **Unbroken Link** (`BrokenPreviousHash`):
   - Entry `1` has `PreviousEntryHash == LedgerConstants.GenesisHash`.
   - Entry `n > 1` has `PreviousEntryHash == Entry[n - 1].EntryHash`.
3. **Valid Entry Digest** (`InvalidEntryHash`): `ComputeHash(entry) == entry.EntryHash` (ordinal case-sensitive comparison).

---

## 4. Cross-Language Golden Test Vectors

These vectors are asserted automatically in [`CryptographicSpecificationTests.cs`](tests/ImmutableLedger.Tests/CryptographicSpecificationTests.cs).

### Vector 1 — Genesis Entry (Digital Product Passport, Optional Fields `null`)

- `EntryId`: `11111111-2222-3333-4444-555555555555`
- `StreamId`: `dpp:gtin-04012345678901:sn-99421`
- `SequenceNumber`: `1`
- `TimestampUtc`: `2026-01-15T10:30:00.0000000Z`
- `EventType`: `ProductManufactured`
- `PayloadJson`: `{"gtin":"04012345678901","serial":"99421"}`
- `ContextSnapshotHash`: `null`
- `ActorId`: `org:factory-stuttgart-01`
- `AuthoritySignature`: `null`
- `PreviousEntryHash`: `GENESIS_BLOCK_0000000000000000000000000000000000000000000000000000000000000000`

**Canonical preimage**:
```text
2:v1|36:11111111-2222-3333-4444-555555555555|32:dpp:gtin-04012345678901:sn-99421|1:1|28:2026-01-15T10:30:00.0000000Z|19:ProductManufactured|42:{"gtin":"04012345678901","serial":"99421"}|-1:|24:org:factory-stuttgart-01|-1:|78:GENESIS_BLOCK_0000000000000000000000000000000000000000000000000000000000000000|
```

**Expected SHA-256**:
```text
7e2580afcad1185eef7d07c33b3b57c62af9da217756613e41c31b7cf2d0f359
```

---

### Vector 2 — Chained Entry (Linked to Vector 1, All Fields Populated)

- `EntryId`: `66666666-7777-8888-9999-aaaaaaaaaaaa`
- `StreamId`: `dpp:gtin-04012345678901:sn-99421`
- `SequenceNumber`: `2`
- `TimestampUtc`: `2026-01-16T14:45:30.1230000Z`
- `EventType`: `CustodyTransferred`
- `PayloadJson`: `{"from":"org:factory-stuttgart-01","to":"org:distributor-nordics"}`
- `ContextSnapshotHash`: `sha256:waybill-77410`
- `ActorId`: `org:factory-stuttgart-01`
- `AuthoritySignature`: `sig:ed25519-transfer-01`
- `PreviousEntryHash`: `7e2580afcad1185eef7d07c33b3b57c62af9da217756613e41c31b7cf2d0f359`

**Expected SHA-256**:
```text
20fa4a98a7f4a73ca776a38f03c46f71a4b3efdc9823844efd1a6d8865e4c4c5
```

---

### Vector 3 — Delimiter-Injection Resilience (`|`, `:`, and `-1:|` Inside Values)

- `EntryId`: `bbbbbbbb-cccc-dddd-eeee-ffffffffffff`
- `StreamId`: `audit:edge|case:1`
- `SequenceNumber`: `1`
- `TimestampUtc`: `2026-06-01T00:00:00.0000000Z`
- `EventType`: `Note|Added:v1`
- `PayloadJson`: `{"note":"a|b:c","currency":"EUR"}`
- `ContextSnapshotHash`: `ctx|-1:|`
- `ActorId`: `actor:1|2`
- `AuthoritySignature`: `sig:3|4`
- `PreviousEntryHash`: `GENESIS_BLOCK_0000000000000000000000000000000000000000000000000000000000000000`

**Expected SHA-256**:
```text
361afa09e3a353c0d99028a0cdc5b07209cd2eb2d0dc992db5a41cfd8a7b2738
```

---

## 5. Independent Verification in Python 3

Run this standalone script with Python 3 (zero external dependencies) to independently verify all three golden test vectors:

```python
import hashlib

GENESIS = "GENESIS_BLOCK_0000000000000000000000000000000000000000000000000000000000000000"

def encode_field(value: str | None) -> str:
    if value is None:
        return "-1:|"
    return f"{len(value)}:{value}|"

def compute_v1_hash(
    entry_id: str,
    stream_id: str,
    sequence_number: int,
    timestamp_utc_iso7: str,
    event_type: str,
    payload_json: str,
    context_snapshot_hash: str | None,
    actor_id: str,
    authority_signature: str | None,
    previous_entry_hash: str,
) -> str:
    fields = [
        "v1",
        entry_id.lower(),
        stream_id,
        str(sequence_number),
        timestamp_utc_iso7,
        event_type,
        payload_json,
        context_snapshot_hash,
        actor_id,
        authority_signature,
        previous_entry_hash,
    ]
    canonical = "".join(encode_field(f) for f in fields)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

v1 = compute_v1_hash(
    "11111111-2222-3333-4444-555555555555",
    "dpp:gtin-04012345678901:sn-99421",
    1,
    "2026-01-15T10:30:00.0000000Z",
    "ProductManufactured",
    '{"gtin":"04012345678901","serial":"99421"}',
    None,
    "org:factory-stuttgart-01",
    None,
    GENESIS,
)
assert v1 == "7e2580afcad1185eef7d07c33b3b57c62af9da217756613e41c31b7cf2d0f359"

v2 = compute_v1_hash(
    "66666666-7777-8888-9999-aaaaaaaaaaaa",
    "dpp:gtin-04012345678901:sn-99421",
    2,
    "2026-01-16T14:45:30.1230000Z",
    "CustodyTransferred",
    '{"from":"org:factory-stuttgart-01","to":"org:distributor-nordics"}',
    "sha256:waybill-77410",
    "org:factory-stuttgart-01",
    "sig:ed25519-transfer-01",
    v1,
)
assert v2 == "20fa4a98a7f4a73ca776a38f03c46f71a4b3efdc9823844efd1a6d8865e4c4c5"

v3 = compute_v1_hash(
    "bbbbbbbb-cccc-dddd-eeee-ffffffffffff",
    "audit:edge|case:1",
    1,
    "2026-06-01T00:00:00.0000000Z",
    "Note|Added:v1",
    '{"note":"a|b:c","currency":"EUR"}',
    "ctx|-1:|",
    "actor:1|2",
    "sig:3|4",
    GENESIS,
)
assert v3 == "361afa09e3a353c0d99028a0cdc5b07209cd2eb2d0dc992db5a41cfd8a7b2738"
print("All v1 test vectors verified.")
```
