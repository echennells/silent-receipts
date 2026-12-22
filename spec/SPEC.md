# Silent Receipts, format v1

Status: draft, version `silent-receipts/v1`.

A *receipt* states what one Bitcoin transaction paid to one BIP352 silent payment
code, and proves it without revealing the code's scan key. Either party can issue
one: the **receiver** (who holds the scan key) or the **sender** (who holds the
transaction's input keys). The claim is either `paid` or `not_paid`.

A receipt is issued to a named verifier, and the name is bound by the proof. A
receipt can still be forwarded: anyone who holds the file can check it. (A
receipt for a transaction that cannot make a silent payment, section 5.3, has
no proof: it says only what public data shows, so anyone can write one, for any
name.)

This document is enough to write an independent verifier. `vectors.json` holds
test cases; a conforming verifier reproduces every `expected` object.

## 1. Conventions

- Curve, points, `G`, `n`, BIP340 `tagged_hash(tag, x)` and x-only keys are as in
  BIP340. `ser_P(P)` is the 33-byte compressed encoding.
- `ser32(i)` is a 4-byte **big-endian** integer.
- `enc(s)` is `ser32(len(utf8(s))) || utf8(s)`.
- In a receipt, `shared_secret`, `dleq_proof` and `spend_sig` must be lowercase
  hex: one receipt, one spelling. This, and whether they hold valid points or
  signatures, is checked in steps 3 and 6 of section 7, not when the receipt is
  parsed. Other hex (evidence, `timestamp`, headers) may be either case.
- ECDSA signatures verify with either S value (low or high).
- Transaction ids, block hashes and merkle branch entries are written in the
  usual display order (byte-reversed). Everything else is in serialization order.
- Network names: `mainnet`, `testnet`, `testnet4`, `signet`, `regtest`. Silent
  payment codes use the HRP `sp` on mainnet, `sprt` on regtest and `tsp` on the
  other three.

## 2. Inputs to verification

A verifier needs four things:

1. the **receipt** (section 3), from anyone;
2. **evidence** (section 4), from anyone: the transaction, its parents, and a
   merkle proof;
3. an **anchor** from a chain source the *verifier* trusts: the network, the hash
   of the best chain's block at the height the evidence names, and the height of
   the tip. Without an anchor nothing counts as confirmed;
4. a **policy** (section 8), and Bitcoin mainnet headers from a trusted source
   for any timestamp heights.

## 3. Receipt

A JSON object, at most 1 MiB. Unknown fields and repeated fields, at any level,
make it invalid. An optional field is absent or of its type: `null` is invalid.

| Field | Type | Notes |
|---|---|---|
| `version` | string | `"silent-receipts/v1"`. Any other value: invalid. |
| `network` | string | A network name. |
| `prover` | string | `"receiver"` or `"sender"`. |
| `address` | string | The silent payment code, version 0 (the data part is `q`, 106 characters for the two keys, and the checksum: 113 in all), in its canonical form: lower case, as re-encoded from its decoded keys. Later versions are not readable. |
| `txid` | string | 64 lowercase hex digits. |
| `verifier` | string | 1 to 256 bytes of UTF-8, not only white space (Unicode White_Space), no control characters (Unicode category Cc). |
| `claim` | string | `"paid"` or `"not_paid"`. |
| `shared_secret` | string, optional | `ser_P(S)` in hex, 66 digits. |
| `dleq_proof` | string, optional | 64 bytes in hex: BIP374 `e \|\| s`. |
| `not_payable` | string, optional | One of `no_taproot_outputs`, `unknown_segwit_input`, `no_eligible_inputs`, `input_keys_cancel`. Set instead of the previous two when no silent payment can exist in the transaction (section 5.3). |
| `outputs` | array | Objects `{vout, k, amount_sats, spend_sig?}`: non-negative integers below 2^32, 2^32 and 2^64. `spend_sig` is 64 bytes of hex. |
| `timestamp` | string, optional | An OpenTimestamps proof file, in hex. |

For a payable transaction, every field except `timestamp` is either covered by
the proof or recomputed by the verifier. `timestamp` stands on its own, so it can be attached or upgraded
after the receipt is issued.

## 4. Evidence and the checked transaction

```json
{ "network": "signet",
  "tx": "<transaction with witness, hex>",
  "parents": ["<transaction, hex>", ...],
  "block": { "header": "<80 bytes, hex>", "height": 0, "index": 0,
             "branch": ["<32 bytes, display order>", ...] } }
```

`block` is optional. Evidence that does not have this shape, or has unknown
fields, fails `read_transaction`. Parents may be given without their witnesses,
in any order, with duplicates and extras.

The checks below turn evidence into a *checked transaction*. When one fails, the
verdict is `INVALID` and the failed step is the one named.

### 4.1 `read_transaction`

- `network` is a network name; `tx` decodes as Bitcoin Core decodes it (BIP144
  marker with flag 1, not every witness empty when the flag is set, minimal
  CompactSize lengths), with no bytes left over, as a transaction with at least
  one input and one output.
- Every output's value, as a signed 64-bit integer, is from 0 to
  21 000 000 × 10^8, and so is their sum (Bitcoin Core's CheckTransaction). An
  unsigned reading gives the same result: a negative value is above the limit.
  Parents are exempt.
- The transaction's serialization without witness is not exactly 64 bytes long.
  Such a transaction cannot be told apart from an inner merkle node. (Parents
  are exempt: they are found by txid, never by merkle proof.)

### 4.2 Eligibility shortcut

If no output is taproot (`OP_1 <32 bytes>`), the transaction is *not payable*
with reason `no_taproot_outputs`, and section 4.3 is skipped: no input can
change that. Otherwise, a coinbase transaction (one input, spending the null
outpoint) is not payable with reason `no_eligible_inputs`, and 4.3 is skipped.

### 4.3 `authenticate_inputs`

Every parent must decode as `tx` does (else **`read_transaction`** fails). For
every input, find among `parents` a transaction whose computed txid equals the
input's outpoint txid; the spent coin is its output `vout`. A missing parent or
output fails this step.

Then classify the input by the coin's script, applying these rules in order.
"Fail" fails this step. The witness *stack* is the witness without a BIP341
annex: if there are at least two items and the last starts with `0x50`, the
last is the annex and is removed.

**Taproot** (`OP_1 <32 bytes>`)
- The scriptSig must be empty and the output key a valid x-only point; else fail.
- Stack empty: fail.
- One item: a key-path spend. The key is the output key with even Y. The item is
  a BIP341 signature: 64 bytes (hash type 0), or 65 bytes whose last byte is one
  of `0x01 0x02 0x03 0x81 0x82 0x83`. It must verify against the output key and
  the BIP341 signature hash for this input, with all spent coins and the annex if
  any. Otherwise fail. *Knowledge: signature.*
- Two or more items: a script-path spend. The last item is the control block,
  the one before it the script. The control block must parse, and commit the
  script and its internal key to the output key (BIP341); otherwise fail. It
  parses as BIP341 says: 33 + 32m bytes with m at most 128, and a valid x-only
  internal key. Its leaf version (first byte & `0xfe`) must not be `0x50`. Consensus
  allows that version, but it is non-standard, and the reference
  implementation's parser refuses it. If the internal key, bytes 1
  to 32 of the control block, is the NUMS point `H` of BIP341 (x =
  `50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0`), the input
  is *skipped*. Otherwise the key is the output key with even Y. *Knowledge:
  none.*

**P2WPKH** (`OP_0 <20 bytes>`) and **P2SH-P2WPKH**
- P2SH (`OP_HASH160 <20> OP_EQUAL`): if the scriptSig is not exactly the 23
  bytes `0x16 0x00 0x14 <20 bytes>`, the input is *skipped*. Otherwise
  `hash160` of its last 22 bytes must equal the P2SH hash (else fail), and the
  key hash is its last 20 bytes.
- P2WPKH: the scriptSig must be empty (else fail); the key hash is the program.
- The witness, counting every item, must hold exactly two (else fail). `hash160` of the second
  must equal the key hash (else fail). If it is not 33 bytes, the input is
  *skipped*. It must be a valid compressed point (else fail).
- The first item is the signature: its last byte is the hash type, and the rest
  must be strict DER (BIP66); empty or not DER fails. If the hash type is one of
  `0x01 0x02 0x03 0x81 0x82 0x83`, the signature must verify under BIP143 for
  this input, else fail: *knowledge: signature*. With any other
  hash type, *knowledge: hash only*.

**P2PKH** (`OP_DUP OP_HASH160 <20> OP_EQUALVERIFY OP_CHECKSIG`)
- The witness must be empty, else fail.
- The key is the last 33-byte window of the scriptSig, scanning from the end,
  whose `hash160` equals the key hash and that is a valid point. If none, the
  input is *skipped*. (This is BIP352's rule.)
- If the scriptSig is exactly two pushes, each minimal as Bitcoin Core's
  MINIMALDATA rule requires, the second 33 bytes, and the first parses as a
  strict DER signature with a hash type from the list above, it must verify
  with the key found, under the legacy signature hash; else fail. *Knowledge:
  signature.*
  Otherwise *knowledge: hash only*: the txid covers the scriptSig, and a block
  vouches for it.

**Other scripts**: a witness program of version 2 to 16 marks the whole
transaction *unknown SegWit*. Anything else is *skipped*.

### 4.4 Shared inputs

In this order:
- any input marked unknown SegWit: not payable, `unknown_segwit_input`;
- no input contributed a key: not payable, `no_eligible_inputs`;
- the keys sum to the point at infinity: not payable, `input_keys_cancel`;
- otherwise `A` is the sum, `input_hash` is BIP352's (over the smallest outpoint
  of **all** inputs and `A`), and the tweak point is `T = input_hash · A`.

A hash that must be a scalar (`input_hash` here, `t_k` in section 5.4) and is 0
or not below `n` makes the evidence unusable. The chance is about 2^-128.

### 4.5 `check_block`

Only if `block` is present **and** the verifier has an anchor; without an
anchor, `block` is not read at all. Anything here that does not parse, or a tip
below the block, also fails this step.

- `branch` has at most 32 entries and `index < 2^len(branch)`.
- Starting from the txid, combine with each branch entry (`sha256d(left ||
  right)`, internal order; the entry is on the left when bit *i* of `index` is
  1). Fail if, at a level where the node is on the right, it equals the entry
  (CVE-2012-2459), or if any 64-byte `left || right` *reads as a transaction*:
  byte 4 is `0x01`; `s = byte 41 ≤ 4`; byte `46+s` is `0x01`; the 8 bytes from
  `47+s`, little-endian, are at most 21 000 000 × 10^8; and byte `55+s` equals
  `4 − s` (CVE-2017-12842).
- The result must equal the header's merkle root.
- The anchor's network must be the evidence's network, its height `block.height`,
  its block hash the header's hash, and its tip height at least that height.
- Confirmations are `tip − height + 1`.

Without `block` or without an anchor the transaction is *unconfirmed*: zero
confirmations. This is not a failure of the evidence.

A verifier whose source has never heard of the transaction reports `UNCONFIRMED`
with a failed `check_block` step, once the receipt has parsed (section 7,
step 0).

## 5. The statement and its proofs

### 5.1 The statement

```
m = tagged_hash("SilentReceipts/v1/statement",
                enc(network) || enc(prover) || enc(claim) ||
                enc(txid) || enc(address) || enc(verifier))
```

with the strings exactly as they appear in the receipt (`txid` in display hex).

### 5.2 The shared secret

`S = b_scan · T = (input_hash · a) · B_scan`, BIP352's shared secret, where `a`
is the sum of the input secret keys, each negated if it is a taproot key with
odd Y.

`dleq_proof` is a BIP374 proof with message `m`:

| Prover | secret `a` | `A = a·G` | base `B` | `C = a·B` |
|---|---|---|---|---|
| receiver | `b_scan` | `B_scan` | `T` | `S` |
| sender | `input_hash · a` | `T` | `B_scan` | `S` |

BIP374 v0.3.1 rules apply: the challenge is reduced mod `n`, and a proof with
`e ≥ n` or `s ≥ n` is rejected.

### 5.3 Not payable

When section 4 finds the transaction not payable, the only valid receipt has
`claim` `not_paid`, `not_payable` set to the reason, no `shared_secret`, no
`dleq_proof`, and no outputs. It follows from public data and discloses nothing.

### 5.4 Payments

```
K = min(2323, max(256, number of taproot outputs))
for k in 0 .. K-1:
    t_k = tagged_hash("BIP0352/SharedSecret", ser_P(S) || ser32(k))   (as a scalar)
    P_k = B_spend + t_k · G
    every taproot output whose key equals x(P_k) is a payment (vout, k, value)
```

Every such output is listed, so two outputs with the same key are both payments
with the same `k`.

Payments are listed in ascending `vout`. Scanning does not stop at the first
`k` without a match: labelled variants of a code share the numbering, so a
payment to a label the verifier has never heard of can take `k = 0`.

### 5.5 Ownership

`spend_sig` on an output is a BIP340 signature by the output's own key over

```
tagged_hash("SilentReceipts/v1/ownership", m || ser32(vout))
```

It shows that the receiver could spend the output when the receipt was issued.
Only receiver receipts may carry one.

## 6. Timestamps

`timestamp` is an OpenTimestamps proof file of the code: the stamped file holds
exactly `address`, with no newline. A verifier reads this subset of the format:

- Magic `00 4f70656e54696d657374616d7073 0000 50726f6f6600 bf89e2e884e89294`
  (`"\0OpenTimestamps\0\0Proof\0"` followed by 8 fixed bytes), version varuint
  `1`, file hash op `0x08` (SHA256), then the 32-byte digest. It must equal
  `sha256(address)`.
- Then a tree. A node is one or more branches; every branch but the last is
  preceded by `0xff`. A branch is either an attestation (`0x00`, an 8-byte type,
  a varbytes payload) or an operation followed by a node: `0x02` SHA1, `0x03`
  RIPEMD160, `0x08` SHA256, `0xf0` append(varbytes), `0xf1` prepend(varbytes).
- Varuints are little-endian base 128, at most 9 bytes. Varbytes are a varuint
  length and the bytes.
- Limits: 64 KiB once decoded from hex; at most 256 operations on any path from
  the file digest; message 4096 bytes; operand 1 to 4096 bytes; attestation
  payload 8192 bytes; at most 16 distinct Bitcoin attestations (height and
  merkle root), so a verifier fetches at most 16 headers. Varuints need not be
  minimal. Unknown operations, trailing bytes, or any limit exceeded: invalid.
- Attestation `0588960d73d71901` (Bitcoin): the payload is exactly one varuint,
  the height, below 2^32; the message at that point must be 32 bytes (for every Bitcoin
  attestation, whether or not its header is known), and is the merkle root
  (internal order) of that Bitcoin **mainnet** block. `83dfe30d2ef90c8e`:
  pending. Other types are ignored.

Status, in order:

1. no `timestamp`: `absent`;
2. not hex, unparseable, or a digest other than `sha256(address)`: **invalid**;
3. for each Bitcoin attestation, lowest height first, for which the verifier has
   the header: if the merkle root differs, **invalid**;
4. no attestation has a header: `header_missing` (with the lowest such height)
   if there is any Bitcoin attestation, else `pending`;
5. the earliest attestation with a header gives `(height, time)`. If the payment
   is unconfirmed: `payment_unconfirmed`;
6. on mainnet compare heights, on any other network block times (the payment
   block's header time against the Bitcoin block's): `age = payment − stamp`.
   `age ≤ 0` (or negative): `after_payment`; `age < gap`: `too_close`;
   otherwise `before_payment`. `gap` is `min_gap_blocks` on mainnet and
   `min_gap_secs` elsewhere.

## 7. Verification

The verifier performs these steps in order, and stops at the first failure with
the verdict `INVALID`. An `INVALID` report lists no outputs, keeps the caveats
already added, and has the timestamp status `absent`.

0. **`read_receipt`**, parsing: at most 1 MiB of JSON; `version` is read first
   and must be v1; then every field as in section 3, by JSON type, with the
   allowed strings for `prover`, `claim` and `not_payable`; `network` is a
   network name and `txid` is 64 hex digits. A failure here gives no caveats.
   - If the verifier's source does not know the transaction: `UNCONFIRMED`, with
     a failed `check_block` step and nothing else.
   - Section 4 on the evidence. Its failures come next.
1. **`read_receipt`**: `verifier` follows the rules; `address` decodes as a
   version 0 code whose two keys are valid points, and equals its canonical form; `network` equals the evidence's network and the code's
   HRP fits it; `txid` equals the computed txid.
2. **`check_expectations`**: for address, then txid, then verifier: if the policy
   names one, it must equal the receipt's exactly (bytes, case included), else
   fail. If not, add the caveat
   `address_not_checked`, `txid_not_checked` or `verifier_not_checked`.
3. **`check_secret`**:
   - not payable, and `not_payable` names the same reason: passes, provided
     `shared_secret` and `dleq_proof` are absent; no payments.
   - not payable, otherwise: fail. Payable, but `not_payable` set: fail.
   - otherwise both `shared_secret` (a valid point, lowercase hex) and
     `dleq_proof` (64 bytes, lowercase hex) are present and the proof verifies
     (section 5.2) for the receipt's `prover`.
4. **`find_payments`** (section 5.4), with the proven `S`.
5. **`check_claim`**: `paid` needs at least one payment, `not_paid` none, and
   `outputs` must list exactly the payments, as `(vout, k, amount_sats)` in order.
6. **`check_ownership`**: each `spend_sig` present must be lowercase hex of a
   valid signature (section 5.5) on a receiver receipt; else fail.
7. **`check_timestamp`**: section 6. Only *invalid* fails.
8. **Conclusion**. Caveats are added in this order:
   - `few_confirmations` if there are 1 to 5 confirmations;
   - `script_path_input` if the transaction is payable and an input that
     contributed a key has *knowledge: none*;
   - `shared_inputs` for a sender's `paid` receipt on a transaction with more
     than one input, counting every input, eligible or not;
   - `code_not_verified` unless the code counts as genuine. It does for any
     `not_paid` receipt; for a receiver's `paid`, when the timestamp is
     `before_payment`, or the policy names the address *and* states
     `code_known_before_payment`; for a sender's `paid`, when the policy names
     the address.

   Then, with `needed = max(1, min_confirmations)`: fewer confirmations than
   `needed` gives a failed **`check_block`** step and `UNCONFIRMED`, with the
   payments found still listed. Otherwise
   the verdict is `NOT_PAID_PROVEN` for `not_paid`, `PAID_PROVEN` for a genuine
   `paid`, and `PAID_CODE_UNVERIFIED` otherwise.

Only `PAID_PROVEN` and `NOT_PAID_PROVEN` settle the question.

## 8. Policy

| Field | Default | |
|---|---|---|
| `expected_address`, `expected_txid`, `expected_verifier` | none | From the verifier's own records. |
| `code_known_before_payment` | false | The verifier's own statement that it knew `expected_address` before the payment. |
| `min_confirmations` | 1 | |
| `min_gap_blocks` | 144 | Timestamp age needed on mainnet. |
| `min_gap_secs` | 86400 | Timestamp age needed elsewhere. |

The gap guards against a code built *after* seeing a payment in the mempool.

## 9. Issuing receipts

A prover computes `S` and the payments as above. Before revealing a secret, a
conforming prover refuses, unless its user explicitly allows it:

- **an unconfirmed transaction.** Its parents may be invented, and with them
  keys that let the requester turn the receipt into the secret of another
  payment.
- **an input with knowledge "none"** (a taproot script-path spend), or **"hash
  only" while unconfirmed.** Nothing shows that anyone knows such a key, so the
  requester can choose it. Take a script-path input whose internal key is the
  tweak point `T'` of someone else's payment, alone in a transaction. Its key is
  `±(T' + t·G)`, with `t` the public taproot tweak. The receipt's `S` then gives
  `b_scan · T' = ±(S / input_hash) − t · B_scan`, the other payment's secret.
- **a sender's `not_paid`.** A requester can offer a code whose scan key is a
  known offset `o` from someone else's: `B' = B_target + o·G`. The receipt then
  gives `S_target = S − o · T`, revealing whether the transaction paid them.
  A sender's `paid` receipt has the same property: the code paid may itself be
  such an offset, and the receipt then shows whether the same transaction also
  paid the target.

Not-payable receipts disclose nothing and need no such care.

## 10. What a receipt does not say

- **Who paid.** A receiver's receipt says nothing about the sender. A sender's
  receipt shows knowledge of `input_hash · a` for the *sum* of the input keys:
  with several inputs, one participant can choose a script-path input so that
  they alone know the sum. Attribution holds only for transactions with one
  payer.
- **Anything about other transactions, except** that `S` also reveals payments
  to labelled variants of the code in this transaction, and payments to the code
  in any transaction whose input keys have the same sum `A`:
  `S_2 = (input_hash_2 / input_hash_1) · S_1`, and both input hashes are
  public. Wallets should not reuse input keys.
- **That the receiver still holds the funds.** An ownership signature shows only
  that they could spend them when the receipt was issued.

## 11. BIP375

A BIP375 ECDH share is `C = a · B_scan`, without the input hash. It converts to
this specification's `S = input_hash · C`; the input hash is public, so the two
forms disclose the same. This specification uses `S`, as BIP352 does. A BIP374
proof made for a BIP375 share is a proof about `C`, not `S`, and is not a valid
`dleq_proof` here: it has no message, so it binds neither the claim nor the
verifier's name. BIP375 also has per-input shares `a_i · B_scan`; a sender
receipt for several signers would need the same per-input form, and is left for
a later version.

## 12. Test vectors

`vectors.json`: `{format, comment, cases}`. Each case has:

- `receipt`: the file, as text;
- `evidence` (section 4), or null: the verifier's source does not know the
  transaction;
- `anchor`, or null: `{network, height, block_hash, tip_height}`, the verifier's
  view of the best chain;
- `policy` (section 8): `expected_*` may be absent; the rest are always given;
- `bitcoin_headers`: height → 80-byte header in hex;
- `expected`:

```json
{ "verdict": "PAID_PROVEN", "failed_step": "check_secret" (only if a step failed),
  "timestamp": "absent", "outputs": [[vout, k, amount_sats]], "caveats": ["..."] }
```

`timestamp` is the status from section 6 when `check_timestamp` ran to the end,
and `absent` otherwise, including for every `INVALID` verdict. A conforming
verifier reproduces every field.

`crosscheck/` holds a verifier in Python, written from this document alone,
without reading the reference implementation. It reproduces every case.
