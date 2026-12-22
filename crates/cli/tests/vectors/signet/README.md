# Real-chain test vectors (signet)

The transactions here were broadcast, relayed and mined by signet nodes that know
nothing about this project. `tests/signet.rs` checks receipts against them, so
the tool is tested against Bitcoin and not only against itself.

Everything here is public: transactions, merkle proofs, block headers and
receipts. There is no key material. Receipts are parsed with unknown fields
refused, so nothing beyond the format can hide in one.

The suite runs offline from a fresh clone: `cache/` holds what `receipt fetch`
saved from mempool.space on 2026-12-22, including the chain view each check is
anchored to and the Bitcoin mainnet headers for the timestamp.

## What each vector is for

| Role | Receipts | Why it is here |
|---|---|---|
| `faucet-payment` | receiver, with ownership | Sent by the silentpayments.dev faucet, a sender implementation we did not write. Two independent codebases derive the same BIP352 secret. |
| `spend-of-faucet-payment` | receiver, "not paid" | Our spend of that payment with the derived key `p_0 = b_spend + t_0`. Signet consensus accepted it, so the derivation is right. |
| `demo-payment` | receiver (with a real OpenTimestamps proof), receiver with ownership, sender | See "timestamp" below. |
| `second-payment`, `live-payment` | receiver, sender | Paid to the same code from the same sender key. Their receipts' secrets are linked by a public multiplier: the cost of key reuse (`reused_sender_key_links_siblings`). |
| `non-payment` | receiver, "not payable" | No taproot output: the receipt says "not paid" and discloses nothing. |

## The timestamp

The demo's code was stamped with the standard `ots` client and lands in Bitcoin
block 959278, at 15:38:33 UTC on 2026-07-23. The payment was mined in signet
block 314449, 532 seconds later. Under the default one-day gap the verdict is
`PAID_CODE_UNVERIFIED`: nine minutes is not enough to rule out a code built
from a payment seen waiting in the mempool. With `--min-gap-secs 532` it is
`PAID_PROVEN`.

## Rebuilding

The receipts were made with the archived demo identities, on the machine that
holds their keys:

```bash
receipt fetch --network signet --txid <txid> --cache cache
receipt prove --offline --cache cache --keys <identity>/keys.json --txid <txid> \
  --verifier "Silent Receipts test vectors" [--own] [--timestamp address.txt.ots] --out receipts/<role>.json
receipt prove-sent --offline --cache cache --sender sender.json --to <code> --txid <txid> \
  --verifier "Silent Receipts test vectors" --out receipts/sent-<txid prefix>.json
```

`manifest.json` lists each transaction's block and receipts. Any of them can be
looked up at `https://mempool.space/signet/tx/<txid>`.
