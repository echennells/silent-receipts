# Real-chain test vectors (signet)

Transactions in this directory were broadcast, relayed, and mined by signet
nodes that know nothing about this repository. `tests/signet.rs` runs the
adversarial matrix against them, so the claims Silent Receipts makes are tested
against Bitcoin rather than only against itself.

Everything here is **public data**: transaction bytes, prevouts, and receipt
bundles. No key material. That is not an accident of packaging — it is the
tool's central claim, made checkable: a receipt can be handed to anyone, and
`tests/signet.rs::vector_bundles_contain_only_public_material` enforces it.

Because the vectors are self-contained, the suite runs from a fresh clone with
no network, no node, and no `data/` directory.

## What each vector is for

| Role | Why it is here |
|---|---|
| `faucet-payment` | Sent by **silentpayments.dev's faucet** — a sender implementation we did not write. A receipt that verifies against it means two independent codebases derived the same BIP352 shared secret. |
| `spend-of-faucet-payment` | Our spend of that payment using the derived key `p_0 = b_spend + t_0`. It is in a block, so **signet consensus validated the derivation** the receipt asserts. No receipt is minted from it; it is evidence *about* the faucet payment. |
| `demo-payment`, `second-payment`, `live-payment` | Three separate transactions paying the **same** code. Cross-transaction containment is only testable with more than one: revealing the secret for one must not unlock the others. |
| `live-payment` | Constructed, signed and broadcast by this repo's own `receipt send`, then mined. Send and receive are separate code paths; this is where they meet. |
| `non-payment` | A real transaction that pays this code nothing — the basis of a `NOT_PAID_PROVEN` receipt. |

Verify any of them on a public explorer: `https://mempool.space/signet/tx/<txid>`.
`manifest.json` records the block height and hash each was mined in.

## Identities

These transactions do not all pay the same silent payment code. The demo
rotates its identity — the GUI's "fresh demo" button archives the old keys — so
the faucet payment from the original bring-up belongs to an archived identity.
Bundles are minted with whichever known identity actually received the payment,
discovered rather than assumed (`pick_keys` in the build script).

## Rebuilding

```bash
cargo build --release
python3 scripts/build_signet_vectors.py --refresh-bundles
```

Requires network access and the relevant `data/keys.json` (or an archived
identity under `data/archive/`) to re-mint bundles. Without `--refresh-bundles`
only the chain data is refreshed. To add a newly broadcast payment:

```bash
python3 scripts/build_signet_vectors.py --refresh-bundles --add <txid>
```

The transaction must already be **mined** — an unconfirmed vector is refused,
since a vector that can be reorged out is not evidence of anything.
