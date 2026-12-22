# Silent Receipts

**Receipts for Bitcoin silent payments (BIP352): prove that one transaction paid, or did not pay,
a silent payment code, in a receipt issued to a named verifier, without revealing your scan key.**

Built at bitcoin++ Toronto 2026. Crypto core: [bdk-sp](https://github.com/bitcoindevkit/bdk-sp).
Think of it as Monero's `InProof`/`OutProof`, ported to Bitcoin. The format is specified in
[`spec/SPEC.md`](spec/SPEC.md), with test vectors.

## Two strings, never conflated

- **The silent payment code**: `sp1…` (mainnet) or `tsp1…` (testnets). The thing you *publish*:
  on a website, an invoice, a DM. It **never appears on-chain**.
- **The on-chain output**: an ordinary-looking `bc1p…` taproot output, where money actually lands.
  Nothing public connects an output to a code.

When someone pays your code, their wallet derives a fresh output from their transaction's input
keys and your code. Only you, holding the **scan key**, can find it.

## Why

Nobody can see what your code received. That is the feature, and it cuts both ways:

- **The fake payment claim.** Someone points at *any* transaction: "that was me paying your code;
  where's my refund?" Nothing on-chain says otherwise, and proving it used to mean surrendering
  your scan key: every payment, past and future.
- **The payment denial.** A merchant who *was* paid says "never arrived, send it again." No public
  data connects the payment to his code, so the lie is cheap.
- **The audit.** An accountant needs to see one payment, not your whole history.

Silent Receipts settles each, one transaction at a time.

## One primitive, four sentences

A receipt reveals the transaction's BIP352 shared secret `S`, with a BIP374 DLEQ proof that it is
genuine. The proof also binds the statement: network, prover, claim, transaction, code and the
verifier's name. The verifier re-derives, from public chain data, every output where a payment to
the code could be (`P_k = B_spend + hash(S‖k)·G`), and checks the claim.

| | "paid" | "not paid" |
|---|---|---|
| **Receiver proves** (`receipt prove`) | "this payment went to me" | "this transaction paid my code nothing" |
| **Sender proves** (`receipt prove-sent`) | "I paid your code" | "my transaction did not pay that code" (refused by default, see below) |

The proof is what makes "not paid" mean something: without it, a liar could reveal a wrong
secret, every slot would look empty, and a false "nothing arrived" would verify.

**Ownership** (`--own`): the receiver also signs with each output's own key, turning "I detected
this payment" into "I could spend it when I issued this receipt". Past tense: the output may have
been spent since, and a receipt is never proof of funds.

**Transactions that cannot pay anyone** (no taproot output, no eligible input) get a "not paid"
receipt that follows from public data alone and discloses nothing.

## Verdicts

| Verdict | Meaning | Exit |
|---|---|---|
| `PAID_PROVEN` | In the chain, paid the code, and the code is known to be genuine | 0 |
| `NOT_PAID_PROVEN` | In the chain, and paid the code nothing | 0 |
| `PAID_CODE_UNVERIFIED` | An output matches, but nothing shows the code existed before the payment | 3 |
| `UNCONFIRMED` | Consistent so far, but not in the verifier's chain, or not deep enough | 3 |
| `INVALID` | False, altered, or not what was asked for | 3 |

The report also lists every check performed and **caveats**, for example when you did not say
which code, transaction or verifier name you expected.

### Why "paid" needs a genuine code

Anyone can build a code *after* seeing a payment, so that it matches someone else's output. So a
"paid" receipt is only `PAID_PROVEN` when the code is shown to be older than the payment:

- the receipt carries an **OpenTimestamps** proof of the code in a Bitcoin block at least a day
  (144 blocks on mainnet) before the payment. `receipt keygen` prints the command to stamp it;
  `receipt timestamp` attaches the finished stamp; or
- you recorded the code yourself before the payment, for example on an invoice, and say so:
  `--expect-address CODE --code-known-before-payment`. Disputes between the two parties are this
  case.

A sender cannot choose the receiver's code, so a sender's "paid" receipt only needs you to name the
code (`--expect-address`).

## Quickstart

```bash
cargo build --release          # Rust 1.85 or later
R=./target/release/receipt

# 1. Keys and code (signet). Timestamp the code before anyone pays it.
$R keygen --network signet --out data/keys.json
printf '%s' "$($R address)" > address.txt && ots stamp address.txt

# 2. Get paid to the printed tsp1… code, then save the chain data.
$R fetch --txid <txid> --network signet

# 3. Issue a receipt (once the stamp is in a Bitcoin block: ots upgrade address.txt.ots).
$R prove --txid <txid> --verifier "Acme Auditors" --own --timestamp address.txt.ots --out receipt.json

# 4. The verifier checks it against the chain (mempool.space unless --esplora or --node).
$R verify --receipt receipt.json --expect-verifier "Acme Auditors" --expect-address <code> --format text

# Sender side, with the sender's keys:
$R prove-sent --txid <txid> --to <code> --verifier "Acme Auditors" --sender data/sender.json
```

Chain data comes from Esplora (mempool.space by default) or your own Bitcoin Core node
(`--node URL --node-cookie FILE`; no `txindex` needed with `--block`). `--offline` uses only saved
data, including the saved chain tip, and the report says so: use it only with a cache you saved
yourself.

Demo server (signet). Its testing wallet is off unless `DEMO_PASSWORD` is set, 20 characters or
more (`python3 -c 'import secrets; print(secrets.token_urlsafe(24))'`):

```bash
DEMO_PASSWORD=... RECEIPT_BIN=target/release/receipt python3 web/serve.py   # http://127.0.0.1:8552
DEMO_PASSWORD=... docker compose up --build
```

## Layout

```
crates/core     the library: no files, no network. prove_received, prove_sent, verify;
                CheckedTransaction is the only way in, and results are data (Report).
crates/chain    chain sources: Esplora and Bitcoin Core, behind one trait.
crates/cli      the `receipt` command, and the demo wallet.
crates/testkit  deterministic transactions and blocks for tests and vectors.
spec/           SPEC.md and vectors.json.
crosscheck/     an independent verifier in Python, written from SPEC.md alone.
web/            demo server and pages: display only, every check is in the CLI.
```

## How we know it works

```bash
cargo test --workspace                                           # offline
BITCOIND=/path/to/bitcoind cargo test -p silent-receipts-cli --test regtest
python3 crosscheck/verify_vectors.py spec/vectors.json
scripts/mutation_sweep.py --jobs 4
```

- **Official vectors.** Every BIP352 send/receive vector and every BIP374 DLEQ vector passes
  through this code's own input classification, scanning and proofs.
- **Attacks, computed.** `crates/core/tests/attacks.rs` carries out each attack in "What a receipt
  does not say" with real scalars, and shows the prover refuses it by default.
- **A real node.** The regtest test runs Bitcoin Core: bitcoind accepts the wallet's payments and
  the spend of a received output, receipts prove them, and a reorganisation turns a proven receipt
  `UNCONFIRMED` and back.
- **Real chain data.** `crates/cli/tests/signet.rs` checks receipts against real signet
  transactions, committed as public data. One was sent by the
  [silentpayments.dev](https://silentpayments.dev) faucet, a sender implementation we did not
  write; another is our spend of it with the derived key, which signet consensus accepted. The
  demo's code was stamped with the standard `ots` client 532 seconds before it was paid, so its
  receipt is, correctly, "too close" under the default gap.
- **Specification vectors.** 82 cases (valid, forged, altered chain data) in `spec/vectors.json`.
  A verifier in Python, written from SPEC.md alone without reading the Rust code, reproduces every
  one.
- **Mutation sweep.** `scripts/mutation_sweep.py` breaks each security check in turn (70 of them)
  and requires a failing test for each.

## What a receipt does not say

- **Who paid.** A receiver's receipt says nothing about the sender. A sender's receipt shows
  knowledge of the transaction's combined input key; with several inputs, one participant can
  arrange to know it alone, so it attributes the payment only when there is one payer.
- **Anything about your other payments, with two exceptions.** `S` also reveals payments in *this*
  transaction to labelled variants of the code. And it converts to the secret of any transaction
  whose input keys sum to the same point: `S₂ = (input_hash₂ / input_hash₁) · S₁`, both public. The
  signet vectors show it on real data: two of the demo's payments came from one reused key. Payers
  should not reuse keys; the demo wallet now sends change to fresh ones.
- **That you still hold the money.** Ownership signatures are about the moment of issue.
- **Anything to someone without the file.** A receipt names its verifier, and the name is bound by
  the proof, but anyone holding the file can check it.

## What provers refuse

`receipt prove` and `prove-sent` refuse, unless told otherwise, to reveal a secret when the
requester could have chosen something in the transaction:

- **unconfirmed transactions** (`--allow-unconfirmed`): parents can be invented;
- **inputs whose key nobody has shown to know**, such as taproot script-path spends
  (`--allow-unproven-inputs`). A requester who builds a transaction with a script-path input whose
  internal key is the tweak point of someone else's payment gets, from your receipt, that
  payment's secret;
- **a sender's "not paid"** (`--allow-not-paid`). A requester can offer a code whose scan key is a
  known offset from a third party's; the receipt then gives the third party's secret for that
  transaction.

## Security notes

- Evidence is checked, not trusted: every spent coin is looked up in its parent, whose id must
  match; every counted input's signature is verified; the transaction must be in the verifier's
  best chain. Altering the saved coins or a witness gives `INVALID`.
- `keygen` refuses to overwrite keys and writes them readable only by you; `--out` replaces only
  a file that already holds a receipt.
- The demo wallet's endpoints need a password of 20 characters or more, compared in constant time;
  failed logins are slowed rather than counted, so nobody can lock the operator out. Sessions use
  an `HttpOnly`, `SameSite=Strict` cookie and a CSRF token on every change. The server listens on
  localhost unless `BIND` is set, and takes at most 64 connections at once.

## OpenTimestamps (gratuitous)

Exactly **one** timestamp in this project is load-bearing: the code's. `scripts/ots_everything.sh`
stamps everything else anyway: every receipt, this README, the specification, the binary, the web
page, the server, itself, and then the proofs of the proofs. The demo server timestamps every
verification it runs.

## License

MIT
