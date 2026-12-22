# crosscheck: an independent Silent Receipts v1 verifier

A pure-Python verifier for the Silent Receipts v1 format. It was written from
`spec/SPEC.md` alone, plus the public BIPs it cites (340, 341, 143, 66, 352,
374, OpenTimestamps). Nothing under `crates/` (the Rust reference
implementation) was read. The aim is to test the specification, not to pass
the vectors: where the spec's text and a vector disagree, the code follows
the spec and the run reports the difference.

## Running

    python3 crosscheck/verify_vectors.py [path/to/vectors.json] [-v]

The default path is `spec/vectors.json`. Each case's `verdict`, `failed_step`,
`timestamp`, `outputs` and `caveats` are compared with `expected`. Every
mismatching field is printed on one line. The exit status is 0 only if every
case matches. `-v` also prints the verifier's internal reason for a mismatch.

It needs Python 3.10 or later and the standard library only. A full run takes
about 3 seconds.

Current result: every case matches. The first run found 2 of 51 cases where
the spec and the vectors disagreed, and about twenty places where the spec was
silent; SPEC.md was clarified for each, and the comments in `verifier.py` now
cite the rule they follow.

## Layout

| File | Contents |
|---|---|
| `verify_vectors.py` | Runs the vectors and compares the results |
| `verifier.py` | Sections 3–8 of the spec: receipt parsing, evidence checks, proofs, payments, timestamps, verdict |
| `secp.py` | secp256k1, BIP340 Schnorr, ECDSA, strict DER (BIP66), BIP374 DLEQ |
| `tx.py` | Transaction parsing, txid, script templates, legacy/BIP143/BIP341 sighash |
| `bech32m.py` | Bech32m without the 90-character limit (silent payment codes) |
| `ots.py` | The OpenTimestamps subset of section 6 |
| `ripemd160.py` | Pure-Python RIPEMD160, copied verbatim (MIT, Pieter Wuille). Used only when `hashlib` lacks RIPEMD160 |

Before changing behaviour to match a new set of vectors, check whether the
spec's text supports the change. If it does not, the spec needs fixing.
