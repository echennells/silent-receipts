#!/usr/bin/env python3
"""Assemble the committed real-chain test vectors in tests/vectors/signet/.

`tests/integration.rs` and `tests/adversarial.rs` build synthetic transactions
in-process: fast, deterministic, and entirely self-referential. They prove the
implementation is consistent with itself. They cannot prove it agrees with
Bitcoin.

This script freezes a set of *real, mined signet transactions* — plus the
receipts minted from them — into a directory that ships with the repo, so
`tests/signet.rs` can run the same adversarial matrix against genuine chain
data offline, from a fresh clone, with no keys and no network.

Only public data is written: transaction bytes, prevouts, and receipt bundles.
The scan key never leaves data/keys.json — which is exactly the property the
tool exists to provide.

    python3 scripts/build_signet_vectors.py [--refresh-bundles]

--refresh-bundles re-mints the bundles with the local keys.json (needed only
when the demo identity changes). Without it, existing bundles are left alone
and only the chain data is refreshed.
"""
import argparse
import json
import os
import subprocess
import sys
import urllib.request

ESPLORA = os.environ.get("ESPLORA", "https://mempool.space/signet/api")
VECTORS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "tests", "vectors", "signet")
RECEIPT = os.environ.get("RECEIPT_BIN", "target/release/receipt")
KEYS = os.environ.get("KEYS_FILE", "data/keys.json")

# The transactions the suite reasons about. `role` is what each one is FOR —
# a vector nobody can explain the purpose of is a vector nobody will maintain.
#
# Note that these transactions do not all pay the same silent payment code: the
# demo rotates its identity (the GUI's "fresh demo" button archives the old
# keys), so the faucet payment from the original bring-up belongs to an
# archived identity. Bundles are therefore minted with whichever known identity
# the transaction actually paid — discovered, not assumed, by `pick_keys`.
TXS = [
    {
        "txid": "c8c9c768b01bf144a6a45dd6886329d434776e86c58cd766c7c171b188cddf82",
        "role": "faucet-payment",
        "note": "Payment from the silentpayments.dev faucet — an EXTERNAL sender "
                "implementation. A receipt that verifies here means two independent "
                "codebases derived the same BIP352 shared secret. Paid to the "
                "original bring-up identity, now archived.",
        "claim": "paid",
    },
    {
        "txid": "aa908a1b246fd6bec9758c13ef5831ff016d04b0091263982bd63fbfa28c7185",
        "role": "second-payment",
        "note": "A second silent payment to the SAME code as demo-payment. Two "
                "receipts under one identity are what the cross-transaction "
                "containment test needs: revealing the secret for one must not "
                "unlock the other.",
        "claim": "paid",
    },
    {
        "txid": "167b39118416892b7bf4cc562b027341f647da2cea5680f2c5d7186e3128c5ca",
        "role": "spend-of-faucet-payment",
        "note": "Our spend of the faucet payment using the derived key "
                "p_0 = b_spend + t_0. Mined, so signet consensus itself validated "
                "the derivation the receipt claims. No receipt is minted from this "
                "tx; it is evidence ABOUT the faucet payment.",
        "claim": None,
    },
    {
        "txid": "3526a9fe1727a8fbc7288381f761d7add7e5cadb800b01316342db3f9b95ab67",
        "role": "demo-payment",
        "note": "Silent payment to the demo code, sent by this repo's own "
                "`receipt send`.",
        "claim": "paid",
    },
    {
        "txid": "6b5ee9e16948e2bfca1a7a31b318b7f8509929bc18fae92a494462824ff63fc1",
        "role": "non-payment",
        "note": "A real signet tx that pays this code nothing — the basis of a "
                "NOT_PAID_PROVEN receipt (Attack 1: 'I paid you, where is my refund?').",
        "claim": "not_paid",
    },
]


def key_candidates():
    """Every identity this machine knows about, current first."""
    cands = []
    if os.path.isfile(KEYS):
        cands.append(KEYS)
    archive = os.path.join(os.path.dirname(KEYS), "archive")
    if os.path.isdir(archive):
        for d in sorted(os.listdir(archive), reverse=True):
            p = os.path.join(archive, d, "keys.json")
            if os.path.isfile(p):
                cands.append(p)
    return cands


def pick_keys(txid, want_claim, cache):
    """Find the identity that makes `txid` produce `want_claim`.

    For "paid" this identifies the actual recipient. For "not_paid" every
    identity qualifies, so the current one is used — keeping the vector set's
    story coherent rather than picking an arbitrary archived key.
    """
    cands = key_candidates()
    if not cands:
        raise SystemExit("no keys.json found — cannot mint bundles")
    if want_claim == "not_paid":
        return cands[0]
    for keys in cands:
        r = subprocess.run(
            [RECEIPT, "prove", "--keys", keys, "--txid", txid, "--cache", cache,
             "--verifier", "probe", "--out", "/dev/null"],
            capture_output=True, text=True)
        if r.returncode != 0:
            continue
        try:
            if json.loads(r.stdout)["claim"] == want_claim:
                return keys
        except (json.JSONDecodeError, KeyError):
            continue
    raise SystemExit(
        f"no known identity was paid by {txid[:8]} — cannot mint a 'paid' vector.\n"
        f"tried: {', '.join(cands)}")


def get(path, binary=False):
    req = urllib.request.Request(ESPLORA + path,
                                 headers={"User-Agent": "silent-receipts-vectors"})
    with urllib.request.urlopen(req, timeout=30) as r:
        raw = r.read()
    return raw if binary else raw.decode()


def fetch_tx(txid):
    """Return (hex, prevouts, status) for a transaction, from public API data."""
    tx_hex = get(f"/tx/{txid}/hex").strip()
    meta = json.loads(get(f"/tx/{txid}"))
    prevouts = [{"scriptpubkey": vin["prevout"]["scriptpubkey"],
                 "value": vin["prevout"]["value"]} for vin in meta["vin"]]
    status = meta["status"]
    if not status.get("confirmed"):
        raise SystemExit(f"{txid} is not confirmed yet — vectors must be mined")
    return tx_hex, prevouts, status


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--refresh-bundles", action="store_true")
    ap.add_argument("--add", metavar="TXID",
                    help="add a newly broadcast tx as an extra 'live-payment' vector")
    ap.add_argument("--add-claim", default="paid")
    ap.add_argument("--add-note", default="A silent payment broadcast to signet by this repo.")
    args = ap.parse_args()

    os.makedirs(os.path.join(VECTORS, "bundles"), exist_ok=True)

    txs = list(TXS)
    if args.add:
        txs.append({"txid": args.add, "role": "live-payment",
                    "note": args.add_note, "claim": args.add_claim})

    manifest = {
        "network": "signet",
        "explorer": "https://mempool.space/signet/tx/",
        "description": "Real mined signet transactions used by tests/signet.rs. "
                       "Public data only — no key material.",
        "transactions": [],
    }

    for entry in txs:
        txid = entry["txid"]
        print(f"fetching {txid[:8]} ({entry['role']}) ...", file=sys.stderr)
        tx_hex, prevouts, status = fetch_tx(txid)

        with open(os.path.join(VECTORS, f"{txid}.hex"), "w") as f:
            f.write(tx_hex + "\n")
        with open(os.path.join(VECTORS, f"{txid}.prevouts.json"), "w") as f:
            json.dump(prevouts, f, indent=2)
            f.write("\n")

        record = {
            "txid": txid,
            "role": entry["role"],
            "note": entry["note"],
            "block_height": status["block_height"],
            "block_hash": status["block_hash"],
            "expected_claim": entry["claim"],
        }

        if entry["claim"] and args.refresh_bundles:
            keys = pick_keys(txid, entry["claim"], VECTORS)
            # Mint against the vectors dir itself so proving uses the same
            # bytes the tests will verify against.
            for own in (False, True):
                if entry["claim"] == "not_paid" and own:
                    continue  # nothing to sign when nothing was received
                name = f"{entry['role']}{'-own' if own else ''}.json"
                out = os.path.join(VECTORS, "bundles", name)
                cmd = [RECEIPT, "prove", "--keys", keys, "--txid", txid,
                       "--cache", VECTORS, "--verifier", "auditor", "--out", out]
                if own:
                    cmd.append("--own")
                r = subprocess.run(cmd, capture_output=True, text=True)
                if r.returncode != 0:
                    raise SystemExit(f"prove failed for {txid}: {r.stderr}")
                print(f"  minted bundles/{name}  (identity: {keys})", file=sys.stderr)
            # Record which published code the receipt is about, so tests can
            # reason about identity without holding any keys.
            with open(os.path.join(VECTORS, "bundles", f"{entry['role']}.json")) as f:
                record["address"] = json.load(f)["address"]

        manifest["transactions"].append(record)

    with open(os.path.join(VECTORS, "manifest.json"), "w") as f:
        json.dump(manifest, f, indent=2)
        f.write("\n")
    print(f"wrote {len(manifest['transactions'])} transactions to {VECTORS}", file=sys.stderr)


if __name__ == "__main__":
    main()
