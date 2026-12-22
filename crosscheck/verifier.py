"""Silent Receipts v1 verification, written from spec/SPEC.md alone.

Entry point: verify(receipt_text, evidence, anchor, policy, bitcoin_headers)
returns a dict shaped like a vector's `expected` object.

Section numbers in comments refer to SPEC.md.  Where the first draft of the
spec was silent or ambiguous, this code chose a reading and said so; SPEC.md
was then clarified, and those comments now cite the rule ("SPEC n:").
"""

import json
import unicodedata

import bech32m
import secp
from ots import OtsError, parse_ots
from secp import N, tagged_hash
from tx import (DecodeError, hash160, is_p2pkh, is_p2sh, is_p2tr, is_p2wpkh, parse_pushes,
                parse_tx, ser_compact_size, sha256d, sighash_bip143, sighash_legacy,
                sighash_taproot_keypath, witness_program)

MAX_MONEY = 21_000_000 * 10**8

VERSION = "silent-receipts/v1"
NETWORKS = ("mainnet", "testnet", "testnet4", "signet", "regtest")
HRP = {"mainnet": "sp", "testnet": "tsp", "testnet4": "tsp", "signet": "tsp", "regtest": "sprt"}
MAX_RECEIPT = 1 << 20
NUMS_H = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")
ECDSA_HASH_TYPES = (0x01, 0x02, 0x03, 0x81, 0x82, 0x83)
TAPROOT_HASH_TYPES = (0x01, 0x02, 0x03, 0x81, 0x82, 0x83)
K_MAX = 2323

POLICY_DEFAULTS = {
    "expected_address": None,
    "expected_txid": None,
    "expected_verifier": None,
    "code_known_before_payment": False,
    "min_confirmations": 1,
    "min_gap_blocks": 144,
    "min_gap_secs": 86400,
}

# Unicode White_Space property (PropList.txt), as SPEC 3 names it.
WHITE_SPACE = set(map(chr, [0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x20, 0x85, 0xA0, 0x1680,
                            *range(0x2000, 0x200B), 0x2028, 0x2029, 0x202F, 0x205F, 0x3000]))


class Fail(Exception):
    """A failed verification step."""

    def __init__(self, step, why=""):
        super().__init__("%s: %s" % (step, why))
        self.step = step
        self.why = why


# ====================================================================
# helpers

def _hex(s, nbytes=None, lower=False):
    """Decode a hex string; None if it is not hex of the given size/case."""
    if not isinstance(s, str) or len(s) % 2:
        return None
    if nbytes is not None and len(s) != 2 * nbytes:
        return None
    allowed = "0123456789abcdef" if lower else "0123456789abcdefABCDEF"
    if any(c not in allowed for c in s):
        return None
    return bytes.fromhex(s)


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def enc(s):
    b = s.encode("utf-8")
    return len(b).to_bytes(4, "big") + b


def ser32(i):
    return i.to_bytes(4, "big")


def decode_sp_code(address):
    """Decode a version-0 silent payment code: (hrp, B_scan, B_spend) or None.

    The code must be in canonical form: lower case, and equal to the encoding
    of its decoded keys (section 3).
    """
    if not isinstance(address, str):
        return None
    d = bech32m.decode(address)
    if d is None:
        return None
    hrp, data = d
    if not data or data[0] != 0:
        return None
    payload = bech32m.convertbits(data[1:], 5, 8, False)
    if payload is None or len(payload) != 66:
        return None
    payload = bytes(payload)
    # SPEC 3, 7: the code must re-encode from its decoded keys, so both keys
    # must be valid points; an invalid key fails read_receipt.
    b_scan = secp.decode_compressed(payload[:33])
    b_spend = secp.decode_compressed(payload[33:])
    if b_scan is None or b_spend is None:
        return None
    canonical = bech32m.encode(hrp, [0] + bech32m.convertbits(
        secp.ser_p(b_scan) + secp.ser_p(b_spend), 8, 5, True))
    if canonical != address:
        return None
    return hrp, b_scan, b_spend


# ====================================================================
# Step 0: read_receipt (parsing)

RECEIPT_FIELDS = {"version", "network", "prover", "address", "txid", "verifier", "claim",
                  "shared_secret", "dleq_proof", "not_payable", "outputs", "timestamp"}
REQUIRED_FIELDS = {"version", "network", "prover", "address", "txid", "verifier", "claim",
                   "outputs"}
OUTPUT_FIELDS = {"vout", "k", "amount_sats", "spend_sig"}


def _strict_object(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("repeated field")
    return dict(pairs)


def _reject_constant(name):
    raise ValueError("non-JSON constant " + name)


def parse_receipt(text):
    """Section 3 and step 0.  Raises Fail('read_receipt')."""
    fail = lambda why: Fail("read_receipt", why)  # noqa: E731
    raw = text.encode("utf-8") if isinstance(text, str) else text
    if len(raw) > MAX_RECEIPT:
        raise fail("larger than 1 MiB")
    try:
        # SPEC 3: unknown and repeated fields are refused at any level,
        # output objects included.
        obj = json.loads(raw.decode("utf-8"), object_pairs_hook=_strict_object,
                         parse_constant=_reject_constant)
    except RecursionError:
        raise fail("not JSON: nested too deeply")
    except (ValueError, UnicodeDecodeError) as e:
        raise fail("not JSON: %s" % e)
    if not isinstance(obj, dict):
        raise fail("not a JSON object")
    if obj.get("version") != VERSION:
        raise fail("version")
    unknown = set(obj) - RECEIPT_FIELDS
    if unknown:
        raise fail("unknown fields %s" % sorted(unknown))
    missing = REQUIRED_FIELDS - set(obj)
    if missing:
        raise fail("missing fields %s" % sorted(missing))
    for k in RECEIPT_FIELDS & set(obj):
        if k != "outputs" and not isinstance(obj[k], str):
            raise fail("%s is not a string" % k)
    if obj["network"] not in NETWORKS:
        raise fail("network")
    if obj["prover"] not in ("receiver", "sender"):
        raise fail("prover")
    if obj["claim"] not in ("paid", "not_paid"):
        raise fail("claim")
    if _hex(obj["txid"], 32, lower=True) is None:
        raise fail("txid")
    # SPEC 7: parsing checks only that these are hex strings of the stated
    # length, in either case; lowercase and point validity belong to
    # check_secret (step 3) and check_ownership (step 6).  `timestamp` is
    # left entirely to check_timestamp (6).
    if "shared_secret" in obj and _hex(obj["shared_secret"], 33) is None:
        raise fail("shared_secret is not 66 hex digits")
    if "dleq_proof" in obj and _hex(obj["dleq_proof"], 64) is None:
        raise fail("dleq_proof is not 128 hex digits")
    # SPEC 3, 7: any string parses; check_secret compares it with the reason
    # found and refuses it next to shared_secret or dleq_proof.
    outs = obj["outputs"]
    if not isinstance(outs, list):
        raise fail("outputs is not an array")
    for o in outs:
        if not isinstance(o, dict):
            raise fail("output is not an object")
        if set(o) - OUTPUT_FIELDS:
            raise fail("unknown output field")
        if not {"vout", "k", "amount_sats"} <= set(o):
            raise fail("missing output field")
        # SPEC 3: non-negative JSON integers (no fraction or exponent) below
        # 2^32 for vout and k and 2^64 for amount_sats.
        for key, bits in (("vout", 32), ("k", 32), ("amount_sats", 64)):
            v = o[key]
            if not _is_int(v) or not 0 <= v < (1 << bits):
                raise fail("output %s" % key)
        if "spend_sig" in o and _hex(o["spend_sig"], 64) is None:
            raise fail("spend_sig is not 128 hex digits")
    return obj


# ====================================================================
# Section 4: evidence -> checked transaction

class Checked:
    """The checked transaction (section 4)."""

    def __init__(self):
        self.network = None
        self.tx = None
        self.not_payable = None        # reason string, or None if payable
        self.T = None                  # tweak point input_hash * A
        self.n_inputs = 0
        self.unknown_segwit = False
        self.script_path_counted = False
        self.payment_height = None
        self.confirmations = 0
        self.header = None             # payment block header (bytes) if confirmed


EVIDENCE_FIELDS = {"network", "tx", "parents", "block"}
BLOCK_FIELDS = {"header", "height", "index", "branch"}


def _read_tx_hex(h):
    b = _hex(h)
    if b is None:
        raise Fail("read_transaction", "not hex")
    try:
        return parse_tx(b)
    except DecodeError as e:
        raise Fail("read_transaction", str(e))


def check_evidence(ev, anchor):
    c = Checked()
    # ---- 4.1 read_transaction
    # SPEC 4, 4.5: evidence of the wrong shape fails read_transaction, except
    # inside `block`, which fails check_block.
    if not isinstance(ev, dict) or set(ev) - EVIDENCE_FIELDS:
        raise Fail("read_transaction", "evidence fields")
    if not {"network", "tx", "parents"} <= set(ev):
        raise Fail("read_transaction", "evidence fields missing")
    if ev["network"] not in NETWORKS:
        raise Fail("read_transaction", "network")
    if not isinstance(ev["parents"], list):
        raise Fail("read_transaction", "parents is not a list")
    c.network = ev["network"]
    tx = _read_tx_hex(ev["tx"])
    if len(tx.serialize_no_witness()) == 64:
        raise Fail("read_transaction", "64-byte transaction")
    # SPEC 4.1: each value, and their sum, from 0 to 21 000 000 * 10^8.
    total = 0
    for o in tx.outputs:
        total += o.value
        if not (0 <= o.value <= MAX_MONEY and total <= MAX_MONEY):
            raise Fail("read_transaction", "output value out of range")
    c.tx = tx
    c.n_inputs = len(tx.inputs)

    # ---- 4.2 eligibility shortcut
    if not any(is_p2tr(o.script_pubkey) for o in tx.outputs):
        c.not_payable = "no_taproot_outputs"
    elif tx.is_coinbase():
        # SPEC 4.2: a coinbase is one input spending the null outpoint.
        c.not_payable = "no_eligible_inputs"
    else:
        keys = _authenticate_inputs(ev, tx, c)
        _shared_inputs(tx, keys, c)

    # ---- 4.5 check_block
    block = ev.get("block")
    if block is not None and anchor is not None:
        _check_block(block, anchor, tx, c)
    return c


def _authenticate_inputs(ev, tx, c):
    """Section 4.3.  Returns the list of input public keys (points)."""
    # SPEC 4.1: every parent must decode under the same rules as `tx` (else
    # read_transaction); the 64-byte rule applies to `tx` only.
    parents = {}
    for h in ev["parents"]:
        p = _read_tx_hex(h)
        parents[p.txid()] = p
    spent = []
    for txin in tx.inputs:
        p = parents.get(txin.prev_txid)
        if p is None:
            raise Fail("authenticate_inputs", "missing parent")
        if txin.prev_vout >= len(p.outputs):
            raise Fail("authenticate_inputs", "missing output")
        spent.append(p.outputs[txin.prev_vout])

    keys = []
    for idx, txin in enumerate(tx.inputs):
        spk = spent[idx].script_pubkey
        if is_p2tr(spk):
            res = _taproot_input(tx, idx, spent)
        elif is_p2sh(spk) or is_p2wpkh(spk):
            res = _p2wpkh_input(tx, idx, spent)
        elif is_p2pkh(spk):
            res = _p2pkh_input(tx, idx, spent)
        else:
            wp = witness_program(spk)
            if wp is not None and 2 <= wp[0] <= 16:
                c.unknown_segwit = True
            res = None
        if res is not None:
            key, knowledge = res
            keys.append(key)
            if knowledge == "none":
                c.script_path_counted = True
    return keys


def _fail(why):
    return Fail("authenticate_inputs", why)


def _taproot_input(tx, idx, spent):
    txin = tx.inputs[idx]
    spk = spent[idx].script_pubkey
    if txin.script_sig:
        raise _fail("taproot scriptSig not empty")
    Q = secp.lift_x(int.from_bytes(spk[2:], "big"))
    if Q is None:
        raise _fail("taproot output key not a point")
    stack, annex = list(txin.witness), None
    if len(stack) >= 2 and stack[-1][:1] == b"\x50":
        annex = stack.pop()
    if not stack:
        raise _fail("empty taproot witness")
    if len(stack) == 1:
        sig = stack[0]
        if len(sig) == 64:
            hash_type = 0
        elif len(sig) == 65 and sig[64] in TAPROOT_HASH_TYPES:
            hash_type = sig[64]
        else:
            raise _fail("taproot signature size/hash type")
        msg = sighash_taproot_keypath(tx, idx, spent, hash_type, annex)
        if msg is None or not secp.schnorr_verify(spk[2:], msg, sig[:64]):
            raise _fail("taproot key-path signature")
        return Q, "signature"
    # script path
    script, cb = stack[-2], stack[-1]
    # SPEC 4.3: 33 + 32m bytes with m <= 128, and leaf version other than 0x50.
    if len(cb) < 33 or (len(cb) - 33) % 32 or (len(cb) - 33) // 32 > 128:
        raise _fail("control block size")
    if cb[0] & 0xFE == 0x50:
        raise _fail("leaf version 0x50")
    internal = secp.lift_x(int.from_bytes(cb[1:33], "big"))
    if internal is None:
        raise _fail("internal key not a point")
    leaf_version = cb[0] & 0xFE
    k = tagged_hash("TapLeaf", bytes([leaf_version]) + ser_compact_size(len(script)) + script)
    for i in range(33, len(cb), 32):
        e = cb[i:i + 32]
        k = tagged_hash("TapBranch", k + e if k < e else e + k)
    t = int.from_bytes(tagged_hash("TapTweak", cb[1:33] + k), "big")
    if t >= N:
        raise _fail("taproot tweak out of range")
    Qc = secp.point_add(internal, secp.mul_g(t))
    if Qc is None or Qc[0] != Q[0] or (Qc[1] & 1) != (cb[0] & 1):
        raise _fail("control block does not commit to the output key")
    if cb[1:33] == NUMS_H:
        return None
    return Q, "none"


def _p2wpkh_input(tx, idx, spent):
    txin = tx.inputs[idx]
    spk = spent[idx].script_pubkey
    if is_p2sh(spk):
        ss = txin.script_sig
        if not (len(ss) == 23 and ss[0] == 0x16 and ss[1] == 0x00 and ss[2] == 0x14):
            return None
        if hash160(ss[1:]) != spk[2:22]:
            raise _fail("P2SH redeem script hash")
        key_hash = ss[3:]
    else:
        if txin.script_sig:
            raise _fail("P2WPKH scriptSig not empty")
        key_hash = spk[2:22]
    # SPEC 4.3: exactly two items, counting every item of the raw witness.
    w = txin.witness
    if len(w) != 2:
        raise _fail("P2WPKH witness size")
    sig, pub = w
    if hash160(pub) != key_hash:
        raise _fail("P2WPKH key hash")
    if len(pub) != 33:
        return None
    pt = secp.decode_compressed(pub)
    if pt is None:
        raise _fail("P2WPKH key not a point")
    if not sig:
        raise _fail("empty signature")
    rs = secp.parse_der_strict(sig)
    if rs is None:
        raise _fail("signature not strict DER")
    hash_type = sig[-1]
    if hash_type in ECDSA_HASH_TYPES:
        script_code = bytes([0x19, 0x76, 0xA9, 0x14]) + key_hash + bytes([0x88, 0xAC])
        msg = sighash_bip143(tx, idx, script_code, spent[idx].value, hash_type)
        if not secp.ecdsa_verify(pt, msg, *rs):
            raise _fail("P2WPKH signature")
        return pt, "signature"
    return pt, "hash"


def _p2pkh_input(tx, idx, spent):
    txin = tx.inputs[idx]
    spk = spent[idx].script_pubkey
    if txin.witness:
        raise _fail("P2PKH witness not empty")
    key_hash = spk[3:23]
    ss = txin.script_sig
    key = None
    for i in range(len(ss) - 33, -1, -1):
        window = ss[i:i + 33]
        if hash160(window) == key_hash:
            pt = secp.decode_compressed(window)
            if pt is not None:
                key = pt
                break
    if key is None:
        return None
    pushes = parse_pushes(ss)
    if (pushes is not None and len(pushes) == 2 and all(m for _, m in pushes)
            and len(pushes[1][0]) == 33):
        sig = pushes[0][0]
        # SPEC 4.3 P2PKH: strict BIP66 DER, verified against the key found
        # above (the second push, whenever that push matches the key hash).
        rs = secp.parse_der_strict(sig) if sig else None
        if rs is not None and sig[-1] in ECDSA_HASH_TYPES:
            msg = sighash_legacy(tx, idx, spk, sig[-1])
            if not secp.ecdsa_verify(key, msg, *rs):
                raise _fail("P2PKH signature")
            return key, "signature"
    return key, "hash"


def _shared_inputs(tx, keys, c):
    """Section 4.4."""
    if c.unknown_segwit:
        c.not_payable = "unknown_segwit_input"
        return
    if not keys:
        c.not_payable = "no_eligible_inputs"
        return
    A = None
    for k in keys:
        A = secp.point_add(A, k)
    if A is None:
        c.not_payable = "input_keys_cancel"
        return
    smallest = min(txin.outpoint() for txin in tx.inputs)
    input_hash = int.from_bytes(tagged_hash("BIP0352/Inputs", smallest + secp.ser_p(A)), "big")
    # SPEC 4.4: input_hash of 0 or >= n makes the evidence unusable.
    # (Probability ~2^-128.)
    if not 0 < input_hash < N:
        raise Fail("authenticate_inputs", "input_hash out of range")
    c.T = secp.mul(input_hash, A)


def _reads_as_tx(b):
    """The CVE-2017-12842 test of 4.5 on a 64-byte left||right."""
    if b[4] != 0x01:
        return False
    s = b[41]
    if s > 4:
        return False
    if b[46 + s] != 0x01:
        return False
    if int.from_bytes(b[47 + s:55 + s], "little") > MAX_MONEY:
        return False
    return b[55 + s] == 4 - s


def _check_block(block, anchor, tx, c):
    """Section 4.5."""
    fail = lambda why: Fail("check_block", why)  # noqa: E731
    if not isinstance(block, dict) or set(block) != BLOCK_FIELDS:
        raise fail("block fields")
    header = _hex(block["header"], 80)
    height, index, branch = block["height"], block["index"], block["branch"]
    if header is None or not _is_int(height) or not _is_int(index) or height < 0 or index < 0:
        raise fail("block does not parse")
    if not isinstance(branch, list) or len(branch) > 32:
        raise fail("branch")
    entries = []
    for e in branch:
        b = _hex(e, 32)
        if b is None:
            raise fail("branch entry")
        entries.append(b[::-1])                  # display -> internal order
    if index >= (1 << len(entries)):
        raise fail("index out of range")
    node = tx.txid()
    for i, e in enumerate(entries):
        if (index >> i) & 1:
            if node == e:
                raise fail("CVE-2012-2459 duplicate")
            pair = e + node
        else:
            pair = node + e
        if _reads_as_tx(pair):
            raise fail("CVE-2017-12842 inner node reads as a transaction")
        node = sha256d(pair)
    if node != header[36:68]:
        raise fail("merkle root")
    # The anchor comes from the verifier's own chain source.
    # SPEC 12: the anchor is {network, height, block_hash (display hex),
    # tip_height}; a malformed anchor fails check_block.
    try:
        a_net, a_hash = anchor["network"], _hex(anchor["block_hash"], 32)
        a_height, a_tip = anchor["height"], anchor["tip_height"]
    except (KeyError, TypeError):
        raise fail("anchor")
    if a_hash is None or not _is_int(a_height) or not _is_int(a_tip):
        raise fail("anchor")
    if a_net != c.network:
        raise fail("anchor network")
    if a_height != height:
        raise fail("anchor height")
    if a_hash[::-1] != sha256d(header):
        raise fail("anchor block hash")
    if a_tip < height:
        raise fail("tip below the block")
    c.confirmations = a_tip - height + 1
    c.payment_height = height
    c.header = header


# ====================================================================
# Section 5: statement, proofs, payments

def statement(r):
    return tagged_hash("SilentReceipts/v1/statement",
                       enc(r["network"]) + enc(r["prover"]) + enc(r["claim"]) +
                       enc(r["txid"]) + enc(r["address"]) + enc(r["verifier"]))


def find_payments(tx, S, b_spend):
    """Section 5.4.  Returns [(vout, k, value)] in ascending vout."""
    taproot = [(i, o.script_pubkey[2:], o.value) for i, o in enumerate(tx.outputs)
               if is_p2tr(o.script_pubkey)]
    K = min(K_MAX, max(256, len(taproot)))
    by_key = {}
    for vout, key, value in taproot:
        by_key.setdefault(key, []).append((vout, value))
    ser_s = secp.ser_p(S)
    found = []
    for k in range(K):
        t_k = int.from_bytes(tagged_hash("BIP0352/SharedSecret", ser_s + ser32(k)), "big")
        # SPEC 4.4, 5.4: t_k of 0 or >= n is fatal, as in BIP352.
        # (Probability ~2^-128.)
        if not 0 < t_k < N:
            raise Fail("find_payments", "t_k out of range")
        P_k = secp.point_add(b_spend, secp.mul_g(t_k))
        if P_k is None:
            continue
        for vout, value in by_key.get(secp.xbytes(P_k), ()):
            found.append((vout, k, value))
    found.sort()
    return found


# ====================================================================
# Section 6: timestamps

def timestamp_status(r, c, headers, policy):
    """Returns a status string; raises Fail('check_timestamp') for invalid."""
    fail = lambda why: Fail("check_timestamp", why)  # noqa: E731
    if "timestamp" not in r:
        return "absent"
    data = _hex(r["timestamp"])
    if data is None:
        raise fail("timestamp is not hex")
    try:
        attestations, _pending = parse_ots(data, r["address"].encode("utf-8"))
    except OtsError as e:
        raise fail(str(e))
    hdrs = {}
    for h, hx in (headers or {}).items():
        b = _hex(hx, 80)
        if b is not None and str(h).isdigit():
            hdrs[int(h)] = b
    attestations.sort(key=lambda a: a[0])
    with_header = []
    for height, msg in attestations:
        if height in hdrs:
            if hdrs[height][36:68] != msg:
                raise fail("merkle root differs at height %d" % height)
            with_header.append(height)
    if not with_header:
        return "header_missing" if attestations else "pending"
    stamp_height = with_header[0]
    stamp_time = int.from_bytes(hdrs[stamp_height][68:72], "little")
    if c.confirmations == 0:
        return "payment_unconfirmed"
    if c.network == "mainnet":
        # SPEC 6: the payment's height is block.height, which check_block
        # tied to the anchor.
        age = c.payment_height - stamp_height
        gap = policy["min_gap_blocks"]
    else:
        age = int.from_bytes(c.header[68:72], "little") - stamp_time
        gap = policy["min_gap_secs"]
    if age <= 0:
        return "after_payment"
    if age < gap:
        return "too_close"
    return "before_payment"


# ====================================================================
# Section 7: verification

def _result(verdict, failed_step=None, timestamp="absent", outputs=(), caveats=(), why=None):
    out = {"verdict": verdict, "timestamp": timestamp,
           "outputs": [list(o) for o in outputs], "caveats": list(caveats)}
    if failed_step is not None:
        out["failed_step"] = failed_step
    if why:
        out["why"] = why  # diagnostic only; not part of the vector format
    return out


def _check_verifier_name(v):
    try:
        b = v.encode("utf-8")
    except UnicodeEncodeError:  # lone surrogates from JSON \ud800 escapes
        return False
    if not 1 <= len(b) <= 256:
        return False
    if all(ch in WHITE_SPACE for ch in v):
        return False
    return not any(unicodedata.category(ch) == "Cc" for ch in v)


def verify(receipt_text, evidence, anchor, policy, bitcoin_headers):
    pol = dict(POLICY_DEFAULTS)
    pol.update({k: v for k, v in (policy or {}).items() if v is not None})

    # ---- step 0: parse; unknown transaction; section 4
    try:
        r = parse_receipt(receipt_text)
    except Fail as f:
        return _result("INVALID", f.step, why=f.why)
    if evidence is None:
        return _result("UNCONFIRMED", "check_block")
    try:
        c = check_evidence(evidence, anchor)
    except Fail as f:
        return _result("INVALID", f.step, why=f.why)

    caveats = []
    try:
        # ---- step 1: read_receipt (semantic)
        if not _check_verifier_name(r["verifier"]):
            raise Fail("read_receipt", "verifier name")
        code = decode_sp_code(r["address"])
        if code is None:
            raise Fail("read_receipt", "address")
        hrp, b_scan, b_spend = code
        if r["network"] != c.network or hrp != HRP[r["network"]]:
            raise Fail("read_receipt", "network")
        if r["txid"] != c.tx.txid_hex():
            raise Fail("read_receipt", "txid")

        # ---- step 2: check_expectations
        # SPEC 7: exact string equality, case included.
        for field, caveat in (("address", "address_not_checked"),
                              ("txid", "txid_not_checked"),
                              ("verifier", "verifier_not_checked")):
            want = pol["expected_" + field]
            if want is not None:
                if want != r[field]:
                    raise Fail("check_expectations", field)
            else:
                caveats.append(caveat)

        # ---- step 3: check_secret
        m = statement(r)
        has_secret = "shared_secret" in r or "dleq_proof" in r
        if c.not_payable is not None:
            if r.get("not_payable") != c.not_payable or has_secret:
                raise Fail("check_secret", "not payable: %s" % c.not_payable)
            payments = []
        else:
            if "not_payable" in r:
                raise Fail("check_secret", "payable, but not_payable set")
            if "shared_secret" not in r or "dleq_proof" not in r:
                raise Fail("check_secret", "secret or proof missing")
            s_bytes = _hex(r["shared_secret"], 33, lower=True)
            proof = _hex(r["dleq_proof"], 64, lower=True)
            if s_bytes is None or proof is None:
                raise Fail("check_secret", "not lowercase hex")
            S = secp.decode_compressed(s_bytes)
            if S is None:
                raise Fail("check_secret", "shared_secret is not a point")
            if r["prover"] == "receiver":
                A, B = b_scan, c.T
            else:
                A, B = c.T, b_scan
            if not secp.dleq_verify(A, B, S, proof, m):
                raise Fail("check_secret", "DLEQ proof")

            # ---- step 4: find_payments
            payments = find_payments(c.tx, S, b_spend)

        # ---- step 5: check_claim
        if r["claim"] == "paid" and not payments:
            raise Fail("check_claim", "paid without payments")
        if r["claim"] == "not_paid" and payments:
            raise Fail("check_claim", "not_paid with payments")
        listed = [(o["vout"], o["k"], o["amount_sats"]) for o in r["outputs"]]
        if listed != payments:
            raise Fail("check_claim", "outputs differ from payments")

        # ---- step 6: check_ownership
        for o in r["outputs"]:
            if "spend_sig" not in o:
                continue
            if r["prover"] != "receiver":
                raise Fail("check_ownership", "spend_sig on a sender receipt")
            sig = _hex(o["spend_sig"], 64, lower=True)
            if sig is None:
                raise Fail("check_ownership", "spend_sig not lowercase hex")
            key = c.tx.outputs[o["vout"]].script_pubkey[2:]
            msg = tagged_hash("SilentReceipts/v1/ownership", m + ser32(o["vout"]))
            if not secp.schnorr_verify(key, msg, sig):
                raise Fail("check_ownership", "bad signature")

        # ---- step 7: check_timestamp
        ts = timestamp_status(r, c, bitcoin_headers, pol)
    except Fail as f:
        # Caveats added before the failure are kept (SPEC.md section 7), and an
        # INVALID report's timestamp is "absent" (section 12).
        ts = "absent"
        return _result("INVALID", f.step, ts, caveats=caveats, why=f.why)

    # ---- step 8: conclusion
    if 1 <= c.confirmations <= 5:
        caveats.append("few_confirmations")
    # SPEC 7.8: only for a payable transaction, and an input that contributed
    # a key under 4.3 with knowledge "none".
    if c.script_path_counted and c.not_payable is None:
        caveats.append("script_path_input")
    paid = r["claim"] == "paid"
    if r["prover"] == "sender" and paid and c.n_inputs > 1:
        caveats.append("shared_inputs")
    # SPEC 7.8: the code counts as genuine for any not_paid receipt.
    named = pol["expected_address"] is not None
    if not paid:
        genuine = True
    elif r["prover"] == "receiver":
        genuine = ts == "before_payment" or (named and bool(pol["code_known_before_payment"]))
    else:
        genuine = named
    if not genuine:
        caveats.append("code_not_verified")

    needed = max(1, pol["min_confirmations"])
    if c.confirmations < needed:
        return _result("UNCONFIRMED", "check_block", ts, payments, caveats)
    if not paid:
        verdict = "NOT_PAID_PROVEN"
    elif genuine:
        verdict = "PAID_PROVEN"
    else:
        verdict = "PAID_CODE_UNVERIFIED"
    return _result(verdict, None, ts, payments, caveats)
