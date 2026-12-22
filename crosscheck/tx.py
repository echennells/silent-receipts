"""Bitcoin transaction parsing, script templates and signature hashes.

Covers: (segwit) transaction deserialization, txid, BIP141 witness programs,
legacy sighash, BIP143 sighash and BIP341 key-path sighash.  Written from the
BIPs and from Bitcoin Core's documented serialization rules.
"""

import hashlib
import struct

from secp import sha256, tagged_hash

try:
    hashlib.new("ripemd160", b"")

    def ripemd160(b):
        return hashlib.new("ripemd160", b).digest()
except ValueError:  # OpenSSL 3 without the legacy provider
    from ripemd160 import ripemd160


def sha256d(b):
    return sha256(sha256(b))


def hash160(b):
    return ripemd160(sha256(b))


class DecodeError(Exception):
    pass


# ------------------------------------------------------------------ reader

MAX_SIZE = 0x02000000  # Bitcoin Core's MAX_SIZE for compact sizes


class Reader:
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def take(self, n):
        if n < 0 or self.pos + n > len(self.data):
            raise DecodeError("truncated")
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def u8(self):
        return self.take(1)[0]

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def i32(self):
        return struct.unpack("<i", self.take(4))[0]

    def i64(self):
        return struct.unpack("<q", self.take(8))[0]

    def compact_size(self):
        """Canonical CompactSize, as Bitcoin Core reads it."""
        b = self.u8()
        if b < 0xFD:
            n = b
        elif b == 0xFD:
            n = struct.unpack("<H", self.take(2))[0]
            if n < 0xFD:
                raise DecodeError("non-canonical compact size")
        elif b == 0xFE:
            n = struct.unpack("<I", self.take(4))[0]
            if n < 0x10000:
                raise DecodeError("non-canonical compact size")
        else:
            n = struct.unpack("<Q", self.take(8))[0]
            if n < 0x100000000:
                raise DecodeError("non-canonical compact size")
        if n > MAX_SIZE:
            raise DecodeError("compact size too large")
        return n

    def var_bytes(self):
        return self.take(self.compact_size())

    def at_end(self):
        return self.pos == len(self.data)


def ser_compact_size(n):
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


# ------------------------------------------------------------- transaction

class TxIn:
    __slots__ = ("prev_txid", "prev_vout", "script_sig", "sequence", "witness")

    def __init__(self, prev_txid, prev_vout, script_sig, sequence):
        self.prev_txid = prev_txid      # 32 bytes, internal (serialization) order
        self.prev_vout = prev_vout
        self.script_sig = script_sig
        self.sequence = sequence
        self.witness = []

    def outpoint(self):
        return self.prev_txid + struct.pack("<I", self.prev_vout)


class TxOut:
    __slots__ = ("value", "script_pubkey")

    def __init__(self, value, script_pubkey):
        self.value = value
        self.script_pubkey = script_pubkey

    def serialize(self):
        return struct.pack("<q", self.value) + ser_compact_size(len(self.script_pubkey)) + self.script_pubkey


class Tx:
    def __init__(self):
        self.version = 0
        self.inputs = []
        self.outputs = []
        self.locktime = 0

    def serialize_no_witness(self):
        out = [struct.pack("<i", self.version), ser_compact_size(len(self.inputs))]
        for i in self.inputs:
            out += [i.outpoint(), ser_compact_size(len(i.script_sig)), i.script_sig,
                    struct.pack("<I", i.sequence)]
        out.append(ser_compact_size(len(self.outputs)))
        out += [o.serialize() for o in self.outputs]
        out.append(struct.pack("<I", self.locktime))
        return b"".join(out)

    def txid(self):
        """Internal-order txid."""
        return sha256d(self.serialize_no_witness())

    def txid_hex(self):
        return self.txid()[::-1].hex()

    def is_coinbase(self):
        i = self.inputs
        return len(i) == 1 and i[0].prev_txid == b"\x00" * 32 and i[0].prev_vout == 0xFFFFFFFF


def parse_tx(data):
    """Deserialize a transaction, consuming every byte.

    Follows Bitcoin Core's rules: the segwit marker 0x00 must be followed by
    flag 0x01, a witness section must not be all-empty ("superfluous witness
    record"), and compact sizes must be canonical.  At least one input and one
    output are required (SPEC 4.1).
    """
    r = Reader(data)
    tx = Tx()
    tx.version = r.i32()
    segwit = False
    if r.pos < len(data) and data[r.pos] == 0x00:
        r.u8()
        flag = r.u8()
        if flag != 0x01:
            raise DecodeError("unknown segwit flag")
        segwit = True
    n_in = r.compact_size()
    if n_in == 0:
        raise DecodeError("no inputs")
    for _ in range(n_in):
        txid = r.take(32)
        vout = r.u32()
        ss = r.var_bytes()
        seq = r.u32()
        tx.inputs.append(TxIn(txid, vout, ss, seq))
    n_out = r.compact_size()
    if n_out == 0:
        raise DecodeError("no outputs")
    for _ in range(n_out):
        value = r.i64()
        spk = r.var_bytes()
        tx.outputs.append(TxOut(value, spk))
    if segwit:
        for txin in tx.inputs:
            n_items = r.compact_size()
            txin.witness = [r.var_bytes() for _ in range(n_items)]
        if not any(txin.witness for txin in tx.inputs):
            raise DecodeError("superfluous witness record")
    tx.locktime = r.u32()
    if not r.at_end():
        raise DecodeError("trailing bytes")
    return tx


# ---------------------------------------------------------------- scripts

def is_p2tr(spk):
    return len(spk) == 34 and spk[0] == 0x51 and spk[1] == 0x20


def is_p2wpkh(spk):
    return len(spk) == 22 and spk[0] == 0x00 and spk[1] == 0x14


def is_p2sh(spk):
    return len(spk) == 23 and spk[0] == 0xA9 and spk[1] == 0x14 and spk[22] == 0x87


def is_p2pkh(spk):
    return (len(spk) == 25 and spk[0] == 0x76 and spk[1] == 0xA9 and spk[2] == 0x14
            and spk[23] == 0x88 and spk[24] == 0xAC)


def witness_program(spk):
    """BIP141: (version, program) if spk is a witness program, else None."""
    if not 4 <= len(spk) <= 42:
        return None
    op = spk[0]
    if op == 0x00:
        version = 0
    elif 0x51 <= op <= 0x60:
        version = op - 0x50
    else:
        return None
    if spk[1] + 2 != len(spk):
        return None
    return version, spk[2:]


def parse_pushes(script):
    """Split a script into pushes.

    Returns a list of (data, is_minimal) or None if the script contains a
    non-push opcode or is truncated.  OP_0, OP_1NEGATE and OP_1..OP_16 count
    as pushes of their numeric encodings.
    """
    out = []
    i = 0
    while i < len(script):
        op = script[i]
        i += 1
        if op == 0x00:
            out.append((b"", True))
            continue
        if 1 <= op <= 75:
            n = op
        elif op == 0x4C:
            if i + 1 > len(script):
                return None
            n = script[i]
            i += 1
        elif op == 0x4D:
            if i + 2 > len(script):
                return None
            n = int.from_bytes(script[i:i + 2], "little")
            i += 2
        elif op == 0x4E:
            if i + 4 > len(script):
                return None
            n = int.from_bytes(script[i:i + 4], "little")
            i += 4
        elif op == 0x4F:
            out.append((b"\x81", True))
            continue
        elif 0x51 <= op <= 0x60:
            out.append((bytes([op - 0x50]), True))
            continue
        else:
            return None
        if i + n > len(script):
            return None
        data = script[i:i + n]
        i += n
        out.append((data, _is_minimal_push(op, data)))
    return out


def _is_minimal_push(op, data):
    """BIP62 / Bitcoin Core CheckMinimalPush for an explicit data push."""
    n = len(data)
    if n == 0:
        return False  # should have been OP_0
    if n == 1 and (1 <= data[0] <= 16 or data[0] == 0x81):
        return False  # should have been OP_n / OP_1NEGATE
    if n <= 75:
        return op == n
    if n <= 255:
        return op == 0x4C
    if n <= 65535:
        return op == 0x4D
    return True


# ------------------------------------------------------------- sighashes

SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE, SIGHASH_ANYONECANPAY = 1, 2, 3, 0x80
_ONE = b"\x01" + b"\x00" * 31  # uint256(1) as Bitcoin Core lays it out in memory


def sighash_legacy(tx, idx, script_code, hash_type):
    """Pre-segwit signature hash, including the SIGHASH_SINGLE bug."""
    base = hash_type & 0x1F
    acp = hash_type & SIGHASH_ANYONECANPAY
    if idx >= len(tx.inputs):
        return _ONE
    if base == SIGHASH_SINGLE and idx >= len(tx.outputs):
        return _ONE
    # OP_CODESEPARATORs are removed from the script code.
    sc = _remove_codeseparators(script_code)
    out = [struct.pack("<i", tx.version)]
    ins = [idx] if acp else range(len(tx.inputs))
    out.append(ser_compact_size(len(ins)))
    for j in ins:
        txin = tx.inputs[j]
        ss = sc if j == idx else b""
        seq = txin.sequence
        if j != idx and base in (SIGHASH_NONE, SIGHASH_SINGLE):
            seq = 0
        out += [txin.outpoint(), ser_compact_size(len(ss)), ss, struct.pack("<I", seq)]
    if base == SIGHASH_NONE:
        outs = []
    elif base == SIGHASH_SINGLE:
        outs = [TxOut(-1, b"").serialize()] * idx + [tx.outputs[idx].serialize()]
    else:
        outs = [o.serialize() for o in tx.outputs]
    out.append(ser_compact_size(len(outs)))
    out += outs
    out.append(struct.pack("<I", tx.locktime))
    out.append(struct.pack("<i", hash_type))
    return sha256d(b"".join(out))


def _remove_codeseparators(script):
    res = bytearray()
    i = 0
    while i < len(script):
        op = script[i]
        start = i
        i += 1
        if 1 <= op <= 75:
            i += op
        elif op == 0x4C and i < len(script):
            i += 1 + script[i]
        elif op == 0x4D and i + 1 < len(script):
            i += 2 + int.from_bytes(script[i:i + 2], "little")
        elif op == 0x4E and i + 3 < len(script):
            i += 4 + int.from_bytes(script[i:i + 4], "little")
        if op != 0xAB:
            res += script[start:min(i, len(script))]
    return bytes(res)


def sighash_bip143(tx, idx, script_code, amount, hash_type):
    """BIP143 signature hash for witness v0."""
    base = hash_type & 0x1F
    acp = hash_type & SIGHASH_ANYONECANPAY
    zero = b"\x00" * 32
    hash_prevouts = zero if acp else sha256d(b"".join(i.outpoint() for i in tx.inputs))
    if acp or base in (SIGHASH_SINGLE, SIGHASH_NONE):
        hash_sequence = zero
    else:
        hash_sequence = sha256d(b"".join(struct.pack("<I", i.sequence) for i in tx.inputs))
    if base not in (SIGHASH_SINGLE, SIGHASH_NONE):
        hash_outputs = sha256d(b"".join(o.serialize() for o in tx.outputs))
    elif base == SIGHASH_SINGLE and idx < len(tx.outputs):
        hash_outputs = sha256d(tx.outputs[idx].serialize())
    else:
        hash_outputs = zero
    txin = tx.inputs[idx]
    pre = b"".join([
        struct.pack("<i", tx.version), hash_prevouts, hash_sequence, txin.outpoint(),
        script_code, struct.pack("<q", amount), struct.pack("<I", txin.sequence),
        hash_outputs, struct.pack("<I", tx.locktime), struct.pack("<I", hash_type),
    ])
    return sha256d(pre)


def sighash_taproot_keypath(tx, idx, spent, hash_type, annex):
    """BIP341 signature hash (ext_flag 0).  `spent` is a list of TxOut.

    Returns None where BIP341 says the signature is invalid (SIGHASH_SINGLE
    without a matching output, or an undefined hash type).
    """
    if hash_type not in (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83):
        return None
    out_type = SIGHASH_ALL if hash_type == 0 else hash_type & 3
    acp = hash_type & SIGHASH_ANYONECANPAY
    m = [bytes([hash_type]), struct.pack("<i", tx.version), struct.pack("<I", tx.locktime)]
    if not acp:
        m.append(sha256(b"".join(i.outpoint() for i in tx.inputs)))
        m.append(sha256(b"".join(struct.pack("<q", o.value) for o in spent)))
        m.append(sha256(b"".join(ser_compact_size(len(o.script_pubkey)) + o.script_pubkey
                                 for o in spent)))
        m.append(sha256(b"".join(struct.pack("<I", i.sequence) for i in tx.inputs)))
    if out_type not in (SIGHASH_NONE, SIGHASH_SINGLE):
        m.append(sha256(b"".join(o.serialize() for o in tx.outputs)))
    spend_type = 1 if annex is not None else 0  # ext_flag = 0 (key path)
    m.append(bytes([spend_type]))
    if acp:
        txin = tx.inputs[idx]
        coin = spent[idx]
        m += [txin.outpoint(), struct.pack("<q", coin.value),
              ser_compact_size(len(coin.script_pubkey)) + coin.script_pubkey,
              struct.pack("<I", txin.sequence)]
    else:
        m.append(struct.pack("<I", idx))
    if annex is not None:
        m.append(sha256(ser_compact_size(len(annex)) + annex))
    if out_type == SIGHASH_SINGLE:
        if idx >= len(tx.outputs):
            return None
        m.append(sha256(tx.outputs[idx].serialize()))
    return tagged_hash("TapSighash", b"\x00" + b"".join(m))
