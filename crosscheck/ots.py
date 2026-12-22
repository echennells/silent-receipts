"""The OpenTimestamps proof-file subset of SPEC section 6.

parse_ots() returns the Bitcoin attestations found in the proof as a list of
(height, message) pairs, plus whether a pending attestation was seen.  Any
violation of the format or its limits raises OtsError (status "invalid").
"""

import hashlib

from secp import sha256
from tx import ripemd160

MAGIC = bytes.fromhex("004f70656e54696d657374616d7073" "0000" "50726f6f6600" "bf89e2e884e89294")
TAG_BITCOIN = bytes.fromhex("0588960d73d71901")
TAG_PENDING = bytes.fromhex("83dfe30d2ef90c8e")

MAX_FILE = 64 * 1024
MAX_NESTING = 256
MAX_BITCOIN = 16
MAX_MSG = 4096
MAX_OPERAND = 4096
MAX_PAYLOAD = 8192
MAX_VARUINT_BYTES = 9

OP_SHA1, OP_RIPEMD160, OP_SHA256, OP_APPEND, OP_PREPEND = 0x02, 0x03, 0x08, 0xF0, 0xF1


class OtsError(Exception):
    pass


class _Ctx:
    def __init__(self, data):
        self.data = data
        self.pos = 0
        self.bitcoin = []       # (height, msg)
        self.pending = False

    def byte(self):
        if self.pos >= len(self.data):
            raise OtsError("truncated")
        b = self.data[self.pos]
        self.pos += 1
        return b

    def take(self, n):
        if self.pos + n > len(self.data):
            raise OtsError("truncated")
        b = self.data[self.pos:self.pos + n]
        self.pos += n
        return b

    def varuint(self):
        return read_varuint(self)

    def varbytes(self, max_len, min_len=0):
        n = self.varuint()
        if n < min_len or n > max_len:
            raise OtsError("varbytes length out of range")
        return self.take(n)


def read_varuint(ctx):
    """Little-endian base-128, at most 9 bytes."""
    value = 0
    for i in range(MAX_VARUINT_BYTES):
        b = ctx.byte()
        value |= (b & 0x7F) << (7 * i)
        if not b & 0x80:
            return value
    raise OtsError("varuint longer than 9 bytes")


def _node(ctx, msg, level):
    # SPEC section 6: at most 256 operations on any path from the file digest.
    # The root node is level 0 and every operation adds one.
    if level > MAX_NESTING:
        raise OtsError("nesting limit")
    while True:
        if ctx.pos < len(ctx.data) and ctx.data[ctx.pos] == 0xFF:
            ctx.pos += 1
            _branch(ctx, msg, level)
            continue
        _branch(ctx, msg, level)
        return


def _branch(ctx, msg, level):
    tag = ctx.byte()
    if tag == 0x00:
        att_type = ctx.take(8)
        payload = ctx.varbytes(MAX_PAYLOAD)
        if att_type == TAG_BITCOIN:
            sub = _Ctx(payload)
            height = sub.varuint()
            if sub.pos != len(payload):
                raise OtsError("bitcoin attestation payload is not exactly one varuint")
            if height >= 2**32:
                raise OtsError("height not below 2^32")
            if len(msg) != 32:
                raise OtsError("bitcoin attestation on a message that is not 32 bytes")
            ctx.bitcoin.append((height, msg))
        elif att_type == TAG_PENDING:
            ctx.pending = True
        return  # other attestation types are ignored
    if tag == OP_SHA1:
        msg = hashlib.sha1(msg).digest()
    elif tag == OP_RIPEMD160:
        msg = ripemd160(msg)
    elif tag == OP_SHA256:
        msg = sha256(msg)
    elif tag in (OP_APPEND, OP_PREPEND):
        operand = ctx.varbytes(MAX_OPERAND, min_len=1)
        msg = msg + operand if tag == OP_APPEND else operand + msg
        if len(msg) > MAX_MSG:
            raise OtsError("message too long")
    else:
        raise OtsError("unknown operation 0x%02x" % tag)
    _node(ctx, msg, level + 1)


def parse_ots(data, stamped):
    """Parse a proof of `stamped` (bytes).  Returns (bitcoin_attestations, pending)."""
    if len(data) > MAX_FILE:
        raise OtsError("file too large")
    ctx = _Ctx(data)
    if ctx.take(len(MAGIC)) != MAGIC:
        raise OtsError("bad magic")
    if ctx.varuint() != 1:
        raise OtsError("unsupported version")
    if ctx.byte() != OP_SHA256:
        raise OtsError("file hash op is not SHA256")
    digest = ctx.take(32)
    if digest != sha256(stamped):
        raise OtsError("digest is not sha256(address)")
    _node(ctx, digest, 0)
    if ctx.pos != len(data):
        raise OtsError("trailing bytes")
    if len(set(ctx.bitcoin)) > MAX_BITCOIN:
        raise OtsError("more than %d Bitcoin attestations" % MAX_BITCOIN)
    return ctx.bitcoin, ctx.pending
