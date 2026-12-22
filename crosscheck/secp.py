"""secp256k1 arithmetic, BIP340 Schnorr, ECDSA, strict DER and BIP374 DLEQ.

Written from the BIPs (340, 66, 374) and textbook formulas; no external code.
Points are affine tuples (x, y) or None for the point at infinity.  Internally
Jacobian coordinates (X, Y, Z) with Z == 0 for infinity are used for speed.
"""

import hashlib

P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

_INF_J = (1, 1, 0)


# ---------------------------------------------------------------- hashing

def sha256(b):
    return hashlib.sha256(b).digest()


def tagged_hash(tag, msg):
    t = sha256(tag.encode())
    return sha256(t + t + msg)


# ----------------------------------------------------------- group (Jacobian)

def _to_jac(pt):
    return _INF_J if pt is None else (pt[0], pt[1], 1)


def _to_affine(j):
    X, Y, Z = j
    if Z == 0:
        return None
    zi = pow(Z, -1, P)
    zi2 = zi * zi % P
    return (X * zi2 % P, Y * zi2 * zi % P)


def _jdouble(j):
    X1, Y1, Z1 = j
    if Z1 == 0 or Y1 == 0:
        return _INF_J
    YY = Y1 * Y1 % P
    S = 4 * X1 * YY % P
    M = 3 * X1 * X1 % P
    X3 = (M * M - 2 * S) % P
    Y3 = (M * (S - X3) - 8 * YY * YY) % P
    Z3 = 2 * Y1 * Z1 % P
    return (X3, Y3, Z3)


def _jadd_affine(j, q):
    """Jacobian j + affine q (q may be None)."""
    if q is None:
        return j
    X1, Y1, Z1 = j
    x2, y2 = q
    if Z1 == 0:
        return (x2, y2, 1)
    Z1Z1 = Z1 * Z1 % P
    U2 = x2 * Z1Z1 % P
    S2 = y2 * Z1 * Z1Z1 % P
    H = (U2 - X1) % P
    r = (S2 - Y1) % P
    if H == 0:
        return _jdouble(j) if r == 0 else _INF_J
    HH = H * H % P
    HHH = H * HH % P
    V = X1 * HH % P
    X3 = (r * r - HHH - 2 * V) % P
    Y3 = (r * (V - X3) - Y1 * HHH) % P
    Z3 = Z1 * H % P
    return (X3, Y3, Z3)


def _jadd(a, b):
    X1, Y1, Z1 = a
    X2, Y2, Z2 = b
    if Z1 == 0:
        return b
    if Z2 == 0:
        return a
    Z1Z1 = Z1 * Z1 % P
    Z2Z2 = Z2 * Z2 % P
    U1 = X1 * Z2Z2 % P
    U2 = X2 * Z1Z1 % P
    S1 = Y1 * Z2 * Z2Z2 % P
    S2 = Y2 * Z1 * Z1Z1 % P
    H = (U2 - U1) % P
    r = (S2 - S1) % P
    if H == 0:
        return _jdouble(a) if r == 0 else _INF_J
    HH = H * H % P
    HHH = H * HH % P
    V = U1 * HH % P
    X3 = (r * r - HHH - 2 * V) % P
    Y3 = (r * (V - X3) - S1 * HHH) % P
    Z3 = Z1 * Z2 * H % P
    return (X3, Y3, Z3)


def point_add(a, b):
    return _to_affine(_jadd(_to_jac(a), _to_jac(b)))


def point_neg(a):
    return None if a is None else (a[0], (P - a[1]) % P)


# Fixed-base table: _GTABLE[w][d] = d * 256^w * G (affine), d in 0..255.
_GTABLE = None


def _build_gtable():
    global _GTABLE
    table = []
    base = _to_jac(G)
    for _w in range(32):
        row_j = [_INF_J]
        acc = _INF_J
        for _d in range(1, 256):
            acc = _jadd(acc, base)
            row_j.append(acc)
        # Batch-invert the Z coordinates of this row.
        zs = [j[2] for j in row_j[1:]]
        prefix = [1] * (len(zs) + 1)
        for i, z in enumerate(zs):
            prefix[i + 1] = prefix[i] * z % P
        inv = pow(prefix[-1], -1, P)
        row = [None] * 256
        for i in range(len(zs) - 1, -1, -1):
            zi = inv * prefix[i] % P
            inv = inv * zs[i] % P
            X, Y, _ = row_j[i + 1]
            zi2 = zi * zi % P
            row[i + 1] = (X * zi2 % P, Y * zi2 * zi % P)
        table.append(row)
        for _ in range(8):
            base = _jdouble(base)
    _GTABLE = table


def _mul_g_jac(k):
    if _GTABLE is None:
        _build_gtable()
    k %= N
    acc = _INF_J
    w = 0
    while k:
        d = k & 0xFF
        if d:
            acc = _jadd_affine(acc, _GTABLE[w][d])
        k >>= 8
        w += 1
    return acc


def mul_g(k):
    """k * G."""
    return _to_affine(_mul_g_jac(k))


def _mul_jac(k, pt):
    k %= N
    if pt is None or k == 0:
        return _INF_J
    # 4-bit fixed window.
    pj = _to_jac(pt)
    win = [_INF_J, pj]
    for _ in range(14):
        win.append(_jadd(win[-1], pj))
    acc = _INF_J
    for shift in range(252, -1, -4):
        acc = _jdouble(_jdouble(_jdouble(_jdouble(acc))))
        d = (k >> shift) & 0xF
        if d:
            acc = _jadd(acc, win[d])
    return acc


def mul(k, pt):
    """k * pt for an arbitrary point."""
    return _to_affine(_mul_jac(k, pt))


def lin_comb(a, b, pt):
    """a*G + b*pt."""
    return _to_affine(_jadd(_mul_g_jac(a), _mul_jac(b, pt)))


# ------------------------------------------------------------ encodings

def is_on_curve(pt):
    x, y = pt
    return (y * y - x * x * x - 7) % P == 0


def lift_x(x):
    """BIP340 lift_x: the point with x coordinate x and even y, or None."""
    if x >= P:
        return None
    c = (pow(x, 3, P) + 7) % P
    y = pow(c, (P + 1) // 4, P)
    if y * y % P != c:
        return None
    return (x, y if y % 2 == 0 else P - y)


def decode_compressed(b):
    """ser_P^-1: a 33-byte compressed point, or None if invalid."""
    if len(b) != 33 or b[0] not in (2, 3):
        return None
    pt = lift_x(int.from_bytes(b[1:], "big"))
    if pt is None:
        return None
    if (pt[1] & 1) != (b[0] & 1):
        pt = (pt[0], P - pt[1])
    return pt


def ser_p(pt):
    """ser_P: 33-byte compressed encoding (pt must not be infinity)."""
    return bytes([2 + (pt[1] & 1)]) + pt[0].to_bytes(32, "big")


def xbytes(pt):
    return pt[0].to_bytes(32, "big")


def has_even_y(pt):
    return pt[1] % 2 == 0


# ---------------------------------------------------------- BIP340 Schnorr

def schnorr_verify(pubkey32, msg, sig64):
    if len(pubkey32) != 32 or len(sig64) != 64:
        return False
    pk = lift_x(int.from_bytes(pubkey32, "big"))
    if pk is None:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if r >= P or s >= N:
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge", sig64[:32] + pubkey32 + msg), "big") % N
    R = lin_comb(s, N - e, pk)
    if R is None or not has_even_y(R) or R[0] != r:
        return False
    return True


# ---------------------------------------------------------- ECDSA / DER

def parse_der_strict(sig_with_hashtype):
    """BIP66 IsValidSignatureEncoding on <DER || hashtype>; returns (r, s) or None.

    BIP66 is defined on the signature *including* its trailing hash-type byte,
    so the length bounds below count that byte.
    """
    sig = sig_with_hashtype
    size = len(sig)
    if size < 9 or size > 73:
        return None
    if sig[0] != 0x30:
        return None
    if sig[1] != size - 3:
        return None
    len_r = sig[3]
    if 5 + len_r >= size:
        return None
    len_s = sig[5 + len_r]
    if len_r + len_s + 7 != size:
        return None
    if sig[2] != 0x02:
        return None
    if len_r == 0:
        return None
    if sig[4] & 0x80:
        return None
    if len_r > 1 and sig[4] == 0x00 and not (sig[5] & 0x80):
        return None
    if sig[len_r + 4] != 0x02:
        return None
    if len_s == 0:
        return None
    if sig[len_r + 6] & 0x80:
        return None
    if len_s > 1 and sig[len_r + 6] == 0x00 and not (sig[len_r + 7] & 0x80):
        return None
    r = int.from_bytes(sig[4:4 + len_r], "big")
    s = int.from_bytes(sig[6 + len_r:6 + len_r + len_s], "big")
    return (r, s)


def ecdsa_verify(pubkey_pt, msg32, r, s):
    """Plain ECDSA verification; accepts both low and high S."""
    if not (1 <= r < N and 1 <= s < N):
        return False
    z = int.from_bytes(msg32, "big")
    w = pow(s, -1, N)
    R = lin_comb(z * w % N, r * w % N, pubkey_pt)
    if R is None:
        return False
    return R[0] % N == r


# ---------------------------------------------------------- BIP374 DLEQ

def dleq_verify(A, B, C, proof, m):
    """BIP374 v0.3.1 VerifyProof(A, B, C, proof, G, m)."""
    if A is None or B is None or C is None or len(proof) != 64:
        return False
    e = int.from_bytes(proof[:32], "big")
    s = int.from_bytes(proof[32:], "big")
    if e >= N or s >= N:
        return False
    R1 = lin_comb(s, N - e, A)
    if R1 is None:
        return False
    R2 = point_add(mul(s, B), point_neg(mul(e, C)))
    if R2 is None:
        return False
    m_ = m if m is not None else b""
    h = tagged_hash("BIP0374/challenge",
                    ser_p(A) + ser_p(B) + ser_p(C) + ser_p(G) + ser_p(R1) + ser_p(R2) + m_)
    return e == int.from_bytes(h, "big") % N
