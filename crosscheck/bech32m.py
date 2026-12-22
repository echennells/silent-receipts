"""Bech32m (BIP350) decoding and encoding without the 90-character limit.

Silent payment codes (BIP352) are 116+ characters, so the BIP173 length limit
does not apply.  BIP352 suggests 1023 characters as an upper bound.
"""

CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32M_CONST = 0x2BC830A3
MAX_LEN = 1023


def _polymod(values):
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= gen[i]
    return chk


def _hrp_expand(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def decode(s):
    """Return (hrp, data5) for a valid bech32m string, else None.

    Accepts all-lower or all-upper case (mixed case is invalid); the returned
    hrp is lower case.
    """
    if len(s) > MAX_LEN:
        return None
    if any(ord(c) < 33 or ord(c) > 126 for c in s):
        return None
    if s.lower() != s and s.upper() != s:
        return None
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1 or pos + 7 > len(s):
        return None
    hrp = s[:pos]
    try:
        data = [CHARSET.index(c) for c in s[pos + 1:]]
    except ValueError:
        return None
    if _polymod(_hrp_expand(hrp) + data) != BECH32M_CONST:
        return None
    return hrp, data[:-6]


def encode(hrp, data5):
    values = _hrp_expand(hrp) + list(data5)
    pm = _polymod(values + [0] * 6) ^ BECH32M_CONST
    checksum = [(pm >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(CHARSET[d] for d in list(data5) + checksum)


def convertbits(data, frombits, tobits, pad):
    """General power-of-2 base conversion (BIP173 reference semantics)."""
    acc = 0
    bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for v in data:
        if v < 0 or v >> frombits:
            return None
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret
