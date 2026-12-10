"""evm_crypto.py -- the secp256k1 arithmetic this service needs, stdlib only.

The service's whole job is to answer one question: does this key pair hang
together?  That question needs exactly two primitives:

Keccak-256  the Ethereum sponge, vendored verbatim from this workspace's
             already-verified implementation in keccak.py, with its
             published-vector selftest still attached.  One implementation,
             not two, so there is nothing to disagree with itself.
secp256k1   y^2 = x^3 + 7 over p = 2^256 - 2^32 - 977, group order n.
             Affine double-and-add, written out here.  It is slower than a
             windowed ladder, but this service derives a handful of points
             per request, not a million, so clarity wins over throughput.

Nothing here talks to a network.  There is no socket, no HTTP client and no
RPC in this file, or in anything else in this package.  The service verifies a
key pair by pure arithmetic on the bytes it was handed, and nothing else.

The published vectors in selftest() are the same ones the rest of the
workspace uses, so a drift in either implementation shows up immediately.
"""
from __future__ import annotations

from keccak import keccak256

# ------------------------------------------------------------------ constants
P = 2 ** 256 - 2 ** 32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
B = 7
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)



# --------------------------------------------------------------- curve maths
def _inv(x: int) -> int:
    """Field inverse mod p (Fermat; the exponent is fixed so it is fast)."""
    x %= P
    if x == 0:
        raise ZeroDivisionError("no inverse of 0 in the field")
    return pow(x, P - 2, P)


def point_add(p1, p2):
    """Affine point addition.  None is the point at infinity."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None                       # P + (-P) = infinity
        # doubling: lambda = 3x^2 / 2y
        lam = (3 * x1 * x1) * _inv(2 * y1) % P
    else:
        lam = (y2 - y1) * _inv(x2 - x1) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def point_mul(k: int, point=G):
    """k*point by double-and-add.  k may be any integer; it is reduced mod n."""
    if point is None:
        return None
    k %= N
    if k == 0:
        return None
    result = None
    addend = point
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return result


def on_curve(point) -> bool:
    """True when the affine point satisfies y^2 = x^3 + 7 (mod p)."""
    if point is None:
        return False
    x, y = point
    return (y * y - x * x * x - B) % P == 0



# ------------------------------------------------------------------ encoding
def pubkey_bytes(d: int) -> bytes:
    """Uncompressed SEC1 public key for private key ``d``: 0x04 || X || Y."""
    point = point_mul(d)
    if point is None:
        raise ValueError("private key %d is not in the group" % d)
    x, y = point
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def address_bytes_from_pubkey(pub: bytes) -> bytes:
    """Ethereum address: last 20 bytes of keccak256(X || Y)."""
    if len(pub) != 65 or pub[0] != 0x04:
        raise ValueError("public key must be 65 bytes starting with 0x04")
    return keccak256(pub[1:])[12:]


def address_bytes_from_privkey(d: int) -> bytes:
    """Ethereum address derived from a private key."""
    return address_bytes_from_pubkey(pubkey_bytes(d))


def hex_address(addr: bytes) -> str:
    """20 bytes -> 0x-prefixed lowercase hex."""
    return "0x" + addr.hex()


# ------------------------------------------------------------------ selftest
#: published private key -> address vectors
ADDRESS_VECTORS = (
    (1, "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"),
    (2, "0x2b5ad5c4795c026514f8317c7a215e218dccd6cf"),
)


def selftest() -> dict:
    """Raise unless every published vector matches byte for byte."""
    checks = {}
    for d, want in ADDRESS_VECTORS:
        got = hex_address(address_bytes_from_privkey(d))
        checks["address(d=%d)" % d] = (got == want, got, want)
    checks["generator_on_curve"] = (on_curve(G), "", "")
    checks["double_and_add"] = (point_mul(2) == point_add(G, G), "", "")
    checks["mul_g_identity"] = (point_mul(1) == G, "", "")
    checks["address_equals_pubkey_hash"] = (
        address_bytes_from_privkey(7) == address_bytes_from_pubkey(pubkey_bytes(7)),
        "", "")
    checks["infinity_unreachable"] = (point_mul(0) is None, "", "")
    bad = {k: v for k, v in checks.items() if not v[0]}
    if bad:
        raise RuntimeError("evm_crypto selftest FAILED: %r" % bad)
    return {"ok": True, "checks": {k: v[0] for k, v in checks.items()}}


selftest()          # importing this module proves the primitives


if __name__ == "__main__":
    import json
    print(json.dumps(selftest(), indent=2))
