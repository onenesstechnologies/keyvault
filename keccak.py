"""keccak.py -- Keccak-256 (the Ethereum sponge), no third-party crypto.

This file is the workspace's already-verified Keccak implementation, vendored
verbatim from qacd-agentic-scanner-evm/pipeline/evm/keccak.py so that the
keyvault service stands alone: the same sponge that every other tool in this
workspace hashes with, with its published-vector selftest still attached.

Ethereum hashes with the *original* Keccak submission, not the FIPS-202
SHA3-256 that hashlib exposes: the pad byte is 0x01 instead of 0x06, so
hashlib.sha3_256 produces different digests and cannot be substituted.

Nothing here talks to a network.
"""

from __future__ import annotations

MASK = (1 << 64) - 1
RATE = 136              # bytes absorbed per permutation (keccak-256)
DIGEST = 32

# iota round constants, 24 rounds
_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
    0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
    0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
    0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
    0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
    0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
    0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)

# rho rotation offsets, indexed [x][y]
_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)


def rol(x: int, n: int) -> int:
    """Rotate a 64-bit lane left by n."""
    if not n:
        return x & MASK
    return ((x << n) | (x >> (64 - n))) & MASK


def keccak_f1600(a) -> None:
    """Keccak-f[1600] permutation, in place on a 25-lane state list."""
    for rc in _RC:
        # theta
        c0 = a[0] ^ a[5] ^ a[10] ^ a[15] ^ a[20]
        c1 = a[1] ^ a[6] ^ a[11] ^ a[16] ^ a[21]
        c2 = a[2] ^ a[7] ^ a[12] ^ a[17] ^ a[22]
        c3 = a[3] ^ a[8] ^ a[13] ^ a[18] ^ a[23]
        c4 = a[4] ^ a[9] ^ a[14] ^ a[19] ^ a[24]
        d0 = c4 ^ rol(c1, 1)
        d1 = c0 ^ rol(c2, 1)
        d2 = c1 ^ rol(c3, 1)
        d3 = c2 ^ rol(c4, 1)
        d4 = c3 ^ rol(c0, 1)
        for y in (0, 5, 10, 15, 20):
            a[y] ^= d0
            a[y + 1] ^= d1
            a[y + 2] ^= d2
            a[y + 3] ^= d3
            a[y + 4] ^= d4
        # rho + pi: B[y][2x+3y] = rot(A[x][y], r[x][y]),  index = x + 5*y
        b = [0] * 25
        for x in range(5):
            rot = _ROT[x]
            b[5 * ((2 * x) % 5)] = rol(a[x], rot[0])
            b[1 + 5 * ((2 * x + 3) % 5)] = rol(a[x + 5], rot[1])
            b[2 + 5 * ((2 * x + 6) % 5)] = rol(a[x + 10], rot[2])
            b[3 + 5 * ((2 * x + 9) % 5)] = rol(a[x + 15], rot[3])
            b[4 + 5 * ((2 * x + 12) % 5)] = rol(a[x + 20], rot[4])
        # chi
        for y in (0, 5, 10, 15, 20):
            b0, b1, b2, b3, b4 = b[y], b[y + 1], b[y + 2], b[y + 3], b[y + 4]
            a[y] = b0 ^ ((~b1) & b2)
            a[y + 1] = b1 ^ ((~b2) & b3)
            a[y + 2] = b2 ^ ((~b3) & b4)
            a[y + 3] = b3 ^ ((~b4) & b0)
            a[y + 4] = b4 ^ ((~b0) & b1)
        # iota
        a[0] ^= rc
    for i in range(25):
        a[i] &= MASK


def keccak256(data: bytes) -> bytes:
    """Keccak-256 of ``data`` (Ethereum hashing)."""
    state = [0] * 25
    buf = bytearray(data)
    buf.append(0x01)                       # Keccak domain separator
    while len(buf) % RATE:
        buf.append(0x00)
    buf[-1] |= 0x80                        # pad10*1, final bit
    for off in range(0, len(buf), RATE):
        block = buf[off:off + RATE]
        for i in range(RATE // 8):
            state[i] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        keccak_f1600(state)
    out = bytearray()
    while len(out) < DIGEST:               # one squeeze is enough for 32 bytes
        for i in range(RATE // 8):
            out += state[i].to_bytes(8, "little")
            if len(out) >= DIGEST:
                break
        if len(out) < DIGEST:
            keccak_f1600(state)
    return bytes(out[:DIGEST])


def keccak256_int(value: int, length: int = 32) -> bytes:
    """Keccak-256 over a big-endian fixed-width integer."""
    return keccak256(value.to_bytes(length, "big"))


# published digests: empty input, "abc", the ERC-20 selector, 32 zero bytes
VECTORS = (
    (b"",
     "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"),
    (b"abc",
     "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"),
    (b"transfer(address,uint256)",
     "a9059cbb2ab09eb219583f4a59a5d0623ade346d962bcd4e46b11da047c9049b"),
    (b"\x00" * 32,
     "290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563"),
)


def selftest() -> dict:
    """Raise unless every published vector matches byte for byte."""
    checks = {}
    for data, want in VECTORS:
        got = keccak256(data).hex()
        checks["keccak256(%d bytes)" % len(data)] = (got == want, got, want)
    one = keccak256(b"a" * 135)            # exactly one rate block + padding
    two = keccak256(b"a" * 136)            # forces a second permutation
    checks["rate_boundary"] = (one != two and len(one) == 32,
                               one.hex()[:16], two.hex()[:16])
    bad = {k: v for k, v in checks.items() if not v[0]}
    if bad:
        raise RuntimeError("evm.keccak selftest FAILED: %r" % bad)
    return {"ok": True, "vectors": len(checks),
            "checks": {k: v[0] for k, v in checks.items()}}


selftest()                      # importing this module proves the sponge


if __name__ == "__main__":
    import json
    print(json.dumps(selftest(), indent=2))
