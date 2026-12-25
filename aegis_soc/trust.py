"""Signed integrity manifest (the trust anchor for policy and knowledge base).

Why a signature and not only a hash: anyone who can write to the data folder
can also recompute a SHA-256 hash, so a hash alone only detects accidental or
careless changes. A digital signature can only be produced with the PRIVATE
key, which is kept OUTSIDE the project folder (in production: Azure Key Vault
or an HSM, where it never leaves the vault). The running system holds only
the PUBLIC key below, so it can check a signature but can never create one.

Algorithm: RSA-2048 with EMSA-PKCS1-v1_5 encoding and SHA-256 (RFC 8017),
written with the Python standard library only so the prototype stays
dependency-free. A production system would use a vetted library (e.g.
`cryptography`) or Key Vault's own sign/verify API instead of this code.
"""
from __future__ import annotations

import hashlib
import json
import secrets
from pathlib import Path

# DER prefix of DigestInfo for SHA-256 (RFC 8017, section 9.2, note 1)
_SHA256_PREFIX = bytes.fromhex("3031300d060960864801650304020105000420")

# Public half of the Northbridge policy-signing key. In production this value
# would come from Key Vault and the code itself would be signed.
PUBLIC_KEY = {
    "n": (
        "baa514065b901e2632147573c18daa0bd829c1f7d3dae4cd0e5944c84b995025"
        "e38739a3cac549a9a94b26868bc08c7d3f88903218229963c403406595a207ea"
        "d4dbbc84dc2ebad73a355e9c708812e4f41117ba33bc275712c675bc703371ae"
        "d57846539a5b250c7538df51f7c538014f09bd0b5fc13c7339f7cc34c66016d3"
        "7ae8b81b100c4ad781d8c062715d233a3750ddc4b4a5b58b02b02e1148e9f65a"
        "5f15f3cc047408600e48e77ceed79af0e6184b1130bb85d63420a715a9b4b657"
        "019a8ec703a5e200fa12221e157f1f0eda92df94d8566e43cb9d402a699160b8"
        "35514b2f1b109c70db05b0fd674d2d76b027afede556441445b57e84fffd52dd"
    ),
    "e": 65537,
    "key_id": "northbridge-policy-signing-2026-12",
}


def _emsa_pkcs1_v15(message: bytes, k: int) -> int:
    t = _SHA256_PREFIX + hashlib.sha256(message).digest()
    if k < len(t) + 11:
        raise ValueError("key too short")
    em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
    return int.from_bytes(em, "big")


def sign(message: bytes, private_key: dict) -> str:
    n, d = int(private_key["n"], 16), int(private_key["d"], 16)
    k = (n.bit_length() + 7) // 8
    s = pow(_emsa_pkcs1_v15(message, k), d, n)
    return s.to_bytes(k, "big").hex()


def verify(message: bytes, signature_hex: str, public_key: dict | None = None) -> bool:
    pub = public_key or PUBLIC_KEY
    try:
        n, e = int(pub["n"], 16), int(pub["e"])
        k = (n.bit_length() + 7) // 8
        s = int(signature_hex, 16)
        if len(bytes.fromhex(signature_hex)) != k or s >= n:
            return False
        return secrets.compare_digest(pow(s, e, n).to_bytes(k, "big"),
                                      _emsa_pkcs1_v15(message, k).to_bytes(k, "big"))
    except (ValueError, TypeError, KeyError):
        return False


def canonical(files: dict) -> bytes:
    """The exact bytes that are signed: file digests, sorted, no whitespace."""
    return json.dumps(files, sort_keys=True, separators=(",", ":")).encode("utf-8")


# ---------------------------------------------------------------- key generation
def _is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _prime(bits: int) -> int:
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if _is_probable_prime(c):
            return c


def generate_keypair(bits: int = 2048, key_id: str = "northbridge-policy-signing") -> dict:
    e = 65537
    while True:
        p, q = _prime(bits // 2), _prime(bits // 2)
        phi = (p - 1) * (q - 1)
        if p != q and phi % e:
            break
    n, d = p * q, pow(e, -1, phi)
    return {"key_id": key_id, "n": format(n, "x"), "e": e, "d": format(d, "x"),
            "_warning": "PRIVATE KEY. Keep outside the project folder; in production this lives in Key Vault / HSM."}


def load_private_key(path: str | Path) -> dict:
    key = json.loads(Path(path).read_text(encoding="utf-8"))
    if "d" not in key or "n" not in key:
        raise ValueError("not a private key file")
    if key["n"] != PUBLIC_KEY["n"]:
        raise ValueError("this private key does not match the system's public key")
    return key
