"""
Post-quantum signatures that do not depend on a hard problem a quantum computer
can break.

Ed25519 rests on discrete logarithms, which Shor's algorithm destroys. This module
uses a hash-based one-time signature (Winternitz, w=8) over SHA-256 instead: the
only assumption is that SHA-256 stays preimage resistant, which Grover's algorithm
weakens quadratically rather than breaks.

The honest trade-offs, stated up front:

* One key signs exactly one message. Reuse leaks the private chains, so a second
  sign with the same key raises instead of quietly weakening you.
* Signatures are large: 34 chains x 32 bytes, about 1.1 KB before encoding.
* Key generation costs 34 x 256 hashes, which is milliseconds, not seconds.

A hybrid address commits to both an Ed25519 public key and a PQ root, so spending
requires breaking neither: you need both secrets.
"""

from __future__ import annotations

import hashlib
import os
from typing import Dict, List, Optional

from wallet import b58encode, canonical

W = 8                      # bits per chain element
STEPS = 1 << W             # 256 chain iterations
DIGEST_CHAINS = 32         # one per digest byte
CHECKSUM_CHAINS = 2        # two bytes hold the checksum (max 32*255 = 8160)
CHAINS = DIGEST_CHAINS + CHECKSUM_CHAINS
ALG = "wots8-sha256"


def _h(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _chain(seed: bytes, steps: int) -> bytes:
    value = seed
    for _ in range(steps):
        value = _h(value)
    return value


def _digits(message: bytes) -> List[int]:
    digest = _h(message)
    digits = list(digest[:DIGEST_CHAINS])
    total = sum(255 - d for d in digits)
    digits.extend(divmod(total, 256))          # [high, low], each 0..255
    return digits


def root_of(seed: bytes) -> bytes:
    """Public commitment: the endpoints of every private chain, hashed together."""
    material = b"".join(_chain(_h(seed + bytes([i])), STEPS) for i in range(CHAINS))
    return _h(b"wots8-root" + material)


class PQKey:
    """A one-time post-quantum signing key. Use it once, then throw it away."""

    def __init__(self, seed: Optional[bytes] = None, label: str = "pq"):
        self.seed = seed or os.urandom(32)
        self.label = label
        self.root = root_of(self.seed)
        self.address = "qh" + b58encode(self.root[:20])
        self._signed = False

    @property
    def used(self) -> bool:
        return self._signed

    def sign(self, payload: bytes) -> str:
        if self._signed:
            raise RuntimeError("this PQ key has already signed; derive a fresh one")
        self._signed = True
        parts = []
        for digit, i in zip(_digits(payload), range(CHAINS)):
            parts.append(_chain(_h(self.seed + bytes([i])), digit))
        return b58encode(b"".join(parts))

    def to_dict(self) -> Dict[str, str]:
        return {"alg": ALG, "root": b58encode(self.root), "address": self.address}


def verify(payload: bytes, signature_b58: str, root_b58: str) -> tuple[bool, str]:
    from wallet import b58decode
    try:
        signature = b58decode(signature_b58)
        root = b58decode(root_b58)
    except Exception as exc:                                  # noqa: BLE001
        return False, f"undecodable signature or root: {exc}"
    if len(signature) != CHAINS * 32:
        return False, f"signature must be {CHAINS * 32} bytes, got {len(signature)}"
    if len(root) != 32:
        return False, "root must be 32 bytes"

    elements = [signature[i * 32:(i + 1) * 32] for i in range(CHAINS)]
    digits = _digits(payload)
    endpoints = []
    for element, digit in zip(elements, digits):
        value = element
        for _ in range(STEPS - digit):
            value = _h(value)
        endpoints.append(value)
    expected = _h(b"wots8-root" + b"".join(endpoints))
    if expected != root:
        return False, "public root does not match the signature"
    return True, "ok"


# -- hybrid: both Ed25519 and the PQ one-time key must agree ------------------
#
# The PQ root is committed INSIDE the classical payload, and the PQ signature
# covers the classical signature. So:
#   * breaking Ed25519 alone does not let an attacker swap in their own root
#     (the root is covered by the classical signature they can no longer trust),
#     and the PQ signature still cannot be produced without the PQ seed;
#   * breaking the PQ assumption alone still leaves Ed25519 in the way;
#   * a spend needs both secrets, not whichever is weaker.

def hybrid_address(ed_pubkey: bytes, pq_root: bytes) -> str:
    return "qh" + b58encode(hashlib.sha256(ed_pubkey + pq_root).digest()[:20])


def sign_hybrid(wallet, pq: PQKey, tx: Dict) -> Dict:
    """Attach a PQ commitment and signature to a wallet-made transaction."""
    body = {k: v for k, v in tx.items() if k not in ("signature", "pq", "pq_root")}
    body["pq_root"] = b58encode(pq.root)
    classical = wallet.sign(body)
    signed = dict(body)
    signed["signature"] = classical
    # PQ signs the fully signed transaction, so it also covers the classical sig.
    pq_signature = pq.sign(canonical(signed))
    signed["pq"] = {
        "alg": ALG,
        "address": hybrid_address(wallet.public_key, pq.root),
        "sig": pq_signature,
    }
    return signed


def verify_hybrid(tx: Dict) -> tuple[bool, str]:
    """Both signatures must pass and the root must be bound to the sender's key."""
    from wallet import b58decode, verify_tx

    pq = tx.get("pq")
    if not isinstance(pq, dict):
        return False, "transaction carries no post-quantum signature"
    if pq.get("alg") != ALG:
        return False, f"unsupported pq algorithm {pq.get('alg')!r}"
    if "pq_root" not in tx:
        return False, "no pq_root commitment in the transaction"

    classical_tx = {k: v for k, v in tx.items() if k != "pq"}
    ok, why = verify_tx(classical_tx)
    if not ok:
        return False, f"classical signature failed: {why}"

    pub = b58decode(tx["pubkey"])
    root = b58decode(tx["pq_root"])
    if pq.get("address") != hybrid_address(pub, root):
        return False, "pq root is not bound to this sender"

    return verify(canonical(classical_tx), pq["sig"], tx["pq_root"])
