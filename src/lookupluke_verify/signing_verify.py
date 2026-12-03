"""Checking W3C Data Integrity proofs issued by a `did:web`: `eddsa-jcs-2022` (Ed25519) and `mldsa44-jcs-2024`
(ML-DSA-44, FIPS 204, from W3C Quantum-Resistant Cryptosuites v1.0).

Both sign SHA-256(JCS(proof options)) followed by SHA-256(JCS(document without proof)). A document may carry one proof
or a proof set (a list); each proof in a set signs the document without any proof, independently. Ed25519 values are
multibase base58btc (`z...`); ML-DSA-44 values are multibase base64url without padding (`u...`), as that draft says.
Lookup Luke signs with the other half of this code; this package only verifies.
"""

import base64
import hashlib
from typing import Any
from urllib.parse import quote, urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA44PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from lookupluke_verify.canonical import canonical

CRYPTOSUITE = "eddsa-jcs-2022"  # the classical suite (kept under its old name for callers of 1.x)
EDDSA = CRYPTOSUITE
MLDSA44 = "mldsa44-jcs-2024"
POST_QUANTUM = frozenset({MLDSA44})
ED25519_MULTICODEC = b"\xed\x01"
MLDSA44_MULTICODEC = b"\x90\x24"  # varint of 0x1210, mldsa-44-pub
MLDSA44_PUBLIC_BYTES = 1312
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

PublicKey = Ed25519PublicKey | MLDSA44PublicKey


def b58encode(data: bytes) -> str:
    number = int.from_bytes(data, "big")
    out = ""
    while number:
        number, rem = divmod(number, 58)
        out = _B58[rem] + out
    return "1" * (len(data) - len(data.lstrip(b"\0"))) + out


def b58decode(text: str) -> bytes:
    number = 0
    for char in text:
        number = number * 58 + _B58.index(char)
    body = number.to_bytes((number.bit_length() + 7) // 8, "big") if number else b""
    return b"\0" * (len(text) - len(text.lstrip("1"))) + body


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def public_key_multibase(key: PublicKey) -> str:
    raw = key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    if isinstance(key, MLDSA44PublicKey):
        return "u" + b64url_encode(MLDSA44_MULTICODEC + raw)
    return "z" + b58encode(ED25519_MULTICODEC + raw)


def public_key_from_multibase(value: str) -> PublicKey:
    """An Ed25519 (`z...`, 0xed) or ML-DSA-44 (`u...`, 0x1210) Multikey."""
    if value.startswith("z"):
        raw = b58decode(value[1:])
        if raw.startswith(ED25519_MULTICODEC) and len(raw) == 34:
            return Ed25519PublicKey.from_public_bytes(raw[2:])
        raise ValueError("not an Ed25519 multikey")
    if value.startswith("u"):
        raw = b64url_decode(value[1:])
        if raw.startswith(MLDSA44_MULTICODEC) and len(raw) == 2 + MLDSA44_PUBLIC_BYTES:
            return MLDSA44PublicKey.from_public_bytes(raw[2:])
        raise ValueError("not an ML-DSA-44 multikey")
    raise ValueError("publicKeyMultibase must be base58btc (z...) or base64url (u...)")


def did_web(public_url: str) -> str:
    """did:web for the public origin (a port is percent-encoded, per the did:web method)."""
    return "did:web:" + quote(urlsplit(public_url).netloc, safe="")


# ---- Data Integrity proofs ------------------------------------------------------------------------------------


def _signing_input(document: dict[str, Any], options: dict[str, Any]) -> bytes:
    unsecured = {key: value for key, value in document.items() if key != "proof"}
    return hashlib.sha256(canonical(options)).digest() + hashlib.sha256(canonical(unsecured)).digest()


def proofs(document: dict[str, Any]) -> list[dict[str, Any]]:
    """The document's proofs: one object (bundles before 2.0) or a proof set (a list)."""
    proof = document.get("proof")
    if isinstance(proof, dict):
        return [proof]
    if isinstance(proof, list):
        return [p for p in proof if isinstance(p, dict)]
    return []


def _signature(proof: dict[str, Any]) -> bytes:
    value = str(proof.get("proofValue", ""))
    if proof.get("cryptosuite") == EDDSA and value.startswith("z"):
        return b58decode(value[1:])
    if proof.get("cryptosuite") == MLDSA44 and value.startswith("u"):
        return b64url_decode(value[1:])
    raise ValueError("proofValue is not in this cryptosuite's encoding")


def verify_proof(document: dict[str, Any], proof: dict[str, Any], key: PublicKey) -> bool:
    """One proof over the document (any other proofs in its set are not part of what it signs)."""
    suite = proof.get("cryptosuite")
    if (suite == EDDSA and not isinstance(key, Ed25519PublicKey)) or (suite == MLDSA44 and not isinstance(key, MLDSA44PublicKey)):
        return False
    if suite not in (EDDSA, MLDSA44):
        return False
    options = {key_: value for key_, value in proof.items() if key_ != "proofValue"}
    options["@context"] = document.get("@context")
    try:
        key.verify(_signature(proof), _signing_input(document, options))
    except (InvalidSignature, ValueError, TypeError, KeyError):
        return False
    return True


def verify(document: dict[str, Any], key: PublicKey) -> bool:
    """1.x behaviour: the document's single proof is valid under `key`."""
    found = proofs(document)
    return len(found) == 1 and verify_proof(document, found[0], key)
