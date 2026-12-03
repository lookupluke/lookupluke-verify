"""Verify an evidence package: hashes and Merkle root, issuer signatures, RFC 3161 timestamp, OpenTimestamps.

From 2.0 a credential may carry a proof set: Ed25519 (`eddsa-jcs-2022`) and ML-DSA-44 (`mldsa44-jcs-2024`, post-
quantum). Every proof present must hold. For an issuer known to sign post-quantum since a cutover, a bundle issued or
anchored after it without a valid post-quantum proof is reported (a stripped proof, or an Ed25519 forgery).

`key_for(verification_method)` supplies the issuer's public key: Lookup Luke's server passes its own DID documents;
the command line resolves `did:web` over HTTPS or reads a saved did.json. Lookup Luke's API uses this exact code,
so the API and this package always give the same answer.
"""

import base64
import binascii
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from lookupluke_verify import ots
from lookupluke_verify import signing_verify as signing
from lookupluke_verify.canonical import leaf_hash, merkle_root
from lookupluke_verify.signing_verify import POST_QUANTUM, PublicKey


@dataclass(frozen=True)
class Cutover:
    """When an issuer started signing post-quantum: bundles issued on or after `date` (ISO date), or anchored in a
    Bitcoin block at or above `block`, must carry a valid post-quantum proof."""

    date: str
    block: int


# Known issuers' cutovers. Lookup Luke's beta started dual signing on 2026-12-03, when Bitcoin's tip was block
# 978,605; every bundle it had issued before was countersigned the same day.
CUTOVERS: dict[str, Cutover] = {
    "did:web:app.lookupluke.com": Cutover("2026-12-03", 978_606),
}
from lookupluke_verify.timestamping import verify_rfc3161


def leaves(subject: dict[str, Any]) -> list[str]:
    """Leaf order: observations by their evidence number, then the case (verdict, authorization, links, summary)."""
    observations = sorted(subject["observations"], key=lambda o: o["n"])
    return [leaf_hash({"kind": "observation", **o}) for o in observations] + [leaf_hash({"kind": "case", **subject["case"]})]


def key_from_did_document(document: dict[str, Any]) -> Callable[[str], PublicKey]:
    methods = {m["id"]: m for m in document.get("verificationMethod", [])}
    allowed = set(document.get("assertionMethod", []))

    def key_for(method_id: str) -> PublicKey:
        if method_id not in methods or method_id not in allowed:
            raise ValueError(f"{method_id} is not an assertion key of {document.get('id')}")
        return signing.public_key_from_multibase(methods[method_id]["publicKeyMultibase"])

    return key_for


def key_from_did_documents(documents: list[dict[str, Any]]) -> Callable[[str], PublicKey]:
    """Key lookup over several DID documents (one issuer known under several hosts): the method's DID picks one."""
    by_did = {document.get("id"): key_from_did_document(document) for document in documents}

    def key_for(method_id: str) -> PublicKey:
        lookup = by_did.get(method_id.split("#")[0])
        if lookup is None:
            raise ValueError(f"{method_id.split('#')[0]} is not a known issuer")
        return lookup(method_id)

    return key_for


def verify_package(package: dict[str, Any], key_for: Callable[[str], PublicKey],
                   cutovers: Mapping[str, Cutover] | None = None) -> dict[str, Any]:
    problems: list[str] = []
    try:
        credential = package["credential"]
        subject = credential["credentialSubject"]
        claimed_root = subject["integrity"]["merkleRoot"]
        root = merkle_root(leaves(subject))
    except (KeyError, TypeError, ValueError) as exc:
        return {"verified": False, "problems": [f"not an evidence package: {type(exc).__name__}: {exc}"]}

    hashes_ok = root == claimed_root
    if not hashes_ok:
        problems.append("the evidence does not match its Merkle root (something was changed)")

    signatures: list[dict[str, Any]] = []
    for item in signing.proofs(credential):
        suite, method_id = item.get("cryptosuite"), item.get("verificationMethod")
        entry: dict[str, Any] = {"cryptosuite": suite, "verification_method": method_id, "valid": False}
        if suite not in (signing.EDDSA, *POST_QUANTUM):
            problems.append(f"unsupported signature suite {suite!r}")
        else:
            try:
                entry["valid"] = signing.verify_proof(credential, item, key_for(str(method_id)))
            except (KeyError, TypeError, ValueError) as exc:
                problems.append(f"issuer key unavailable: {exc}")
            else:
                if not entry["valid"]:
                    problems.append(f"issuer signature ({suite}) is invalid")
        signatures.append(entry)
    if not signatures:
        problems.append("the credential carries no signature")
    signature_ok = bool(signatures) and all(s["valid"] for s in signatures)
    post_quantum = any(s["valid"] and s["cryptosuite"] in POST_QUANTUM for s in signatures)
    method = signatures[0]["verification_method"] if signatures else None

    timestamp: dict[str, Any] | None = None
    if token := (subject.get("timestamp") or {}).get("token"):
        check = verify_rfc3161(base64.b64decode(token), bytes.fromhex(claimed_root))
        timestamp = check.as_dict()
        problems.extend(f"timestamp: {p}" for p in check.problems)
    else:
        problems.append("no RFC 3161 timestamp")

    anchor: dict[str, Any] | None = None
    if proof := ((package.get("anchors") or {}).get("openTimestamps") or {}).get("proof"):
        try:
            anchor = ots.inspect(base64.b64decode(proof), bytes.fromhex(claimed_root)).as_dict()
        except binascii.Error:
            anchor = {"valid": False, "status": "invalid", "problems": ["proof is not base64"]}
        problems.extend(f"OpenTimestamps: {p}" for p in anchor["problems"])

    downgrade = _downgrade(credential, anchor, post_quantum, CUTOVERS if cutovers is None else cutovers)
    if downgrade:
        problems.append(downgrade)

    verified = hashes_ok and signature_ok and not downgrade and bool(timestamp and timestamp["valid"])
    return {
        "verified": verified,
        "merkle_root": claimed_root,
        "observations": len(subject.get("observations", [])),
        "issuer": credential.get("issuer"),
        "verification_method": method,
        "signed": signature_ok,
        "signatures": signatures,
        "post_quantum": post_quantum,
        "hashes": hashes_ok,
        "timestamp": timestamp,
        "open_timestamps": anchor,
        "problems": problems,
    }


def _downgrade(credential: dict[str, Any], anchor: dict[str, Any] | None, post_quantum: bool,
               cutovers: Mapping[str, Cutover]) -> str | None:
    """Why a bundle that should be signed post-quantum isn't, or None. The issuance date is the credential's own claim;
    the Bitcoin block is the anchor's (checked against the chain with --bitcoin), which a forger can't move earlier."""
    cutover = cutovers.get(str(credential.get("issuer", "")).split("#")[0])
    if cutover is None or post_quantum:
        return None
    issued = str(credential.get("validFrom") or credential.get("issuanceDate") or "")[:10]
    blocks = (anchor or {}).get("bitcoin_blocks") or []
    if (issued and issued >= cutover.date) or (blocks and min(blocks) >= cutover.block):
        return ("issued after its issuer started signing post-quantum, but carries no valid post-quantum signature")
    return None
