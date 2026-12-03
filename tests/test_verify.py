"""lookupluke-verify against saved fixtures: no network, no Lookup Luke, no database.

The fixtures come from a real bundle issued by Lookup Luke's code (api/tests/test_verify_package.py writes them),
signed with a published fixture key and timestamped by a throwaway TSA whose root is `tsa-root.pem`.
"""

import base64
import copy
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest

from lookupluke_verify import BUNDLE_FORMAT, __version__, key_from_did_document, verify_package
from lookupluke_verify.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


def load(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / name).read_text())
    return data


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Trust the fixture TSA, and fail loudly if anything reaches for the network."""
    monkeypatch.setenv("TSA_TRUSTED_ROOTS", str(FIXTURES / "tsa-root.pem"))

    def no_network(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("lookupluke-verify used the network in an offline test")

    monkeypatch.setattr(httpx, "get", no_network)
    monkeypatch.setattr(httpx.AsyncClient, "send", no_network)
    yield


def check(bundle: dict[str, Any], did: str = "did.json") -> dict[str, Any]:
    return verify_package(bundle, key_from_did_document(load(did)))


def test_a_genuine_bundle_verifies() -> None:
    result = check(load("bundle.json"))
    assert result["verified"] and result["hashes"] and result["signed"] and not result["problems"]
    assert result["timestamp"]["valid"] and result["timestamp"]["chain"] == "trusted"
    assert result["issuer"] == "did:web:fixtures.lookupluke.test"


def test_one_changed_observation_breaks_the_merkle_root() -> None:
    result = check(load("tampered.json"))
    assert not result["verified"] and not result["hashes"]
    assert any("Merkle root" in problem for problem in result["problems"])


def test_another_key_does_not_verify_the_signature() -> None:
    result = check(load("bundle.json"), did="wrong-did.json")
    assert not result["verified"] and not result["signed"] and result["hashes"]


def test_a_broken_timestamp_fails_on_its_own_and_hides_nothing() -> None:
    bundle = load("bundle.json")
    token = bytearray(base64.b64decode(bundle["credential"]["credentialSubject"]["timestamp"]["token"]))
    token[-40] ^= 0xFF  # inside the TSA's signature
    bundle["credential"]["credentialSubject"]["timestamp"]["token"] = base64.b64encode(bytes(token)).decode()
    result = check(bundle)
    assert not result["verified"] and not result["timestamp"]["valid"]
    assert result["hashes"]  # the evidence itself is still reported intact
    assert any(problem.startswith("timestamp:") for problem in result["problems"])


def test_a_broken_open_timestamps_proof_is_reported_separately() -> None:
    bundle = copy.deepcopy(load("bundle.json"))
    bundle["anchors"]["openTimestamps"]["proof"] = base64.b64encode(b"not an ots proof").decode()
    result = check(bundle)
    assert result["hashes"] and result["signed"] and result["timestamp"]["valid"]
    assert not result["open_timestamps"]["valid"]
    assert any("OpenTimestamps" in problem or "opentimestamps" in problem.lower() for problem in result["problems"])


def test_cli_exit_codes(capsys: pytest.CaptureFixture[str]) -> None:
    did = str(FIXTURES / "did.json")
    assert main([str(FIXTURES / "bundle.json"), "--did", did]) == 0
    assert "✓ VERIFIED" in capsys.readouterr().out
    assert main([str(FIXTURES / "tampered.json"), "--did", did]) == 1
    assert "NOT VERIFIED" in capsys.readouterr().out
    assert main([str(FIXTURES / "missing.json"), "--did", did]) == 2
    assert main([str(FIXTURES / "tsa-root.pem"), "--did", did]) == 2  # not JSON
    assert "can't read the input" in capsys.readouterr().err


def test_cli_json_and_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(FIXTURES / "bundle.json"), "--did", str(FIXTURES / "did.json"), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["verified"] is True
    with pytest.raises(SystemExit) as version:
        main(["--version"])
    assert version.value.code == 0
    assert f"{__version__} (evidence bundle format {BUNDLE_FORMAT})" in capsys.readouterr().out


# ---- post-quantum signatures (spec docs/specs/2026-12-03-pq-dual-signed-bundles.md) ------------------------------

from lookupluke_verify.verify import Cutover, _downgrade  # noqa: E402

ISSUER = "did:web:fixtures.lookupluke.test"


def test_a_dual_signed_bundle_reports_both_signatures() -> None:
    result = check(load("bundle.json"))
    assert result["verified"] and result["signed"] and result["post_quantum"]
    assert [(s["cryptosuite"], s["valid"]) for s in result["signatures"]] == [
        ("eddsa-jcs-2022", True), ("mldsa44-jcs-2024", True)]
    assert result["signatures"][1]["verification_method"] == f"{ISSUER}#pq-key-1"


def test_a_bundle_from_before_dual_signing_still_verifies(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TSA_TRUSTED_ROOTS", str(FIXTURES / "tsa-root-v1.pem"))
    bundle = load("bundle-v1.json")
    assert isinstance(bundle["credential"]["proof"], dict)  # 1.x shape: one proof object
    result = check(bundle, did="did-v1.json")
    assert result["verified"] and result["signed"] and not result["post_quantum"], result["problems"]
    assert [s["cryptosuite"] for s in result["signatures"]] == ["eddsa-jcs-2022"]


def test_a_broken_post_quantum_signature_fails_even_with_a_good_ed25519_one() -> None:
    bundle = copy.deepcopy(load("bundle.json"))
    value = bundle["credential"]["proof"][1]["proofValue"]
    bundle["credential"]["proof"][1]["proofValue"] = value[:100] + ("A" if value[100] != "A" else "B") + value[101:]
    result = check(bundle)
    assert not result["verified"] and not result["signed"] and not result["post_quantum"]
    assert [s["valid"] for s in result["signatures"]] == [True, False]
    assert "issuer signature (mldsa44-jcs-2024) is invalid" in result["problems"]


def test_each_proof_must_use_its_own_kind_of_key() -> None:
    bundle = copy.deepcopy(load("bundle.json"))
    bundle["credential"]["proof"][1]["verificationMethod"] = f"{ISSUER}#key-1"  # the Ed25519 key for an ML-DSA proof
    result = check(bundle)
    assert not result["signed"] and not result["post_quantum"]


def test_an_unknown_signature_suite_is_reported_not_skipped() -> None:
    bundle = copy.deepcopy(load("bundle.json"))
    bundle["credential"]["proof"].append({**bundle["credential"]["proof"][0], "cryptosuite": "made-up-2030"})
    result = check(bundle)
    assert not result["verified"] and not result["signed"]
    assert "unsupported signature suite 'made-up-2030'" in result["problems"]


def test_a_stripped_post_quantum_proof_is_caught_after_the_cutover() -> None:
    bundle = copy.deepcopy(load("bundle.json"))
    bundle["credential"]["proof"] = bundle["credential"]["proof"][:1]  # Ed25519 alone still holds
    issued = bundle["credential"]["validFrom"][:10]
    before = verify_package(bundle, key_from_did_document(load("did.json")), cutovers={})
    assert before["verified"] and not before["post_quantum"]  # no cutover known: nothing to compare against
    after = verify_package(bundle, key_from_did_document(load("did.json")), cutovers={ISSUER: Cutover(issued, 10**9)})
    assert not after["verified"] and after["signed"]
    assert any("post-quantum" in problem for problem in after["problems"])
    dual = verify_package(load("bundle.json"), key_from_did_document(load("did.json")),
                          cutovers={ISSUER: Cutover(issued, 10**9)})
    assert dual["verified"]


def test_the_bitcoin_anchor_also_dates_the_cutover() -> None:
    credential = {"issuer": ISSUER, "validFrom": "2020-01-01T00:00:00Z"}  # back-dated, as a forger would
    cutovers = {ISSUER: Cutover("2026-12-10", 925_000)}
    assert _downgrade(credential, {"bitcoin_blocks": [925_100]}, False, cutovers)
    assert _downgrade(credential, {"bitcoin_blocks": [900_000]}, False, cutovers) is None
    assert _downgrade(credential, {"bitcoin_blocks": [925_100]}, True, cutovers) is None


def test_a_did_document_without_the_post_quantum_key_cannot_check_that_proof(monkeypatch: pytest.MonkeyPatch) -> None:
    result = check(load("bundle.json"), did="did-v1.json")  # an old did.json: the Ed25519 key only
    assert not result["verified"] and not result["post_quantum"]
    assert any("not an assertion key" in problem for problem in result["problems"])


def test_cli_prints_each_signature(capsys: pytest.CaptureFixture[str]) -> None:
    assert main([str(FIXTURES / "bundle.json"), "--did", str(FIXTURES / "did.json")]) == 0
    out = capsys.readouterr().out
    assert "(Ed25519; did:web:fixtures.lookupluke.test#key-1)" in out
    assert "(ML-DSA-44, post-quantum; did:web:fixtures.lookupluke.test#pq-key-1)" in out


def test_lookup_lukes_own_cutover_is_set() -> None:
    from lookupluke_verify.verify import CUTOVERS

    assert CUTOVERS["did:web:app.lookupluke.com"] == Cutover("2026-12-03", 978_606)
