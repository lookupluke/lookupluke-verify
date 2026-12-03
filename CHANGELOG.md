# lookupluke-verify changelog

## 2.0.1 (2026-12-03)

- Sets the post-quantum cutover for `did:web:app.lookupluke.com`: 2026-12-03, Bitcoin block 978,606. A bundle from
  that issuer dated or anchored from then on must carry a valid ML-DSA-44 signature.

## 2.0.0 (2026-12-03)

- **Post-quantum signatures.** Checks ML-DSA-44 (`mldsa44-jcs-2024`, FIPS 204, from W3C Quantum-Resistant
  Cryptosuites v1.0) beside Ed25519 (`eddsa-jcs-2022`). ML-DSA keys and signatures are multibase base64url (`u...`).
- **Proof sets.** A credential's `proof` may be a list; every proof present must hold. One proof object (bundles
  before 2.0) still verifies.
- **Breaking:** bundles Lookup Luke issues from now on carry a proof set, which 1.x reports as unsigned. Upgrade.
- New result fields: `signatures` (each proof's suite, key and validity) and `post_quantum`.
- Downgrade check: for an issuer with a known post-quantum cutover, a bundle issued or anchored after it without a
  valid post-quantum signature is not verified. No cutover is set yet for Lookup Luke; a later release sets it.
- An unknown signature suite is reported and fails verification, instead of being ignored.
- Requires `cryptography>=49` (ML-DSA with OpenSSL).
- Examples rebuilt from real bundles: valid, before 2.0, and three tampered cases.

## 1.1.0 (2026-11-10)

- First PyPI release
- Example bundles in `examples/` (valid + 4 tampered cases)
- `--format json` output for programmatic consumers
- `[tests]` extra: `pip install lookupluke-verify[tests]`
- PyPI trusted publisher CI workflow
- Standalone repo sync to github.com/lookupluke/lookupluke-verify

## 1.0.0 (2026-11-04)

- Initial release
- Merkle root integrity check (RFC 8785 canonical JSON, SHA-256)
- Ed25519 signature verification (Data Integrity `eddsa-jcs-2022`)
- RFC 3161 timestamp verification with TSA chain trust
- OpenTimestamps proof verification
- CLI tool: `lookupluke-verify bundle.json`
- Python library: `lookupluke_verify.verify_package()`
- No network calls unless asked (--did, --bitcoin)