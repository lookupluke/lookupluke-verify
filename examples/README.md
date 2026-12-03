# Example evidence bundles for lookupluke-verify

Real bundles issued by Lookup Luke's code, signed with published fixture keys (never Lookup Luke's own) and
timestamped by a throwaway timestamp authority. Tell the tool to trust that authority with `TSA_TRUSTED_ROOTS`, and
give it the saved DID document with `--did`, so everything below runs offline.

Run these from this `examples/` folder.

## A valid bundle (signed twice: Ed25519 and ML-DSA-44)

```sh
TSA_TRUSTED_ROOTS=tsa-root.pem lookupluke-verify valid/bundle.json --did valid/did.json
```

```
✓ VERIFIED  bundle.json
  ✓ 2 observations + case hash to Merkle root 24e96beed368d647…
  ✓ signed by did:web:fixtures.lookupluke.test (Ed25519; did:web:fixtures.lookupluke.test#key-1)
  ✓ signed by did:web:fixtures.lookupluke.test (ML-DSA-44, post-quantum; did:web:fixtures.lookupluke.test#pq-key-1)
  ✓ RFC 3161 time 2026-12-03T10:06:13.967660+00:00 · TSA chain trusted
```

## A bundle from before 2.0 (Ed25519 only)

Bundles issued before dual signing carry one Ed25519 proof. They still verify.

```sh
TSA_TRUSTED_ROOTS=before-2.0/tsa-root.pem lookupluke-verify before-2.0/bundle.json --did before-2.0/did.json
```

## Tampered bundles

| Run | What's wrong | What the tool says |
| --- | --- | --- |
| `tampered/altered-content.json --did valid/did.json` | A finding was changed after signing | the evidence does not match its Merkle root; both signatures invalid |
| `tampered/broken-post-quantum-signature.json --did valid/did.json` | The ML-DSA-44 signature was altered | issuer signature (mldsa44-jcs-2024) is invalid |
| `valid/bundle.json --did tampered/wrong-did.json` | Someone else's keys under the issuer's name | both signatures invalid |

Each exits with code `1` (not verified). Prefix each with `TSA_TRUSTED_ROOTS=tsa-root.pem lookupluke-verify`.
