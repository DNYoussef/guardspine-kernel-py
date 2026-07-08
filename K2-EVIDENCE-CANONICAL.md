# K2 EVIDENCE — canonical kernel (SYNERGY-PLAN Phase 2)

This package (`guardspine-kernel-py`) IS the canonical evidence kernel. No new
K2 code was written: the three donors each hand-rolled a subset of what already
lives here, verified green (31 passed), and proven against the acceptance moves
below. Rewriting it would only destroy accumulated edge-case knowledge (R9).

## What the kernel already does (proven, not asserted)

- **Hash chain + root** — `seal.build_hash_chain`, `seal.compute_root_hash`,
  `seal.seal_bundle` produce `immutability_proof.{hash_chain, root_hash}`.
- **Honest fallback (unsigned)** — `seal_bundle(items)` with no signer yields a
  hash-chained, *unsigned* bundle. It does not fake a signature. This is the
  quant-lab "vendor-or-honest-fallback" move: real signer when present,
  hash-chain-only (labelled unsigned) when not.
- **HMAC envelope** — `verify.verify_signatures(bundle, public_keys, hmac_secret)`
  supports `algo == "hmac-sha256"` with `hmac.compare_digest`. This is mieza's
  symmetric seal.
- **Tamper rejection** — mutate any sealed item's content and
  `verify.verify_bundle` returns `{"valid": False, "errors": [CONTENT_HASH_MISMATCH]}`.
  Verified by direct proof, not just unit fixtures.

## Donor convergence (stop maintaining N copies)

| Donor | Hand-rolled | Converges on |
|-------|-------------|--------------|
| rlm-docsync | `hash_chain` / `chain_hash` / `previous_hash` builder | `seal.build_hash_chain` + `verify.verify_hash_chain` |
| mieza-quant | HMAC seal envelope (Clojure) | `verify.verify_signatures(algo="hmac-sha256")` wire format |
| quant-lab | unsigned-seal honest fallback | `seal_bundle` (no signer) + `version`/`root_hash` shape |

TS twin `guardspine-kernel` mirrors the same API (`buildHashChain`,
`sealBundle`, `verifyBundle`) for JS/TS callers. Same wire format both sides.

## Acceptance gate (rerun)

```
cd guardspine-kernel-py && venv/Scripts/python -m pytest -q     # 31 passed
```

Plus the four-move proof (unsigned seal has root_hash, clean chain verifies,
tampered content rejected with CONTENT_HASH_MISMATCH, hmac-sha256 branch present)
in this session's transcript.
