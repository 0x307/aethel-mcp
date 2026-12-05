# Changelog

## [0.2.0] - 2026-12-05

### Added

- `project_identity` now returns a PLP zero-knowledge ownership proof (`proof`) with the projection, through aethel-sdk 0.9.3's `project_and_prove_at`. One randomness value feeds both, inside the component.
- `verify_projection` checks that proof. It takes a `proof`, a `PLP_PRESENT_V1` signature with the signer's public key or handle, or both, and reports each check that ran (`plp_proof_checked`, `plp_proof_valid`, `signature_checked`, `signature_valid`). With neither, it refuses.
- Short references for public values: `project_identity` returns `projection_ref` and `proof_ref`, and `sign_with_purpose` returns `signature_ref`. `sign_with_purpose` takes `message_ref`, and `verify_projection` takes `projection_ref`, `proof_ref` and `signature_ref`, in place of the base64url values. A proof is about 12,000 characters, and a model copying it between calls corrupted it in testing. The most recent 256 values are held in memory.

### Changed

- aethel-sdk 0.9.2 to 0.9.3. The embedded component and its hash are unchanged.
- The projection that the tools exchange is now the `aethel-plp-1` wire form (a 10-byte header, then the same canonical bytes), the form the proof is checked against. Projections and signatures from 0.1.0 do not verify in 0.2.0.
- `signature` on `verify_projection` is now optional.
- The "no PLP proof" limitation is replaced by one that says what the proof shows: ownership of the projection at its context. A projection is unlinkable to a public key by design, so binding one to a key still needs the signature.
- The published crate now includes only the root `README.md` and `LICENSE`, not the copies under `npm/`.

## [0.1.0] - 2026-12-05

First release: nine tools over aethel-sdk 0.9.2, aethel-auth 0.4.0 and pqc-kem 0.3.3, in-memory keys, Windows x64 and Linux x64 binaries.
