# Changelog

## [0.3.1] - 2026-12-18

### Security

- wasmtime 48.0.11 to 48.0.12 (RUSTSEC-2026-0691, -0692, -0693), through aethel-sdk 0.10.1, which
  raises its wasmtime floor to 48.0.12. The server runs only the SDK's embedded component, on
  Cranelift. 0.3.0 binaries ship the affected version.

No change to the tools or their output.

## [0.3.0] - 2026-12-11

Moves to aethel-sdk 0.10.0 (aethel-core 0.8.0), aethel-auth 0.5.0 and pqc-kem 0.4.0.

### Changed

- **Breaking:** the server no longer pre-hashes the context. The library hashes the whole context, so your own code can verify a projection with the same string. `project_identity` no longer returns `context_hash` (use `tau`), and `identity_info` reports `context_rule` in place of `context_hash_rule`.
- **Breaking:** projections and proofs are `aethel-plp-2`. Bytes from 0.2.0 and earlier do not verify.
- **Breaking:** delegations use aethel-auth 0.5.0's signed format. Delegations from 0.2.0 and earlier are refused. Hybrid signatures are not used or accepted.

### Security

- `serde_json` 1.0.154 to 1.0.157 (RUSTSEC-2026-0649, -0650, -0659). 0.2.0 ships the affected version. `serde` leaves the yanked 1.0.229.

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
