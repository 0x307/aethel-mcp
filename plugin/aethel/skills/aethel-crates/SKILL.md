---
name: aethel-crates
description: "Use when the user is writing Rust with the published 0x307 crates (aethel-sdk, aethel-auth, pqc-kem): creating an identity, projecting it at a context with a zero-knowledge proof, signing or verifying under a registered purpose, sealing a message to an X-Wing key, or issuing and checking a bounded delegation for an agent."
---

# Writing code with the 0x307 crates

This skill helps a developer use three published crates correctly. It runs nothing. Everything below is code for the user's own project.

**development use; AI-reviewed, fuzzed, scanned; not a third-party audit**

Pass that label on when you recommend the crates. They have had AI review, fuzzing and scanning, and no third party has audited them. Do not suggest them for real funds, real credentials or production systems.

## Which crate does what

| Crate | Use it for |
|---|---|
| `aethel-sdk` | Identities (ML-DSA-65 signing key and PLP master seed), context projections with zero-knowledge proofs, purpose-bound signatures. Runs an embedded, hash-checked `aethel:core` component. |
| `aethel-auth` | Delegations: an owner key grants an agent key bounded authority for one audience. Native Rust, checks public data only. |
| `pqc-kem` | Sealed boxes to an X-Wing (X25519 + ML-KEM-768) public key, with the `aead-wrap` feature. |

Crate pages: https://crates.io/crates/aethel-sdk, https://crates.io/crates/aethel-auth, https://crates.io/crates/pqc-kem. Overview: https://0x307.com/crates.

The versions these examples were checked against, for the user's `Cargo.toml`:

```toml
[dependencies]
aethel-sdk = "0.10"
aethel-auth = "0.5"
pqc-kem = { version = "0.4", features = ["aead-wrap"] }
rand_core = { version = "0.6", features = ["getrandom"] }
```

## Identity, projection and proof

A projection is a context-bound public value derived from the identity. Projections at different contexts do not link to each other or to the public key. The proof shows the holder owns the projection; it does not say which public key is behind it.

```rust
use aethel_sdk::Identity;

let mut alice = Identity::generate()?;
let multikey = alice.public_key_multibase(); // share this, never the identity

let context = b"login:demo-app";
let proven = alice.project_and_prove_at(context)?;
let projection = proven.projection_bytes().to_vec();
let proof = proven.proof_bytes().to_vec();

// Verifier side: use the verifier's own context, never one the sender supplies.
assert!(aethel_sdk::verify_projection_proof(&projection, &proof, context)?);
assert!(!aethel_sdk::verify_projection_proof(&projection, &proof, b"other.example")?);
```

- The whole context string counts. The library hashes all of it into a 32-byte tag (`tau`), so `tau` will not look like the context.
- A fresh projection at the same context has a different salt. Do not compare projections byte for byte to recognise a user.

## Purpose-bound signatures

Every signature is bound to a purpose from the component's registry. A signature under one purpose fails under every other. Look purposes up from the registry; unknown ones do not exist.

```rust
use aethel_sdk::Purpose;

fn purpose(name: &str) -> Purpose {
    Purpose::registered()
        .expect("purpose registry")
        .iter()
        .find(|p| p.name() == name)
        .cloned()
        .expect("registered purpose")
}

let present = purpose("PLP_PRESENT_V1");
let sig = alice.sign_with_purpose(&present, &projection)?;

let key = aethel_sdk::public_key_from_multibase(&multikey)?;
assert!(aethel_sdk::verify_with_purpose(key.as_bytes(), &present, &projection, &sig)?);
```

- Signing the projection under `PLP_PRESENT_V1` is what binds it to a public key. Check the proof and this signature together when the verifier needs both ownership and who.
- `verify_with_purpose` returns `Ok(false)` for a signature that does not verify and `Err` only for input it cannot parse. Treat both as a refusal.
- Use one purpose per kind of statement. Never sign under a purpose other than the one the caller asked for.

## Sealed boxes

```rust
use pqc_kem::aead_wrap::{open_xwing, seal_xwing};
use pqc_kem::XWingKeypair;
use rand_core::OsRng;

let bob = XWingKeypair::generate(&mut OsRng)?;
let ctx = b"my-app/sealed-box/v1"; // fixed per application and version
let aad = b"";                     // authenticated, not encrypted; must match on open

let boxed = seal_xwing(&mut OsRng, &bob.public_key(), ctx, aad, b"meet at noon")?;
let opened = open_xwing(&bob, &boxed, ctx, aad)?;
assert_eq!(opened.as_slice(), b"meet at noon");
```

- Opening with the wrong keypair, a different `ctx`, a different `aad` or an altered box fails. Do not try to tell those cases apart or report which one happened.
- The plaintext comes back zeroized on drop. Copy it out only as far as needed.
- `SealedBox` serialises with serde for sending.

## Delegation to an agent

The owner signs a delegation with the registered `aethel-auth` purpose. The relying party checks it with `authorise`.

```rust
let agent = Identity::generate()?;
let deleg_purpose = Purpose::registered()?
    .iter()
    .find(|p| p.as_bytes() == aethel_auth::purposes::AUTH_DELEGATION_V1)
    .cloned()
    .expect("delegation purpose");

let now = 1_800_000_000u64; // the caller's clock, Unix seconds
let mut d = aethel_auth::Delegation {
    alg: aethel_auth::Algorithm::MlDsa65,
    principal_key: alice.public_key().to_vec(),
    delegate_key: agent.public_key().to_vec(),
    audience: b"docs.example.test".to_vec(),
    bounds: aethel_auth::Bounds {
        actions: vec![b"read".to_vec()],
        max_per_invocation: Some(10),
        ..Default::default()
    },
    not_before: now,
    expires_at: now + 3600,
    signature: Vec::new(),
};
d.signature = alice.sign_with_purpose(&deleg_purpose, &d.signing_input())?;
let wire = d.to_bytes();

// Relying party side.
let received = aethel_auth::Delegation::from_bytes(&wire)?;
let owners = [alice.public_key().to_vec()]; // owners this party already recognises
let revoked_keys: Vec<Vec<u8>> = Vec::new();
let revoked_delegations: Vec<[u8; 32]> = Vec::new();

let ok = aethel_auth::authorise(
    &received, b"docs.example.test", &owners, &revoked_keys, &revoked_delegations,
    agent.public_key(), b"read", Some(5), now + 60, false,
);
assert!(ok.is_ok());

let over = aethel_auth::authorise(
    &received, b"docs.example.test", &owners, &revoked_keys, &revoked_delegations,
    agent.public_key(), b"read", Some(50), now + 60, false,
);
assert!(matches!(over, Err(aethel_auth::AuthError::NotDelegated)));
```

- `owners` must come from the relying party's own records, never from the delegation.
- The crate only checks that an action tag is listed. What `read` means is up to the relying party.
- With `max_per_invocation` unset, any request that carries an amount is refused.
- `authorise` returns obligations the crate cannot enforce: a cumulative ceiling over a window and whether human approval is needed. The relying party holds the running total and must act on them.
- The last argument requires hybrid signatures when `true`. These examples issue pure ML-DSA-65, so they pass `false`.
- Errors name the reason: `AudienceMismatch`, `Expired`, `StaleOrFutureProof`, `BadSignature`, `NotDelegated`, `NotAuthorised`, `Revoked`, `Malformed`, `AlgorithmNotAccepted`. Report them as refusals, not as bugs to work around.

## Rules to follow

- Never ask the user to paste a seed, phrase or private key, and never write code that logs or prints one.
- Keep keys inside `Identity` and `XWingKeypair`. Export only public keys (`public_key_multibase`, `public_key()`).
- A verifier takes context, audience and owner keys from its own configuration, not from the message it is checking.
- PLP sampling and signing are not yet timing-tested. Say so if the user asks about side channels.
