---
name: crate-tools
description: "Use when the user wants to try the 0x307 post-quantum crates (aethel-sdk, aethel-auth, pqc-kem) from Claude: create a test identity, project it at a context, sign under a purpose, seal and open a message, or delegate bounded authority to an agent and check it."
---

# 0x307 crate tools

These tools run a local server (`aethel-mcp`, launched with npx) over the published 0x307 crates. Use them to let a developer try the crates, not to protect real assets.

## When to use them

- The user wants to see an identity, a context projection, a signature, a sealed box or a delegation work.
- Start with `identity_info`. It lists crate versions, algorithms, accepted purposes and the limitations.
- Typical flow: `create_identity`, then `project_identity`, `sign_with_purpose`, `verify_projection`; `sealed_box_encrypt` then `sealed_box_decrypt`; `delegate` then `verify_delegation`.

## Rules to follow

- Keys are held by the server, in memory only, and are lost when it exits. Tools take and return handles and public material. Never ask the user to paste a seed, phrase or private key, and never try to read one out.
- Use test keys on a development machine. Do not use these tools for real funds, real credentials or production systems.
- Pass values between tools by reference. `project_identity` returns `projection_ref` and `proof_ref`, and `sign_with_purpose` returns `signature_ref`. Give those to `sign_with_purpose` (`message_ref`) and `verify_projection` (`projection_ref`, `proof_ref`, `signature_ref`) instead of copying the long base64url values, which are thousands of characters and easy to corrupt. The base64url values are for sending to someone else.
- The context string is passed to the library as written, and all of it counts. `tau` is the library's 32-byte hash of it. Say so if the user asks why `tau` does not look like their context.
- `project_identity` returns a projection and its zero-knowledge proof. `verify_projection` checks the proof, a `PLP_PRESENT_V1` signature over the projection, or both, and its result lists the checks that ran. The proof alone does not say which public key is behind a projection; the signature does.

## The label

Every result carries: `development use; AI-reviewed, fuzzed, scanned; not a third-party audit`. Pass it on when you report results. It means the crates have had AI review, fuzzing and scanning, and that no third party has audited them. Do not describe the tools or the crates as anything more than development use.

## Refusals

A refused result has `refused: true` and a `reason`. Report the reason as given. Unknown purposes, unknown handles, a box opened with the wrong handle, and requests outside a delegation's bounds are expected refusals, not errors to work around.
