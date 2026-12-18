# Aethel crates plugin for Claude

Helps Claude write Rust against the published 0x307 post-quantum crates: `aethel-sdk`, `aethel-auth` and `pqc-kem`. It adds one skill that covers identities, context projections with zero-knowledge proofs, purpose-bound signatures, sealed boxes and bounded delegation to agents, with examples checked against the current releases.

**development use; AI-reviewed, fuzzed, scanned; not a third-party audit**

The crates are cryptography, not cryptocurrency. The plugin has no payments, no wallets, no transfers and no chain access.

## What this plugin contains

- One skill, `aethel-crates`. It is guidance and example code for your own project.
- No MCP server, no hooks, no commands and nothing that runs. The plugin makes no network requests and collects no data.

To try the crates interactively instead, the `0x307` plugin in the same repository runs a local MCP server over them: https://github.com/0x307/aethel-mcp

## Example prompts

1. "Add an Aethel identity to my Rust service and verify a user's projection at the context `login:my-app`."
2. "Sign this payload under PLP_PRESENT_V1 and write the verifier side."
3. "Seal a config blob to a recipient's X-Wing key, and open it on their side."
4. "Let an agent read from `docs.example.test` with an amount ceiling of 10 for one hour, and write the check the service runs."

## Crates

- https://crates.io/crates/aethel-sdk
- https://crates.io/crates/aethel-auth
- https://crates.io/crates/pqc-kem
- Overview: https://0x307.com/crates

## Support and privacy

- Support: https://github.com/0x307/aethel-mcp/issues
- Privacy: https://github.com/0x307/aethel-mcp/blob/main/PRIVACY.md

## License

Apache-2.0. See `LICENSE`.
