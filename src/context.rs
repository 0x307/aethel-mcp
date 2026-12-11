//! Public encodings of public values.
//!
//! Context strings go to the library unchanged. aethel-core 0.8 hashes the
//! whole of a context into its 32-byte tag, so the pre-hash this server applied
//! for aethel-core 0.7 (which truncated and zero-padded contexts) is gone.

use sha3::{Digest, Sha3_256};

/// Short public fingerprint of a public key: first 16 hex chars of SHA3-256.
pub fn fingerprint(public_key: &[u8]) -> String {
    let d = Sha3_256::digest(public_key);
    hex(&d[..8])
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}
