//! The context rule. aethel-core 0.7.x pads or truncates a context to 32
//! bytes, so two contexts that share their first 32 bytes, or differ only by
//! trailing zeros, project to the same tag. The server hashes every user
//! context to exactly 32 bytes first, so nothing is ever padded or cut.

use sha3::{Digest, Sha3_256};

/// Domain label for the context hash.
pub const CONTEXT_HASH_LABEL: &str = "0x307-mcp/context/v1";

/// `SHA3-256(len(label) as one byte || label || context)`.
pub fn hash_context(context: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update([CONTEXT_HASH_LABEL.len() as u8]);
    h.update(CONTEXT_HASH_LABEL.as_bytes());
    h.update(context);
    h.finalize().into()
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_and_nul_padded_contexts_hash_apart() {
        let a = [b'a'; 40];
        let mut b = a;
        b[39] = b'b';
        assert_ne!(hash_context(&a), hash_context(&b));
        assert_ne!(hash_context(b"ctx"), hash_context(b"ctx\0"));
    }
}
