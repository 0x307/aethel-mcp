//! Short references to public values the tools return.
//!
//! A PLP proof is about 12,000 base64url characters and a projection about
//! 5,500. A model passing them from one tool call to the next has to copy them
//! exactly, and long strings get corrupted. Each tool that returns one of these
//! values also returns a short reference (`proof-3f9a1c0b7d42`), and the tools
//! that take the value accept the reference instead.
//!
//! Only public material goes in here: projections, proofs and signatures. The
//! full values are still returned, so a verifier elsewhere needs nothing from
//! this store. It lives in memory, holds the most recent `CAPACITY` values, and
//! is gone when the server exits, like the keys.

use std::collections::VecDeque;
use std::sync::Mutex;

use rand_core::{OsRng, RngCore};

/// How many values are kept. The oldest is dropped first.
pub const CAPACITY: usize = 256;

/// In-memory store of recent public values, by reference.
#[derive(Default)]
pub struct PublicRefs {
    inner: Mutex<VecDeque<(String, Vec<u8>)>>,
}

impl PublicRefs {
    /// Keep `bytes` and return a new reference to them, prefixed with `kind`.
    pub fn put(&self, kind: &str, bytes: &[u8]) -> String {
        let mut id = [0u8; 6];
        OsRng.fill_bytes(&mut id);
        let reference = format!("{kind}-{}", crate::context::hex(&id));
        let mut q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() == CAPACITY {
            q.pop_front();
        }
        q.push_back((reference.clone(), bytes.to_vec()));
        reference
    }

    /// The bytes behind a reference, if it is still held.
    pub fn get(&self, reference: &str) -> Option<Vec<u8>> {
        let q = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        q.iter()
            .find(|(r, _)| r == reference)
            .map(|(_, b)| b.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn put_get_and_eviction() {
        let refs = PublicRefs::default();
        let first = refs.put("proof", b"one");
        assert!(first.starts_with("proof-"));
        assert_eq!(refs.get(&first).as_deref(), Some(&b"one"[..]));
        assert_eq!(refs.get("proof-000000000000"), None);
        for i in 0..CAPACITY {
            refs.put("sig", &[i as u8]);
        }
        assert_eq!(
            refs.get(&first),
            None,
            "oldest value is dropped at capacity"
        );
    }
}
