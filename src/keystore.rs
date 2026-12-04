//! In-memory key store behind a small trait, so a persistent store can replace
//! it later without touching the tools. No on-disk format exists here.

use std::collections::HashMap;
use std::sync::Mutex;

use pqc_kem::XWingKeypair;
use rand_core::{OsRng, RngCore};

/// Everything held for one handle. Secrets stay inside: the ML-DSA key and PLP
/// master seed live in the SDK's wasm instance, the X-Wing key in the keypair.
/// Both are wiped or freed on drop.
pub struct KeyEntry {
    /// The SDK identity (secret material is inside the embedded component).
    pub identity: aethel_sdk::Identity,
    /// X-Wing keypair for sealed boxes.
    pub kem: XWingKeypair,
}

/// Where keys live. Object safe on purpose.
pub trait KeyStore: Send + Sync {
    /// Store an entry and return a fresh opaque handle.
    fn insert(&self, entry: KeyEntry) -> String;
    /// Run `f` on the entry for `handle`. Returns false if there is none.
    fn with_entry(&self, handle: &str, f: &mut dyn FnMut(&mut KeyEntry)) -> bool;
    /// How long keys last, for `identity_info`.
    fn persistence(&self) -> &'static str;
}

/// Process-memory store. Keys vanish when the server exits.
#[derive(Default)]
pub struct MemoryKeyStore {
    inner: Mutex<HashMap<String, KeyEntry>>,
}

impl MemoryKeyStore {
    /// Empty store.
    pub fn new() -> Self {
        Self::default()
    }
}

impl KeyStore for MemoryKeyStore {
    fn insert(&self, entry: KeyEntry) -> String {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let mut id = [0u8; 6];
            OsRng.fill_bytes(&mut id);
            let handle = format!("key-{}", crate::context::hex(&id));
            if !map.contains_key(&handle) {
                map.insert(handle.clone(), entry);
                return handle;
            }
        }
    }

    fn with_entry(&self, handle: &str, f: &mut dyn FnMut(&mut KeyEntry)) -> bool {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        match map.get_mut(handle) {
            Some(e) => {
                f(e);
                true
            }
            None => false,
        }
    }

    fn persistence(&self) -> &'static str {
        "memory only: keys last while this server process runs and are lost when it exits"
    }
}
