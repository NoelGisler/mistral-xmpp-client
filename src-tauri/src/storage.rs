use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use serde::{Deserialize, Serialize};

/// Persistent token/store for stream resumption (XEP-0198) and auth state.
/// Backed by tauri-plugin-store for encrypted at-rest storage.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SessionToken {
    /// XEP-0198 stream management ID
    pub sm_id: Option<String>,
    /// XEP-0198 last handled stanza count (inbound)
    pub sm_last_handled: Option<u64>,
    /// XEP-0198 last sent stanza count (outbound)
    pub sm_last_sent: Option<u64>,
    /// SASL2 / FAST token for re-authentication
    pub auth_token: Option<String>,
    /// Bound resource (XEP-0386 Bind2)
    pub bound_resource: Option<String>,
    /// Bare JID of the authenticated account
    pub bare_jid: Option<String>,
    /// MLS identity key seed (32 bytes, hex-encoded) - encrypted at rest
    pub mls_identity_seed: Option<String>,
    /// MLS device ID (16 bytes, hex-encoded)
    pub mls_device_id: Option<String>,
    /// MLS signature key seed (hex-encoded)
    pub mls_signature_seed: Option<String>,
    /// Arbitrary key-value extensions for future protocol versions
    pub extensions: HashMap<String, String>,
}

pub struct TokenStore {
    inner: Arc<RwLock<HashMap<String, SessionToken>>>,
}

impl TokenStore {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn get(&self, key: &str) -> Option<SessionToken> {
        self.inner.read().await.get(key).cloned()
    }

    pub async fn set(&self, key: &str, token: SessionToken) {
        self.inner.write().await.insert(key.to_string(), token);
    }

    pub async fn delete(&self, key: &str) {
        self.inner.write().await.remove(key);
    }

    /// Merge partial updates into an existing token
    pub async fn update<F>(&self, key: &str, f: F)
    where
        F: FnOnce(&mut SessionToken),
    {
        let mut store = self.inner.write().await;
        let entry = store.entry(key.to_string()).or_default();
        f(entry);
    }
}
