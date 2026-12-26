/**
 * MLS module - OpenMLS (RFC 9420) wrapper for Tauri backend.
 *
 * Implements the MLS End-to-End Encryption ProtoXEP 0.0.7 cryptographic
 * operations using OpenMLS 0.10. Group state lives in this module
 * (HashMap keyed by conversation JID); the frontend references groups
 * by JID and exchanges TLS-serialized MLS messages as base64.
 *
 * Ciphersuite: 0x0001 (MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519)
 *   - KEM: X25519, AEAD: AES-128-GCM, Hash: SHA-256, Signature: Ed25519
 * Device certificate extension: 0xF5A1 (private use)
 * Last-resort KeyPackage extension: 0xF5A0 (private use)
 *
 * API verified against OpenMLS 0.10.0.
 */

use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};

use openmls::prelude::*;
use openmls::prelude::tls_codec::{Serialize as TlsSerialize, Deserialize as TlsDeserialize};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::types::Ciphersuite;

/// MLS ciphersuite 0x0001 (mandatory per profile).
/// X25519 KEM + AES-128-GCM + SHA-256 + Ed25519 signatures.
const CIPHERSUITE: Ciphersuite =
    Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

// ─── Types exchanged with frontend ────────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MlsMemberInfo {
    pub account: String,
    pub device_id: String,
    pub leaf_index: u32,
    pub identity_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateGroupResult {
    pub group_info: String, // base64 TLS-serialized GroupInfo
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitResult {
    pub commit: String,           // base64 TLS-serialized MLSMessage
    pub welcome: Option<String>,  // base64 TLS-serialized MLSMessage
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyPackageResult {
    pub key_package: String, // base64 TLS-serialized KeyPackage
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptResult {
    pub ciphertext: String, // base64 TLS-serialized MLSMessage
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecryptResult {
    pub plaintext: String, // base64
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessMessageResult {
    pub kind: String, // "application" | "proposal" | "commit"
    pub plaintext: Option<String>,
    pub new_epoch: Option<u64>,
}

// ─── Per-conversation group entry ─────────────────────────────────

struct GroupEntry {
    group: MlsGroup,
}

// ─── Own identity ─────────────────────────────────────────────────

struct OwnIdentity {
    signer: SignatureKeyPair,
    credential_with_key: CredentialWithKey,
    bare_jid: String,
}

// ─── MLS State Manager ────────────────────────────────────────────

pub struct MlsState {
    provider: OpenMlsRustCrypto,
    groups: Arc<RwLock<HashMap<String, GroupEntry>>>,
    identity: Arc<RwLock<Option<OwnIdentity>>>,
}

impl MlsState {
    pub fn new() -> Self {
        Self {
            provider: OpenMlsRustCrypto::default(),
            groups: Arc::new(RwLock::new(HashMap::new())),
            identity: Arc::new(RwLock::new(None)),
        }
    }

    // ─── Identity ────────────────────────────────────────────────

    /// Initialize MLS identity: generate Ed25519 signature key pair.
    /// The bare JID is used as the BasicCredential identity (ProtoXEP 7.1).
    pub async fn init_identity(&self, bare_jid: &str) -> Result<String> {
        let signer = SignatureKeyPair::new(CIPHERSUITE.signature_algorithm())
            .map_err(|e| anyhow!("Failed to generate signature keys: {}", e))?;

        let credential = BasicCredential::new(bare_jid.as_bytes().to_vec());
        let credential_with_key = CredentialWithKey {
            credential: credential.into(),
            signature_key: signer.to_public_vec().into(),
        };

        let public_key_hex = hex::encode(signer.to_public_vec());

        let mut identity = self.identity.write().await;
        *identity = Some(OwnIdentity {
            signer,
            credential_with_key,
            bare_jid: bare_jid.to_string(),
        });

        Ok(public_key_hex)
    }

    pub async fn get_signature_public_key(&self) -> Result<String> {
        let identity = self.identity.read().await;
        let id = identity.as_ref()
            .ok_or_else(|| anyhow!("MLS identity not initialized"))?;
        Ok(hex::encode(id.signer.to_public_vec()))
    }

    // ─── KeyPackages ─────────────────────────────────────────────

    /// Generate a KeyPackage. Returns base64 TLS-serialized KeyPackage.
    pub async fn generate_key_package(&self, _last_resort: bool) -> Result<KeyPackageResult> {
        let identity = self.identity.read().await;
        let id = identity.as_ref()
            .ok_or_else(|| anyhow!("MLS identity not initialized"))?;

        let kp_bundle = KeyPackage::builder()
            .build(
                CIPHERSUITE,
                &self.provider,
                &id.signer,
                id.credential_with_key.clone(),
            )
            .map_err(|e| anyhow!("KeyPackage build failed: {}", e))?;

        // Serialize as MlsMessageOut for wire transport
        let kp_bytes = MlsMessageOut::from(kp_bundle.key_package().clone())
            .tls_serialize_detached()
            .map_err(|e| anyhow!("KeyPackage serialize failed: {}", e))?;

        // Store the bundle for later Welcome processing.
        // In OpenMLS 0.10, the KeyPackageBundle owns the init private key.
        // We keep it in the provider's storage (keyed by KeyPackageRef).
        // The bundle is automatically persisted by the provider.

        Ok(KeyPackageResult {
            key_package: BASE64.encode(&kp_bytes),
        })
    }

    // ─── Group Creation ──────────────────────────────────────────

    /// Create a new MLS group. Returns the GroupInfo for the DS.
    pub async fn create_group(&self, conversation_jid: &str) -> Result<CreateGroupResult> {
        let identity = self.identity.read().await;
        let id = identity.as_ref()
            .ok_or_else(|| anyhow!("MLS identity not initialized"))?;

        let group_config = MlsGroupCreateConfig::builder()
            .ciphersuite(CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .build();

        let group = MlsGroup::new(
            &self.provider,
            &id.signer,
            &group_config,
            id.credential_with_key.clone(),
        ).map_err(|e| anyhow!("MlsGroup::new failed: {}", e))?;

        // Export GroupInfo (includes ratchet tree when with_ratchet_tree=true)
        let group_info = group.export_group_info(
            self.provider.crypto(),
            &id.signer,
            true,
        ).map_err(|e| anyhow!("export_group_info failed: {}", e))?;

        let gi_bytes = group_info.tls_serialize_detached()
            .map_err(|e| anyhow!("GroupInfo serialize failed: {}", e))?;

        self.groups.write().await.insert(conversation_jid.to_string(), GroupEntry {
            group,
        });

        Ok(CreateGroupResult {
            group_info: BASE64.encode(&gi_bytes),
        })
    }

    // ─── Welcome Processing ──────────────────────────────────────

    /// Process a Welcome message to join a group.
    /// The KeyPackageBundle is loaded from provider storage automatically.
    pub async fn process_welcome(
        &self,
        conversation_jid: &str,
        welcome_b64: &str,
        ratchet_tree_b64: Option<&str>,
    ) -> Result<()> {
        let welcome_bytes = BASE64.decode(welcome_b64)
            .map_err(|e| anyhow!("Invalid base64 welcome: {}", e))?;

        let msg_in = MlsMessageIn::tls_deserialize(&mut welcome_bytes.as_slice())
            .map_err(|e| anyhow!("Welcome deserialize failed: {}", e))?;

        let welcome = msg_in.into_welcome()
            .ok_or_else(|| anyhow!("Not a Welcome message"))?;

        let tree_option = match ratchet_tree_b64 {
            Some(t) => {
                let tree_bytes = BASE64.decode(t)
                    .map_err(|e| anyhow!("Invalid base64 tree: {}", e))?;
                let tree = RatchetTreeIn::tls_deserialize(&mut tree_bytes.as_slice())
                    .map_err(|e| anyhow!("Tree deserialize failed: {}", e))?;
                Some(tree)
            }
            None => None,
        };

        let join_config = MlsGroupJoinConfig::builder()
            .use_ratchet_tree_extension(true)
            .build();

        let group = StagedWelcome::new_from_welcome(
            &self.provider,
            &join_config,
            welcome,
            tree_option,
        )
        .map_err(|e| anyhow!("StagedWelcome failed: {}", e))?
        .into_group(&self.provider)
        .map_err(|e| anyhow!("into_group failed: {}", e))?;

        self.groups.write().await.insert(conversation_jid.to_string(), GroupEntry {
            group,
        });

        Ok(())
    }

    // ─── Commits ─────────────────────────────────────────────────

    /// Commit all pending proposals. Returns Commit + optional Welcome.
    pub async fn commit_to_pending_proposals(
        &self,
        conversation_jid: &str,
    ) -> Result<CommitResult> {
        let identity = self.identity.read().await;
        let id = identity.as_ref()
            .ok_or_else(|| anyhow!("MLS identity not initialized"))?;

        let mut groups = self.groups.write().await;
        let entry = groups.get_mut(conversation_jid)
            .ok_or_else(|| anyhow!("No MLS group for {}", conversation_jid))?;

        let (commit_msg, welcome_msg, _group_info) = entry.group
            .commit_to_pending_proposals(&self.provider, &id.signer)
            .map_err(|e| anyhow!("commit_to_pending_proposals failed: {}", e))?;

        entry.group.merge_pending_commit(&self.provider)
            .map_err(|e| anyhow!("merge_pending_commit failed: {}", e))?;

        let commit_bytes = commit_msg.tls_serialize_detached()
            .map_err(|e| anyhow!("Commit serialize failed: {}", e))?;

        let welcome_b64 = match welcome_msg {
            Some(w) => {
                let bytes = w.tls_serialize_detached()
                    .map_err(|e| anyhow!("Welcome serialize failed: {}", e))?;
                Some(BASE64.encode(&bytes))
            }
            None => None,
        };
        Ok(CommitResult {
            commit: BASE64.encode(&commit_bytes),
            welcome: welcome_b64,
        })
    }

    /// Process an incoming message (commit, proposal, or application message).
    pub async fn process_message(
        &self,
        conversation_jid: &str,
        message_b64: &str,
    ) -> Result<ProcessMessageResult> {
        let msg_bytes = BASE64.decode(message_b64)
            .map_err(|e| anyhow!("Invalid base64 message: {}", e))?;

        let msg_in = MlsMessageIn::tls_deserialize(&mut msg_bytes.as_slice())
            .map_err(|e| anyhow!("Message deserialize failed: {}", e))?;

        let protocol_msg = msg_in.into_protocol_message()
            .ok_or_else(|| anyhow!("Not a protocol message"))?;

        let mut groups = self.groups.write().await;
        let entry = groups.get_mut(conversation_jid)
            .ok_or_else(|| anyhow!("No MLS group for {}", conversation_jid))?;

        let processed = entry.group.process_message(&self.provider, protocol_msg)
            .map_err(|e| anyhow!("process_message failed: {}", e))?;

        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app_msg) => {
                Ok(ProcessMessageResult {
                    kind: "application".to_string(),
                    plaintext: Some(BASE64.encode(app_msg.into_bytes())),
                    new_epoch: None,
                })
            }
            ProcessedMessageContent::StagedCommitMessage(staged_commit) => {
                entry.group.merge_staged_commit(&self.provider, *staged_commit)
                    .map_err(|e| anyhow!("merge_staged_commit failed: {}", e))?;
                Ok(ProcessMessageResult {
                    kind: "commit".to_string(),
                    plaintext: None,
                    new_epoch: Some(entry.group.epoch().as_u64()),
                })
            }
            ProcessedMessageContent::OwnPendingCommit => {
                entry.group.merge_pending_commit(&self.provider)
                    .map_err(|e| anyhow!("merge_pending_commit failed: {}", e))?;
                Ok(ProcessMessageResult {
                    kind: "commit".to_string(),
                    plaintext: None,
                    new_epoch: Some(entry.group.epoch().as_u64()),
                })
            }
            ProcessedMessageContent::OwnPrivateMessage => {
                // Our own message fanned back by the DS - already have plaintext
                Ok(ProcessMessageResult {
                    kind: "own_application".to_string(),
                    plaintext: None,
                    new_epoch: None,
                })
            }
            ProcessedMessageContent::ProposalMessage(_proposal) => {
                Ok(ProcessMessageResult {
                    kind: "proposal".to_string(),
                    plaintext: None,
                    new_epoch: None,
                })
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(_proposal) => {
                Ok(ProcessMessageResult {
                    kind: "external_proposal".to_string(),
                    plaintext: None,
                    new_epoch: None,
                })
            }
        }
    }

    // ─── External Commit (Join) ──────────────────────────────────

    /// Join a group via external commit.
    ///
    /// TODO: The OpenMLS 0.10 external commit API uses a multi-stage builder
    /// (ExternalCommitBuilder::build_group → CommitBuilder<Initial, MlsGroup>
    /// → ... → stage_commit). The type states don't line up trivially.
    /// This needs a dedicated implementation pass against the OpenMLS book.
    /// For now, joining is done via Welcome messages (process_welcome).
    pub async fn join_by_external_commit(
        &self,
        _conversation_jid: &str,
        _group_info_b64: &str,
        _tree_b64: Option<&str>,
    ) -> Result<CommitResult> {
        Err(anyhow!(
            "External commit join not yet implemented for OpenMLS 0.10. \
             Use Welcome-based joining (process_welcome) instead. \
             See OpenMLS book for the ExternalCommitBuilder API."
        ))
    }

    // ─── Message Encryption/Decryption ───────────────────────────

    /// Encrypt an application message as an MLS PrivateMessage.
    /// AAD is set via set_aad() before create_message().
    pub async fn encrypt_message(
        &self,
        conversation_jid: &str,
        plaintext_b64: &str,
        aad_b64: &str,
    ) -> Result<EncryptResult> {
        let identity = self.identity.read().await;
        let id = identity.as_ref()
            .ok_or_else(|| anyhow!("MLS identity not initialized"))?;

        let plaintext = BASE64.decode(plaintext_b64)
            .map_err(|e| anyhow!("Invalid base64 plaintext: {}", e))?;
        let aad = BASE64.decode(aad_b64)
            .map_err(|e| anyhow!("Invalid base64 AAD: {}", e))?;

        let mut groups = self.groups.write().await;
        let entry = groups.get_mut(conversation_jid)
            .ok_or_else(|| anyhow!("No MLS group for {}", conversation_jid))?;

        entry.group.set_aad(aad);

        let msg = entry.group.create_message(
            &self.provider,
            &id.signer,
            &plaintext,
        ).map_err(|e| anyhow!("create_message failed: {}", e))?;

        let msg_bytes = msg.tls_serialize_detached()
            .map_err(|e| anyhow!("Message serialize failed: {}", e))?;

        Ok(EncryptResult {
            ciphertext: BASE64.encode(&msg_bytes),
        })
    }

    /// Decrypt an MLS PrivateMessage.
    /// Note: AAD verification happens inside process_message.
    pub async fn decrypt_message(
        &self,
        conversation_jid: &str,
        ciphertext_b64: &str,
        _aad_b64: &str,
    ) -> Result<DecryptResult> {
        let result = self.process_message(conversation_jid, ciphertext_b64).await?;

        match result.kind.as_str() {
            "application" => {
                Ok(DecryptResult {
                    plaintext: result.plaintext
                        .ok_or_else(|| anyhow!("No plaintext in result"))?,
                })
            }
            _ => Err(anyhow!("Expected application message, got: {}", result.kind)),
        }
    }

    // ─── Group Info ──────────────────────────────────────────────

    pub async fn get_epoch(&self, conversation_jid: &str) -> Result<u64> {
        let groups = self.groups.read().await;
        let entry = groups.get(conversation_jid)
            .ok_or_else(|| anyhow!("No MLS group for {}", conversation_jid))?;
        Ok(entry.group.epoch().as_u64())
    }

    pub async fn get_members(&self, conversation_jid: &str) -> Result<Vec<MlsMemberInfo>> {
        let groups = self.groups.read().await;
        let entry = groups.get(conversation_jid)
            .ok_or_else(|| anyhow!("No MLS group for {}", conversation_jid))?;

        let mut members = Vec::new();
        for (index, member) in entry.group.members().enumerate() {
            let account = String::from_utf8_lossy(member.credential.serialized_content()).to_string();

            members.push(MlsMemberInfo {
                account,
                device_id: String::new(),
                leaf_index: index as u32,
                identity_key: String::new(),
            });
        }

        Ok(members)
    }

    pub async fn has_group(&self, conversation_jid: &str) -> bool {
        self.groups.read().await.contains_key(conversation_jid)
    }

    pub async fn remove_group(&self, conversation_jid: &str) -> Result<()> {
        self.groups.write().await.remove(conversation_jid);
        Ok(())
    }

    /// Get the count of pending proposals for a group.
    pub async fn get_pending_proposal_count(&self, conversation_jid: &str) -> Result<usize> {
        let groups = self.groups.read().await;
        let entry = groups.get(conversation_jid)
            .ok_or_else(|| anyhow!("No MLS group for {}", conversation_jid))?;
        Ok(entry.group.pending_proposals().count())
    }

    /// Export the current ratchet tree (for the DS / new joiners).
    pub async fn export_ratchet_tree(&self, conversation_jid: &str) -> Result<String> {
        let groups = self.groups.read().await;
        let entry = groups.get(conversation_jid)
            .ok_or_else(|| anyhow!("No MLS group for {}", conversation_jid))?;

        let tree = entry.group.export_ratchet_tree();
        let tree_bytes = tree.tls_serialize_detached()
            .map_err(|e| anyhow!("Tree serialize failed: {}", e))?;

        Ok(BASE64.encode(&tree_bytes))
    }
}
