use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use openmls::messages::group_info::GroupInfo;
use openmls::prelude::BasicCredential;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tls_codec::{Deserialize as _, Serialize as _};

use crate::{
    identity::{normalize_account, verify_certificate, DeviceIdentity, IdentityStore},
    protocol::{ConversationType, DeviceCertificate, StanzaBinding, XmppConversation},
    DEVICE_CERTIFICATE_EXTENSION, MLS_CIPHERSUITE, XMPP_CONVERSATION_EXTENSION,
};

const KEY_PACKAGE_LIFETIME_SECONDS: u64 = 90 * 24 * 60 * 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyPackageData {
    pub message: String,
    pub hash_ref: String,
    pub last_resort: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupData {
    pub group_id: String,
    pub epoch: u64,
    pub group_info: String,
    pub members: Vec<MemberData>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemberData {
    pub account: String,
    pub device_id: String,
    pub identity_key: String,
    pub leaf_index: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitData {
    pub commit: String,
    pub welcome: Option<String>,
    pub group_info: Option<String>,
    pub epoch: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessedData {
    pub kind: String,
    pub plaintext: Option<String>,
    pub epoch: u64,
    pub commit: Option<CommitData>,
    pub sender_account: String,
    pub sender_device: String,
}

pub struct MlsEngine {
    identities: IdentityStore,
    groups: HashMap<(String, String), MlsGroup>,
    conversations: HashMap<(String, String), String>,
    pending_remote_commits: HashMap<(String, String), StagedCommit>,
    pending_external_commits: HashSet<(String, String)>,
    processed_stanzas: HashSet<(String, String, String)>,
}

impl MlsEngine {
    pub fn new(identities: IdentityStore) -> Result<Self> {
        let mut engine = Self {
            identities,
            groups: HashMap::new(),
            conversations: HashMap::new(),
            pending_remote_commits: HashMap::new(),
            pending_external_commits: HashSet::new(),
            processed_stanzas: HashSet::new(),
        };
        for account in engine.identities.accounts()? {
            for (conversation_jid, group_id, _) in engine.identities.conversations(&account)? {
                let group_id = GroupId::from_slice(&group_id);
                let mut group = MlsGroup::load(engine.identities.provider().storage(), &group_id)
                    .map_err(|error| anyhow!("load MLS group: {error}"))?
                    .ok_or_else(|| anyhow!("stored MLS group is missing"))?;
                cleanup_past_epochs(&mut group, engine.identities.provider())?;
                let key = group_key(group.group_id());
                if engine
                    .identities
                    .is_pending_external(&account, &conversation_jid)?
                {
                    engine
                        .pending_external_commits
                        .insert((account.clone(), conversation_jid.clone()));
                }
                engine
                    .conversations
                    .insert((account.clone(), conversation_jid), key.clone());
                engine.groups.insert((account.clone(), key), group);
            }
        }
        Ok(engine)
    }

    pub fn identities(&self) -> &IdentityStore {
        &self.identities
    }

    pub fn identity(&self, account: &str) -> Result<DeviceIdentity> {
        self.identities
            .load(account)?
            .ok_or_else(|| anyhow!("MLS identity is not initialized"))
    }

    pub fn create_identity(&self, account: &str, not_before: u64) -> Result<DeviceIdentity> {
        self.identities.create_first_device(account, not_before)
    }

    pub fn prepare_identity_reset(&self, account: &str, not_before: u64) -> Result<DeviceIdentity> {
        self.identities.prepare_identity_reset(account, not_before)
    }

    pub fn commit_identity_reset(
        &mut self,
        account: &str,
        expected_identity_key: Option<&str>,
    ) -> Result<DeviceIdentity> {
        let account = normalize_account(account)?;
        let identity = self
            .identities
            .commit_identity_reset(&account, expected_identity_key)?;
        self.clear_account_state(&account);
        Ok(identity)
    }

    pub fn abort_identity_reset(&self, account: &str) -> Result<bool> {
        self.identities.abort_identity_reset(account)
    }

    pub fn delete_identity(&mut self, account: &str) -> Result<bool> {
        let account = normalize_account(account)?;
        let deleted = self.identities.delete_identity(&account)?;
        if deleted {
            self.clear_account_state(&account);
        }
        Ok(deleted)
    }

    pub fn delete_orphaned_identity(
        &mut self,
        account: &str,
        server_identity_key: &str,
    ) -> Result<bool> {
        let account = normalize_account(account)?;
        let deleted = self
            .identities
            .delete_orphaned_identity(&account, server_identity_key)?;
        if deleted {
            self.clear_account_state(&account);
        }
        Ok(deleted)
    }

    fn clear_account_state(&mut self, account: &str) {
        let group_keys: Vec<(String, String)> = self
            .groups
            .keys()
            .filter(|(account_name, _)| account_name == account)
            .cloned()
            .collect();
        for key in group_keys {
            if let Some((_, mut group)) = self.groups.remove_entry(&key) {
                let _ = group.delete(self.identities.provider().storage());
            }
        }
        self.conversations
            .retain(|(account_name, _), _| account_name != account);
        self.pending_remote_commits
            .retain(|(account_name, _), _| account_name != account);
        self.pending_external_commits
            .retain(|(account_name, _)| account_name != account);
        self.processed_stanzas
            .retain(|(account_name, _, _)| account_name != account);
    }

    pub fn generate_key_package(&self, account: &str, last_resort: bool) -> Result<KeyPackageData> {
        let identity = self.identity(account)?;
        let signer = self.identities.signature_key(account)?;
        let certificate = decode_certificate(&identity.certificate)?;
        let credential = credential_with_key(account, &signer);
        let extensions = leaf_extensions(&certificate)?;
        let capabilities = capabilities();
        let bundle = KeyPackage::builder()
            .key_package_lifetime(Lifetime::new(KEY_PACKAGE_LIFETIME_SECONDS))
            .leaf_node_capabilities(capabilities)
            .leaf_node_extensions(extensions)
            .build(
                MLS_CIPHERSUITE,
                self.identities.provider(),
                &signer,
                credential,
            )
            .context("build OpenMLS KeyPackage")?;
        let key_package = bundle.key_package();
        validate_leaf(key_package.leaf_node(), self.identities.provider(), account)?;
        let message = MlsMessageOut::from(key_package.clone()).to_bytes()?;
        let hash_ref = key_package.hash_ref(self.identities.provider().crypto())?;
        Ok(KeyPackageData {
            message: BASE64.encode(message),
            hash_ref: BASE64.encode(hash_ref.as_slice()),
            last_resort,
        })
    }

    pub fn parse_key_package(
        &self,
        encoded: &str,
        expected_account: Option<&str>,
    ) -> Result<KeyPackage> {
        let bytes = decode(encoded)?;
        let message = MlsMessageIn::tls_deserialize(&mut bytes.as_slice())?;
        let body = message.extract();
        let MlsMessageBodyIn::KeyPackage(key_package) = body else {
            bail!("MLS element is not a KeyPackage");
        };
        let key_package =
            key_package.validate(self.identities.provider().crypto(), ProtocolVersion::Mls10)?;
        if key_package.ciphersuite() != MLS_CIPHERSUITE {
            bail!("only MLS ciphersuite 0x0001 is accepted");
        }
        validate_leaf(
            key_package.leaf_node(),
            self.identities.provider(),
            expected_account.unwrap_or(""),
        )?;
        Ok(key_package)
    }

    pub fn create_group(
        &mut self,
        account: &str,
        conversation_jid: &str,
        group_id: &[u8],
        extension_bytes: &[u8],
        direct_peer: Option<&str>,
    ) -> Result<GroupData> {
        if group_id.len() < 16 {
            bail!("MLS group ID must contain at least 16 random bytes");
        }
        let identity = self.identity(account)?;
        let signer = self.identities.signature_key(account)?;
        let certificate = decode_certificate(&identity.certificate)?;
        let extensions = parse_group_extensions(extension_bytes)?;
        let conversation = conversation_from_extensions(&extensions)?;
        validate_conversation(&conversation, conversation_jid, account, direct_peer)?;
        validate_group_extensions(&extensions, conversation_jid, account, direct_peer)?;
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(MLS_CIPHERSUITE)
            .capabilities(capabilities())
            .with_group_context_extensions(extensions)
            .with_leaf_node_extensions(leaf_extensions(&certificate)?)?
            .use_ratchet_tree_extension(true)
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .padding_size(256)
            .max_past_epochs(if direct_peer.is_some() { 5 } else { 0 })
            .build();
        let group = MlsGroup::new_with_group_id(
            self.identities.provider(),
            &signer,
            &config,
            GroupId::from_slice(group_id),
            credential_with_key(account, &signer),
        )?;
        let data = self.group_data(&group, account)?;
        let key = group_key(group.group_id());
        self.identities.save_conversation(
            account,
            conversation_jid,
            group.group_id().as_slice(),
            direct_peer,
        )?;
        self.identities
            .set_pending_external(account, conversation_jid, false)?;
        self.pending_external_commits
            .remove(&conversation_key(account, conversation_jid));
        self.conversations
            .insert(conversation_key(account, conversation_jid), key.clone());
        self.groups.insert((account.to_owned(), key), group);
        Ok(data)
    }

    pub fn join_welcome(
        &mut self,
        account: &str,
        conversation_jid: &str,
        welcome: &str,
        tree: Option<&str>,
        direct_peer: Option<&str>,
    ) -> Result<GroupData> {
        let message = parse_message(welcome)?;
        let MlsMessageBodyIn::Welcome(welcome) = message.extract() else {
            bail!("MLS element is not a Welcome");
        };
        let tree = tree
            .map(|value| -> Result<RatchetTreeIn> {
                let bytes = decode(value)?;
                Ok(RatchetTreeIn::tls_deserialize(&mut bytes.as_slice())?)
            })
            .transpose()?;
        let config = join_config(direct_peer.is_some());
        let staged =
            StagedWelcome::new_from_welcome(self.identities.provider(), &config, welcome, tree)?;
        validate_group_extensions(
            staged.group_context().extensions(),
            conversation_jid,
            account,
            direct_peer,
        )?;
        let conversation = conversation_from_extensions(staged.group_context().extensions())?;
        validate_conversation(&conversation, conversation_jid, account, direct_peer)?;
        let group = staged.into_group(self.identities.provider())?;
        validate_members(&group, self.identities.provider(), account)?;
        let data = self.group_data(&group, account)?;
        let key = group_key(group.group_id());
        self.identities.save_conversation(
            account,
            conversation_jid,
            group.group_id().as_slice(),
            direct_peer,
        )?;
        self.identities
            .set_pending_external(account, conversation_jid, false)?;
        self.pending_external_commits
            .remove(&conversation_key(account, conversation_jid));
        self.conversations
            .insert(conversation_key(account, conversation_jid), key.clone());
        self.groups.insert((account.to_owned(), key), group);
        Ok(data)
    }

    pub fn external_commit(
        &mut self,
        account: &str,
        conversation_jid: &str,
        group_info: &str,
        tree: Option<&str>,
        direct_peer: Option<&str>,
    ) -> Result<(GroupData, CommitData)> {
        let identity = self.identity(account)?;
        let signer = self.identities.signature_key(account)?;
        let certificate = decode_certificate(&identity.certificate)?;
        let message = parse_message(group_info)?;
        let MlsMessageBodyIn::GroupInfo(verifiable_group_info) = message.extract() else {
            bail!("MLS element is not GroupInfo");
        };
        if verifiable_group_info.group_id().as_slice().len() < 16 {
            bail!("MLS group ID must contain at least 16 random bytes");
        }
        let tree = tree
            .map(|value| -> Result<RatchetTreeIn> {
                let bytes = decode(value)?;
                Ok(RatchetTreeIn::tls_deserialize(&mut bytes.as_slice())?)
            })
            .transpose()?;
        let mut builder = MlsGroup::external_commit_builder();
        if let Some(tree) = tree {
            builder = builder.with_ratchet_tree(tree);
        }
        let config = join_config(direct_peer.is_some());
        let builder = builder
            .with_config(config)
            .build_group(
                self.identities.provider(),
                verifiable_group_info,
                credential_with_key(account, &signer),
            )?
            .leaf_node_parameters(
                LeafNodeParameters::builder()
                    .with_extensions(leaf_extensions(&certificate)?)
                    .with_capabilities(capabilities())
                    .build(),
            );
        let bundle = builder
            .load_psks(self.identities.provider().storage())?
            .use_ratchet_tree_extension(false)
            .build(
                self.identities.provider().rand(),
                self.identities.provider().crypto(),
                &signer,
                |_| true,
            )?
            .finalize(self.identities.provider())?;
        let (group, commit_bundle) = bundle;
        validate_group_extensions(group.extensions(), conversation_jid, account, direct_peer)?;
        let conversation = conversation_from_extensions(group.extensions())?;
        validate_conversation(&conversation, conversation_jid, account, direct_peer)?;
        let epoch = group.epoch().as_u64();
        validate_members(&group, self.identities.provider(), account)?;
        let (commit, welcome, group_info) = commit_bundle.into_contents();
        let commit_data = make_commit_data(commit, welcome, group_info, epoch)?;
        let data = self.group_data(&group, account)?;
        let key = group_key(group.group_id());
        self.identities.save_conversation(
            account,
            conversation_jid,
            group.group_id().as_slice(),
            direct_peer,
        )?;
        self.identities
            .set_pending_external(account, conversation_jid, true)?;
        self.pending_external_commits
            .insert(conversation_key(account, conversation_jid));
        self.conversations
            .insert(conversation_key(account, conversation_jid), key.clone());
        self.groups.insert((account.to_owned(), key), group);
        Ok((data, commit_data))
    }

    pub fn commit_pending(&mut self, account: &str, conversation_jid: &str) -> Result<CommitData> {
        let provider = self.identities.provider();
        let signer = self.identities.signature_key(account)?;
        let group = group_mut(
            &mut self.groups,
            &self.conversations,
            account,
            conversation_jid,
        )?;
        if !group.has_pending_proposals() {
            bail!("there are no pending proposals to commit");
        }
        if group.pending_commit().is_some() {
            bail!("a commit is already waiting for committed");
        }
        let bundle = group
            .commit_builder()
            .consume_proposal_store(true)
            .load_psks(provider.storage())?
            .use_ratchet_tree_extension(false)
            .build(provider.rand(), provider.crypto(), &signer, |_| true)?
            .stage_commit(provider)?;
        let epoch = group
            .pending_commit()
            .ok_or_else(|| anyhow!("OpenMLS did not stage the commit"))?
            .epoch()
            .as_u64();
        let (commit, welcome, group_info) = bundle.into_contents();
        make_commit_data(commit, welcome, group_info, epoch)
    }

    pub fn commit_with_adds(
        &mut self,
        account: &str,
        conversation_jid: &str,
        encoded_key_packages: &[String],
    ) -> Result<CommitData> {
        let key_packages = encoded_key_packages
            .iter()
            .map(|encoded| self.parse_key_package(encoded, None))
            .collect::<Result<Vec<_>>>()?;
        let provider = self.identities.provider();
        let signer = self.identities.signature_key(account)?;
        let group = group_mut(
            &mut self.groups,
            &self.conversations,
            account,
            conversation_jid,
        )?;
        if group.pending_commit().is_some() {
            bail!("a commit is already waiting for committed");
        }
        let bundle = group
            .commit_builder()
            .propose_adds(key_packages)
            .load_psks(provider.storage())?
            .use_ratchet_tree_extension(false)
            .build(provider.rand(), provider.crypto(), &signer, |_| true)?
            .stage_commit(provider)?;
        let epoch = group
            .pending_commit()
            .ok_or_else(|| anyhow!("OpenMLS did not stage the commit"))?
            .epoch()
            .as_u64();
        let (commit, welcome, group_info) = bundle.into_contents();
        make_commit_data(commit, welcome, group_info, epoch)
    }

    pub fn abort_pending_commit(&mut self, account: &str, conversation_jid: &str) -> Result<()> {
        let provider = self.identities.provider();
        let key = conversation_key(account, conversation_jid);
        if self.pending_external_commits.contains(&key) {
            let group_key = self
                .conversations
                .remove(&key)
                .ok_or_else(|| anyhow!("external conversation is missing"))?;
            let mut group = self
                .groups
                .remove(&(account.to_owned(), group_key))
                .ok_or_else(|| anyhow!("external group state is missing"))?;
            group.delete(provider.storage())?;
            self.identities
                .delete_conversation(account, conversation_jid)?;
            self.pending_external_commits.remove(&key);
            self.pending_remote_commits.remove(&key);
            return Ok(());
        }
        let group = group_mut(
            &mut self.groups,
            &self.conversations,
            account,
            conversation_jid,
        )?;
        if group.pending_commit().is_none() {
            bail!("there is no own pending commit");
        }
        group.clear_pending_commit(provider.storage())?;
        Ok(())
    }

    pub fn confirm_commit(
        &mut self,
        account: &str,
        conversation_jid: &str,
        expected_epoch: u64,
    ) -> Result<GroupData> {
        let key = conversation_key(account, conversation_jid);
        let provider = self.identities.provider();
        if self.pending_external_commits.contains(&key) {
            let group = self.group(account, conversation_jid)?;
            if group.epoch().as_u64() != expected_epoch {
                bail!(
                    "committed epoch {expected_epoch} does not match external epoch {}",
                    group.epoch().as_u64()
                );
            }
            validate_members(group, provider, account)?;
            let data = self.group_data_with_tree(group, account, false)?;
            self.pending_external_commits.remove(&key);
            self.identities
                .set_pending_external(account, conversation_jid, false)?;
            return Ok(data);
        }
        let own_epoch = self
            .group(account, conversation_jid)?
            .pending_commit()
            .map(|pending| pending.epoch().as_u64());
        if let Some(epoch) = own_epoch {
            if epoch != expected_epoch {
                bail!("committed epoch {expected_epoch} does not match pending epoch {epoch}");
            }
            let group = group_mut(
                &mut self.groups,
                &self.conversations,
                account,
                conversation_jid,
            )?;
            group.merge_pending_commit(provider)?;
        } else {
            let pending_epoch = self
                .pending_remote_commits
                .get(&key)
                .ok_or_else(|| anyhow!("there is no pending commit for this conversation"))?
                .epoch()
                .as_u64();
            if pending_epoch != expected_epoch {
                bail!(
                    "committed epoch {expected_epoch} does not match pending epoch {pending_epoch}"
                );
            }
            let staged = self
                .pending_remote_commits
                .remove(&key)
                .ok_or_else(|| anyhow!("pending commit disappeared"))?;
            let group = group_mut(
                &mut self.groups,
                &self.conversations,
                account,
                conversation_jid,
            )?;
            group.merge_staged_commit(provider, staged)?;
        }
        let group = group_mut(
            &mut self.groups,
            &self.conversations,
            account,
            conversation_jid,
        )?;
        cleanup_past_epochs(group, provider)?;
        let group = self.group(account, conversation_jid)?;
        validate_members(group, provider, account)?;
        self.group_data_with_tree(group, account, false)
    }

    pub fn process_application(
        &mut self,
        account: &str,
        conversation_jid: &str,
        encoded: &str,
        stanza_id: &str,
    ) -> Result<ProcessedData> {
        if stanza_id.is_empty() {
            bail!("stanza ID is required");
        }
        let result = self.process_message_inner(account, conversation_jid, encoded, stanza_id)?;
        if result.kind != "application" || result.sender_device.is_empty() {
            bail!("MLS element is not an application message from a member device");
        }
        let key = (
            account.to_owned(),
            result.sender_device.clone(),
            stanza_id.to_owned(),
        );
        if self.processed_stanzas.contains(&key)
            || self
                .identities
                .has_processed_stanza(account, &result.sender_device, stanza_id)?
        {
            bail!("duplicate stanza ID from this device");
        }
        self.identities
            .record_processed_stanza(account, &result.sender_device, stanza_id)?;
        self.processed_stanzas.insert(key);
        Ok(result)
    }

    pub fn process_message(
        &mut self,
        account: &str,
        conversation_jid: &str,
        encoded: &str,
        stanza_id: &str,
        sender_device: &str,
    ) -> Result<ProcessedData> {
        if stanza_id.is_empty() || sender_device.is_empty() {
            bail!("stanza ID and sender device are required");
        }
        let dedup_key = (
            account.to_owned(),
            sender_device.to_owned(),
            stanza_id.to_owned(),
        );
        if self.processed_stanzas.contains(&dedup_key)
            || self
                .identities
                .has_processed_stanza(account, sender_device, stanza_id)?
        {
            bail!("duplicate stanza ID from this device");
        }
        let result = self.process_message_inner(account, conversation_jid, encoded, stanza_id);
        if result.is_ok() {
            self.identities
                .record_processed_stanza(account, sender_device, stanza_id)?;
            self.processed_stanzas.insert(dedup_key);
        }
        result
    }

    fn process_message_inner(
        &mut self,
        account: &str,
        conversation_jid: &str,
        encoded: &str,
        stanza_id: &str,
    ) -> Result<ProcessedData> {
        if self
            .pending_external_commits
            .contains(&conversation_key(account, conversation_jid))
        {
            bail!("external commit is waiting for committed");
        }
        let message = parse_message(encoded)?;
        let wire_format = message.wire_format();
        let protocol_message = message.try_into_protocol_message()?;
        let provider = self.identities.provider();
        let (content, authenticated_data, epoch, sender_account, sender_device) = {
            let group = group_mut(
                &mut self.groups,
                &self.conversations,
                account,
                conversation_jid,
            )?;
            cleanup_past_epochs(group, provider)?;
            let processed = group.process_message(provider, protocol_message)?;
            let epoch = group.epoch().as_u64();
            let authenticated_data = processed.aad().to_vec();
            let sender_account =
                String::from_utf8(processed.credential().serialized_content().to_vec())?;
            let sender_device = match processed.sender() {
                Sender::Member(index) => group
                    .public_group()
                    .leaf(*index)
                    .ok_or_else(|| anyhow!("sender leaf is missing"))
                    .and_then(leaf_certificate)
                    .map(|certificate| hex::encode(certificate.tbs.device_id))?,
                _ => String::new(),
            };
            (
                processed.into_content(),
                authenticated_data,
                epoch,
                sender_account,
                sender_device,
            )
        };
        let data = |kind: &str, plaintext: Option<String>, epoch: u64| ProcessedData {
            kind: kind.to_owned(),
            plaintext,
            epoch,
            commit: None,
            sender_account: sender_account.clone(),
            sender_device: sender_device.clone(),
        };
        match content {
            ProcessedMessageContent::ApplicationMessage(application) => {
                if wire_format != WireFormat::PrivateMessage {
                    bail!("application messages must be PrivateMessage");
                }
                let binding = StanzaBinding::tls_deserialize(&mut authenticated_data.as_slice())?;
                if binding.version != 1 || binding.stanza_id.as_slice() != stanza_id.as_bytes() {
                    bail!("StanzaBinding does not match the stanza ID");
                }
                Ok(data(
                    "application",
                    Some(BASE64.encode(application.into_bytes())),
                    epoch,
                ))
            }
            ProcessedMessageContent::ProposalMessage(proposal) => {
                if wire_format != WireFormat::PublicMessage {
                    bail!("handshake messages must be PublicMessage");
                }
                let group = group_mut(
                    &mut self.groups,
                    &self.conversations,
                    account,
                    conversation_jid,
                )?;
                group.store_pending_proposal(provider.storage(), *proposal)?;
                Ok(data("proposal", None, epoch))
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(proposal) => {
                if wire_format != WireFormat::PublicMessage {
                    bail!("handshake messages must be PublicMessage");
                }
                let group = group_mut(
                    &mut self.groups,
                    &self.conversations,
                    account,
                    conversation_jid,
                )?;
                group.store_pending_proposal(provider.storage(), *proposal)?;
                Ok(data("proposal", None, epoch))
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                if wire_format != WireFormat::PublicMessage {
                    bail!("handshake messages must be PublicMessage");
                }
                validate_staged_commit(&staged, provider, account)?;
                let epoch = staged.epoch().as_u64();
                let key = conversation_key(account, conversation_jid);
                if self.pending_remote_commits.contains_key(&key) {
                    bail!("a remote commit is already waiting for committed");
                }
                self.pending_remote_commits.insert(key, *staged);
                Ok(data("commit-pending", None, epoch))
            }
            ProcessedMessageContent::OwnPendingCommit => {
                let group = self.group(account, conversation_jid)?;
                let epoch = group
                    .pending_commit()
                    .ok_or_else(|| anyhow!("own commit is not pending"))?
                    .epoch()
                    .as_u64();
                Ok(data("own-commit-pending", None, epoch))
            }
            ProcessedMessageContent::OwnPrivateMessage => {
                bail!("own MLS messages cannot be decrypted; use the saved plaintext for this stanza ID");
            }
        }
    }

    pub fn encrypt_application(
        &mut self,
        account: &str,
        conversation_jid: &str,
        envelope_xml: &str,
        stanza_id: &str,
    ) -> Result<String> {
        if stanza_id.is_empty() {
            bail!("stanza ID is required");
        }
        if self
            .pending_external_commits
            .contains(&conversation_key(account, conversation_jid))
        {
            bail!("external commit is waiting for committed");
        }
        let binding = StanzaBinding {
            version: 1,
            stanza_id: stanza_id.as_bytes().to_vec().into(),
        };
        let provider = self.identities.provider();
        let signer = self.identities.signature_key(account)?;
        let group = group_mut(
            &mut self.groups,
            &self.conversations,
            account,
            conversation_jid,
        )?;
        cleanup_past_epochs(group, provider)?;
        if group.has_pending_proposals() {
            bail!("commit pending proposals and wait for committed before sending");
        }
        if group.pending_commit().is_some() {
            bail!("wait for committed before sending");
        }
        group.set_aad(binding.tls_serialize_detached()?);
        let message = group.create_message(provider, &signer, envelope_xml.as_bytes())?;
        if !matches!(message.body(), MlsMessageBodyOut::PrivateMessage(_)) {
            bail!("OpenMLS did not produce a PrivateMessage");
        }
        Ok(BASE64.encode(message.to_bytes()?))
    }

    pub fn create_mail_group(
        &mut self,
        account: &str,
        conversation_jid: &str,
        group_id: &[u8],
    ) -> Result<GroupData> {
        if group_id.len() < 16 {
            bail!("MLS group ID must contain at least 16 random bytes");
        }
        let identity = self.identity(account)?;
        let signer = self.identities.signature_key(account)?;
        let certificate = decode_certificate(&identity.certificate)?;
        let ds_key = SignatureKeyPair::new(SignatureScheme::ED25519)?;
        let ds_credential = BasicCredential::new(conversation_jid.as_bytes().to_vec()).into();
        let conversation = XmppConversation::group(conversation_jid.to_owned());
        let extensions = Extensions::<GroupContext>::from_vec(vec![
            Extension::ExternalSenders(vec![ExternalSender::new(
                ds_key.to_public_vec().into(),
                ds_credential,
            )]),
            Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                &[
                    ExtensionType::Unknown(DEVICE_CERTIFICATE_EXTENSION),
                    ExtensionType::Unknown(XMPP_CONVERSATION_EXTENSION),
                ],
                &[],
                &[CredentialType::Basic],
            )),
            Extension::Unknown(
                XMPP_CONVERSATION_EXTENSION,
                UnknownExtension(conversation.tls_serialize_detached()?),
            ),
        ])?;
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(MLS_CIPHERSUITE)
            .capabilities(capabilities())
            .with_group_context_extensions(extensions)
            .with_leaf_node_extensions(leaf_extensions(&certificate)?)?
            .use_ratchet_tree_extension(true)
            .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
            .padding_size(256)
            .max_past_epochs(0)
            .build();
        let group = MlsGroup::new_with_group_id(
            self.identities.provider(),
            &signer,
            &config,
            GroupId::from_slice(group_id),
            credential_with_key(account, &signer),
        )?;
        let data = self.group_data(&group, account)?;
        let key = group_key(group.group_id());
        self.identities.save_conversation(
            account,
            conversation_jid,
            group.group_id().as_slice(),
            None,
        )?;
        self.conversations
            .insert(conversation_key(account, conversation_jid), key.clone());
        self.groups.insert((account.to_owned(), key), group);
        Ok(data)
    }

    pub fn export_topic_key(
        &self,
        account: &str,
        conversation_jid: &str,
    ) -> Result<String> {
        let group = self.group(account, conversation_jid)?;
        let exporter = group
            .export_secret(
                self.identities.provider().crypto(),
                "XMPP Mail Topic Key v1",
                &[],
                32,
            )
            .map_err(|e| anyhow!("MLS exporter failed: {e}"))?;
        Ok(BASE64.encode(exporter))
    }

    pub fn export_pending_topic_key(
        &self,
        account: &str,
        conversation_jid: &str,
    ) -> Result<String> {
        let group = self.group(account, conversation_jid)?;
        let pending = group
            .pending_commit()
            .ok_or_else(|| anyhow!("there is no pending commit"))?;
        let exporter = pending
            .export_secret(
                self.identities.provider().crypto(),
                "XMPP Mail Topic Key v1",
                &[],
                32,
            )
            .map_err(|e| anyhow!("MLS pending exporter failed: {e}"))?;
        Ok(BASE64.encode(exporter.as_slice()))
    }

    pub fn store_proposal(
        &mut self,
        account: &str,
        conversation_jid: &str,
        proposal_b64: &str,
    ) -> Result<()> {
        let message = parse_message(proposal_b64)?;
        let protocol_message = message.try_into_protocol_message()?;
        let provider = self.identities.provider();
        let group = group_mut(
            &mut self.groups,
            &self.conversations,
            account,
            conversation_jid,
        )?;
        let processed = group.process_message(provider, protocol_message)?;
        match processed.into_content() {
            ProcessedMessageContent::ProposalMessage(proposal) => {
                group.store_pending_proposal(provider.storage(), *proposal)?;
                Ok(())
            }
            ProcessedMessageContent::ExternalJoinProposalMessage(proposal) => {
                group.store_pending_proposal(provider.storage(), *proposal)?;
                Ok(())
            }
            _ => bail!("MLS element is not a proposal"),
        }
    }

    pub fn mail_create_group_info(
        &self,
        account: &str,
        conversation_jid: &str,
    ) -> Result<String> {
        let group = self.group(account, conversation_jid)?;
        let signer = self.identities.signature_key(account)?;
        let group_info = group.export_group_info(
            self.identities.provider().crypto(),
            &signer,
            true,
        )?;
        Ok(BASE64.encode(group_info.to_bytes()?))
    }

    pub fn create_mail_certificate(
        &self,
        account: &str,
        mail_signature_key: &[u8; 32],
        not_before: u64,
    ) -> Result<String> {
        let identity = self.identity(account)?;
        let identity_signer = self.identities.identity_key(account)?;
        let device_id = hex::decode(&identity.device_id)
            .map_err(|_| anyhow!("invalid device_id hex"))?;
        let device_id: [u8; 16] = device_id
            .try_into()
            .map_err(|_| anyhow!("device_id must be 16 bytes"))?;
        let identity_public: [u8; 32] = identity_signer
            .to_public_vec()
            .try_into()
            .map_err(|_| anyhow!("identity key must be 32 bytes"))?;
        let tbs = crate::protocol::MailCertificateTbs {
            version: 1,
            account: account.as_bytes().to_vec().into(),
            device_id,
            mail_signature_key: *mail_signature_key,
            identity_key: identity_public,
            not_before,
        };
        let cert = crate::identity::issue_mail_certificate(
            &tbs,
            &identity_signer,
            self.identities.provider().crypto(),
        )?;
        Ok(BASE64.encode(cert.tls_serialize_detached()?))
    }

    pub fn identity_public_key(&self, account: &str) -> Result<String> {
        let signer = self.identities.identity_key(account)?;
        Ok(BASE64.encode(signer.to_public_vec()))
    }

    pub fn export_secret(
        &self,
        account: &str,
        conversation_jid: &str,
        label: &str,
        context: &[u8],
        length: usize,
    ) -> Result<String> {
        let group = self.group(account, conversation_jid)?;
        let secret = group
            .export_secret(
                self.identities.provider().crypto(),
                label,
                context,
                length,
            )
            .map_err(|e| anyhow!("MLS exporter failed: {e}"))?;
        Ok(BASE64.encode(secret))
    }

    pub fn pending_tree(&self, account: &str, conversation_jid: &str) -> Result<Option<String>> {
        let group = self.group(account, conversation_jid)?;
        let pending = group
            .pending_commit()
            .ok_or_else(|| anyhow!("there is no pending commit"))?;
        let tree = pending.export_ratchet_tree(
            self.identities.provider().crypto(),
            group.public_group().export_ratchet_tree(),
        )?;
        tree.map(|value| Ok(BASE64.encode(value.tls_serialize_detached()?)))
            .transpose()
    }

    pub fn group_state(&self, conversation_jid: &str, account: &str) -> Result<GroupData> {
        if self
            .pending_external_commits
            .contains(&conversation_key(account, conversation_jid))
        {
            bail!("external commit is waiting for committed");
        }
        let group = self.group(account, conversation_jid)?;
        self.group_data(group, account)
    }

    pub fn has_pending_proposals(&self, account: &str, conversation_jid: &str) -> Result<bool> {
        Ok(self
            .group(account, conversation_jid)?
            .has_pending_proposals())
    }

    fn group(&self, account: &str, conversation_jid: &str) -> Result<&MlsGroup> {
        let conversation = conversation_key(account, conversation_jid);
        let key = self
            .conversations
            .get(&conversation)
            .ok_or_else(|| anyhow!("no MLS group for {conversation_jid}"))?;
        self.groups
            .get(&(account.to_owned(), key.clone()))
            .ok_or_else(|| anyhow!("MLS group state is missing"))
    }

    fn group_data(&self, group: &MlsGroup, account: &str) -> Result<GroupData> {
        self.group_data_with_tree(group, account, true)
    }

    fn group_data_with_tree(
        &self,
        group: &MlsGroup,
        account: &str,
        with_tree: bool,
    ) -> Result<GroupData> {
        let signer = self.identities.signature_key(account)?;
        let group_info =
            group.export_group_info(self.identities.provider().crypto(), &signer, with_tree)?;
        let members = group
            .members()
            .map(|member| member_data(group, &member))
            .collect::<Result<Vec<_>>>()?;
        Ok(GroupData {
            group_id: BASE64.encode(group.group_id().as_slice()),
            epoch: group.epoch().as_u64(),
            group_info: BASE64.encode(group_info.to_bytes()?),
            members,
        })
    }
}

fn group_mut<'a>(
    groups: &'a mut HashMap<(String, String), MlsGroup>,
    conversations: &HashMap<(String, String), String>,
    account: &str,
    conversation_jid: &str,
) -> Result<&'a mut MlsGroup> {
    let conversation = conversation_key(account, conversation_jid);
    let key = conversations
        .get(&conversation)
        .ok_or_else(|| anyhow!("no MLS group for {conversation_jid}"))?;
    groups
        .get_mut(&(account.to_owned(), key.clone()))
        .ok_or_else(|| anyhow!("MLS group state is missing"))
}

fn conversation_key(account: &str, conversation_jid: &str) -> (String, String) {
    (
        account.trim().to_lowercase(),
        conversation_jid.trim().to_owned(),
    )
}

fn member_data(group: &MlsGroup, member: &Member) -> Result<MemberData> {
    let leaf = group
        .public_group()
        .leaf(member.index)
        .ok_or_else(|| anyhow!("member leaf is missing"))?;
    let certificate = leaf_certificate(leaf)?;
    let account = String::from_utf8(member.credential.serialized_content().to_vec())?;
    if certificate.tbs.account.as_slice() != account.as_bytes() {
        bail!("member certificate account mismatch");
    }
    Ok(MemberData {
        account,
        device_id: hex::encode(certificate.tbs.device_id),
        identity_key: BASE64.encode(certificate.tbs.identity_key),
        leaf_index: member.index.u32(),
    })
}

fn make_commit_data(
    commit: MlsMessageOut,
    welcome: Option<Welcome>,
    group_info: Option<GroupInfo>,
    epoch: u64,
) -> Result<CommitData> {
    Ok(CommitData {
        commit: BASE64.encode(commit.to_bytes()?),
        welcome: welcome
            .map(|value| MlsMessageOut::from_welcome(value, ProtocolVersion::Mls10).to_bytes())
            .transpose()?
            .map(|value| BASE64.encode(value)),
        group_info: group_info
            .map(|value| MlsMessageOut::from(value).to_bytes())
            .transpose()?
            .map(|value| BASE64.encode(value)),
        epoch,
    })
}

fn capabilities() -> Capabilities {
    Capabilities::builder()
        .ciphersuites(vec![MLS_CIPHERSUITE])
        .extensions(vec![
            ExtensionType::Unknown(DEVICE_CERTIFICATE_EXTENSION),
            ExtensionType::Unknown(XMPP_CONVERSATION_EXTENSION),
        ])
        .credentials(vec![CredentialType::Basic])
        .build()
}

fn credential_with_key(account: &str, signer: &SignatureKeyPair) -> CredentialWithKey {
    CredentialWithKey {
        credential: BasicCredential::new(account.as_bytes().to_vec()).into(),
        signature_key: signer.to_public_vec().into(),
    }
}

fn leaf_extensions(certificate: &DeviceCertificate) -> Result<Extensions<LeafNode>> {
    Ok(Extensions::single(Extension::Unknown(
        DEVICE_CERTIFICATE_EXTENSION,
        UnknownExtension(certificate.tls_serialize_detached()?),
    ))?)
}

fn validate_leaf(
    leaf: &LeafNode,
    provider: &crate::MlsProvider,
    expected_account: &str,
) -> Result<()> {
    if !expected_account.is_empty() {
        let credential = leaf.credential().serialized_content();
        if credential != expected_account.as_bytes() {
            bail!("leaf credential account mismatch");
        }
    }
    let credential = leaf.credential().serialized_content();
    let account = std::str::from_utf8(credential)?;
    let certificate = leaf_certificate(leaf)?;
    verify_certificate(&certificate, provider.crypto(), now_seconds())?;
    if certificate.tbs.account.as_slice() != account.as_bytes()
        || certificate.tbs.signature_key.as_slice() != leaf.signature_key().as_slice()
        || certificate.tbs.signature_scheme != MLS_CIPHERSUITE.signature_algorithm()
    {
        bail!("device certificate does not match leaf");
    }
    let capabilities = leaf.capabilities();
    if !capabilities
        .extensions()
        .contains(&ExtensionType::Unknown(DEVICE_CERTIFICATE_EXTENSION))
        || !capabilities
            .extensions()
            .contains(&ExtensionType::Unknown(XMPP_CONVERSATION_EXTENSION))
        || !capabilities.credentials().contains(&CredentialType::Basic)
    {
        bail!("leaf capabilities do not satisfy the XMPP MLS profile");
    }
    Ok(())
}

fn validate_members(group: &MlsGroup, provider: &crate::MlsProvider, _account: &str) -> Result<()> {
    let mut identities: HashMap<String, Vec<u8>> = HashMap::new();
    let mut devices = HashSet::new();
    for member in group.members() {
        let leaf = group
            .public_group()
            .leaf(member.index)
            .ok_or_else(|| anyhow!("member leaf is missing"))?;
        validate_leaf(leaf, provider, "")?;
        let credential = member.credential.serialized_content();
        let account = String::from_utf8(credential.to_vec())?;
        let certificate = leaf_certificate(leaf)?;
        if let Some(identity) = identities.get(&account) {
            if identity != &certificate.tbs.identity_key {
                bail!("account has multiple identity keys in one MLS tree");
            }
        } else {
            identities.insert(account.clone(), certificate.tbs.identity_key.to_vec());
        }
        if !devices.insert((account, certificate.tbs.device_id)) {
            bail!("duplicate account device ID in MLS tree");
        }
    }
    Ok(())
}

fn validate_staged_commit(
    staged: &StagedCommit,
    provider: &crate::MlsProvider,
    _account: &str,
) -> Result<()> {
    for proposal in staged.add_proposals() {
        validate_leaf(
            proposal.add_proposal().key_package().leaf_node(),
            provider,
            "",
        )?;
    }
    Ok(())
}

fn leaf_certificate(leaf: &LeafNode) -> Result<DeviceCertificate> {
    for extension in leaf.extensions().iter() {
        if let Extension::Unknown(kind, UnknownExtension(bytes)) = extension {
            if *kind == DEVICE_CERTIFICATE_EXTENSION {
                return Ok(DeviceCertificate::tls_deserialize(&mut bytes.as_slice())?);
            }
        }
    }
    bail!("leaf has no xmpp_device_certificate extension")
}

fn parse_group_extensions(bytes: &[u8]) -> Result<Extensions<GroupContext>> {
    Ok(Extensions::<GroupContext>::tls_deserialize(
        &mut &bytes[..],
    )?)
}

fn conversation_from_extensions(extensions: &Extensions<GroupContext>) -> Result<XmppConversation> {
    for extension in extensions.iter() {
        if let Extension::Unknown(kind, UnknownExtension(bytes)) = extension {
            if *kind == XMPP_CONVERSATION_EXTENSION {
                return Ok(XmppConversation::tls_deserialize(&mut bytes.as_slice())?);
            }
        }
    }
    bail!("GroupContext has no xmpp_conversation extension")
}

#[derive(tls_codec::TlsDeserialize, tls_codec::TlsSize)]
struct ExternalSenderWire {
    signature_key: SignaturePublicKey,
    credential: Credential,
}

fn validate_group_extensions(
    extensions: &Extensions<GroupContext>,
    conversation_jid: &str,
    account: &str,
    direct_peer: Option<&str>,
) -> Result<()> {
    let senders = extensions
        .external_senders()
        .ok_or_else(|| anyhow!("GroupContext has no external_senders extension"))?;
    if senders.len() != 1 {
        bail!("GroupContext must contain exactly one external sender");
    }
    let expected_ds = ds_jid(conversation_jid, account, direct_peer)?;
    let encoded = senders[0].tls_serialize_detached()?;
    let sender = ExternalSenderWire::tls_deserialize(&mut encoded.as_slice())?;
    if sender.credential.credential_type() != CredentialType::Basic
        || sender.credential.serialized_content() != expected_ds.as_bytes()
    {
        bail!("external sender credential is not the conversation DS");
    }
    if sender.signature_key.as_slice().is_empty() {
        bail!("external sender signature key is empty");
    }
    let required = extensions
        .required_capabilities()
        .ok_or_else(|| anyhow!("GroupContext has no required_capabilities extension"))?;
    for extension in [DEVICE_CERTIFICATE_EXTENSION, XMPP_CONVERSATION_EXTENSION] {
        if !required
            .extension_types()
            .contains(&ExtensionType::Unknown(extension))
        {
            bail!("required_capabilities is missing extension 0x{extension:04X}");
        }
    }
    if !required.credential_types().contains(&CredentialType::Basic) {
        bail!("required_capabilities is missing Basic credential");
    }
    Ok(())
}

fn ds_jid(conversation_jid: &str, account: &str, direct_peer: Option<&str>) -> Result<String> {
    if let Some(peer) = direct_peer {
        let account = account.trim().to_lowercase();
        let peer = peer.trim().to_lowercase();
        let account_hash = Sha256::digest(account.as_bytes());
        let peer_hash = Sha256::digest(peer.as_bytes());
        return Ok(if account_hash < peer_hash {
            account
        } else {
            peer
        });
    }
    if conversation_jid.trim().is_empty() {
        bail!("conversation JID is empty");
    }
    Ok(conversation_jid.trim().to_lowercase())
}

fn validate_conversation(
    conversation: &XmppConversation,
    conversation_jid: &str,
    account: &str,
    direct_peer: Option<&str>,
) -> Result<()> {
    if conversation.version != 1 {
        bail!("unsupported xmpp_conversation version");
    }
    let jids: Vec<&[u8]> = conversation.jids().collect();
    match (conversation.conversation_type, direct_peer) {
        (ConversationType::Direct, Some(peer)) => {
            let mut expected = vec![account.as_bytes(), peer.as_bytes()];
            expected.sort();
            expected.dedup();
            if jids != expected {
                bail!("xmpp_conversation direct addresses do not match");
            }
        }
        (ConversationType::Group, None) if jids == vec![conversation_jid.as_bytes()] => {}
        _ => bail!("xmpp_conversation type or addresses do not match"),
    }
    Ok(())
}

fn cleanup_past_epochs(group: &mut MlsGroup, provider: &crate::MlsProvider) -> Result<()> {
    group.delete_past_epoch_secrets(
        provider,
        PastEpochDeletion::older_than_duration(Duration::from_secs(7 * 24 * 60 * 60))
            .max_past_epochs(5),
    )?;
    Ok(())
}

fn join_config(direct: bool) -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_PLAINTEXT_WIRE_FORMAT_POLICY)
        .padding_size(256)
        .max_past_epochs(if direct { 5 } else { 0 })
        .build()
}

fn parse_message(encoded: &str) -> Result<MlsMessageIn> {
    let bytes = decode(encoded)?;
    Ok(MlsMessageIn::tls_deserialize(&mut bytes.as_slice())?)
}

fn decode_certificate(encoded: &str) -> Result<DeviceCertificate> {
    let bytes = decode(encoded)?;
    Ok(DeviceCertificate::tls_deserialize(&mut bytes.as_slice())?)
}

fn decode(encoded: &str) -> Result<Vec<u8>> {
    Ok(BASE64.decode(encoded)?)
}

fn group_key(group_id: &GroupId) -> String {
    BASE64.encode(group_id.as_slice())
}

fn now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::IdentityStore;
    use openmls::prelude::{
        Extension, Extensions, ExternalSender, GroupContext, RequiredCapabilitiesExtension,
        UnknownExtension,
    };
    use openmls_basic_credential::SignatureKeyPair;

    fn test_extensions(account: &str, peer: &str) -> Vec<u8> {
        let conversation = XmppConversation::direct(&[account.to_owned(), peer.to_owned()]);
        let ds = ds_jid(peer, account, Some(peer)).unwrap();
        test_extensions_for(conversation, ds)
    }

    fn test_group_extensions(group: &str) -> Vec<u8> {
        test_extensions_for(XmppConversation::group(group.to_owned()), group.to_owned())
    }

    fn test_extensions_for(conversation: XmppConversation, ds: String) -> Vec<u8> {
        let ds_key = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
        let ds_credential = BasicCredential::new(ds.into_bytes()).into();
        Extensions::<GroupContext>::from_vec(vec![
            Extension::ExternalSenders(vec![ExternalSender::new(
                ds_key.to_public_vec().into(),
                ds_credential,
            )]),
            Extension::RequiredCapabilities(RequiredCapabilitiesExtension::new(
                &[
                    ExtensionType::Unknown(DEVICE_CERTIFICATE_EXTENSION),
                    ExtensionType::Unknown(XMPP_CONVERSATION_EXTENSION),
                ],
                &[],
                &[CredentialType::Basic],
            )),
            Extension::Unknown(
                XMPP_CONVERSATION_EXTENSION,
                UnknownExtension(conversation.tls_serialize_detached().unwrap()),
            ),
        ])
        .unwrap()
        .tls_serialize_detached()
        .unwrap()
    }

    fn new_engine() -> MlsEngine {
        MlsEngine::new(IdentityStore::in_memory().unwrap()).unwrap()
    }

    #[test]
    fn two_devices_exchange_encrypted_application_message() {
        let mut alice = new_engine();
        let mut bob = new_engine();
        let now = now_seconds();
        alice.create_identity("alice@a.example", now).unwrap();
        bob.create_identity("bob@b.example", now).unwrap();
        let alice_kp = alice
            .generate_key_package("alice@a.example", false)
            .unwrap();
        let bob_kp = bob.generate_key_package("bob@b.example", false).unwrap();
        assert!(bob
            .parse_key_package(&alice_kp.message, Some("alice@a.example"))
            .is_ok());

        let created = alice
            .create_group(
                "alice@a.example",
                "bob@b.example",
                &[7u8; 16],
                &test_extensions("alice@a.example", "bob@b.example"),
                Some("bob@b.example"),
            )
            .unwrap();
        assert_eq!(created.epoch, 0);
        assert_eq!(created.members.len(), 1);
        assert_eq!(created.members[0].device_id.len(), 32);
        assert!(!created.members[0].identity_key.is_empty());

        let commit = alice
            .commit_with_adds(
                "alice@a.example",
                "bob@b.example",
                std::slice::from_ref(&bob_kp.message),
            )
            .unwrap();
        assert_eq!(commit.epoch, 1);
        assert!(alice
            .encrypt_application(
                "alice@a.example",
                "bob@b.example",
                "<envelope/>",
                "too-early",
            )
            .is_err());
        assert!(alice
            .confirm_commit("alice@a.example", "bob@b.example", 2)
            .is_err());
        let tree = alice
            .pending_tree("alice@a.example", "bob@b.example")
            .unwrap();
        alice
            .confirm_commit("alice@a.example", "bob@b.example", 1)
            .unwrap();

        let processed = bob.process_message(
            "bob@b.example",
            "alice@a.example",
            &commit.commit,
            "commit-1",
            "alice-device",
        );
        assert!(processed.is_err());
        let joined = bob
            .join_welcome(
                "bob@b.example",
                "alice@a.example",
                commit.welcome.as_deref().unwrap(),
                tree.as_deref(),
                Some("alice@a.example"),
            )
            .unwrap();
        assert_eq!(joined.epoch, 1);
        assert_eq!(joined.members.len(), 2);
        assert!(joined
            .members
            .iter()
            .all(|member| !member.device_id.is_empty()));

        let encrypted = alice
            .encrypt_application(
                "alice@a.example",
                "bob@b.example",
                "<envelope xmlns='urn:xmpp:sce:1'><content><body xmlns='jabber:client'>Hallo</body></content></envelope>",
                "message-1",
            )
            .unwrap();
        let decrypted = bob
            .process_application("bob@b.example", "alice@a.example", &encrypted, "message-1")
            .unwrap();
        assert_eq!(decrypted.kind, "application");
        assert_eq!(decrypted.sender_account, "alice@a.example");
        assert_eq!(decrypted.sender_device.len(), 32);
        let plaintext = BASE64.decode(decrypted.plaintext.unwrap()).unwrap();
        assert!(String::from_utf8(plaintext).unwrap().contains("Hallo"));
        assert!(bob
            .process_application("bob@b.example", "alice@a.example", &encrypted, "message-1",)
            .is_err());
        let wrong_binding = alice
            .encrypt_application(
                "alice@a.example",
                "bob@b.example",
                "<envelope xmlns='urn:xmpp:sce:1'><content><body xmlns='jabber:client'>Binding</body></content></envelope>",
                "message-2",
            )
            .unwrap();
        assert!(bob
            .process_message(
                "bob@b.example",
                "alice@a.example",
                &wrong_binding,
                "different-stanza",
                "alice-device",
            )
            .is_err());
        let mut tampered = BASE64.decode(&alice_kp.message).unwrap();
        tampered[10] ^= 1;
        assert!(bob
            .parse_key_package(&BASE64.encode(tampered), Some("alice@a.example"))
            .is_err());
    }

    #[test]
    fn remote_commit_waits_for_matching_committed_epoch() {
        let mut alice = new_engine();
        let mut bob = new_engine();
        let mut charlie = new_engine();
        let room = "room@groups.example";
        let now = now_seconds();
        for (engine, account) in [
            (&mut alice, "alice@a.example"),
            (&mut bob, "bob@b.example"),
            (&mut charlie, "charlie@c.example"),
        ] {
            engine.create_identity(account, now).unwrap();
        }
        let bob_kp = bob.generate_key_package("bob@b.example", false).unwrap();
        let charlie_kp = charlie
            .generate_key_package("charlie@c.example", false)
            .unwrap();
        alice
            .create_group(
                "alice@a.example",
                room,
                &[8u8; 16],
                &test_group_extensions(room),
                None,
            )
            .unwrap();
        let first = alice
            .commit_with_adds(
                "alice@a.example",
                room,
                std::slice::from_ref(&bob_kp.message),
            )
            .unwrap();
        let first_tree = alice.pending_tree("alice@a.example", room).unwrap();
        alice.confirm_commit("alice@a.example", room, 1).unwrap();
        bob.join_welcome(
            "bob@b.example",
            room,
            first.welcome.as_deref().unwrap(),
            first_tree.as_deref(),
            None,
        )
        .unwrap();

        let second = alice
            .commit_with_adds(
                "alice@a.example",
                room,
                std::slice::from_ref(&charlie_kp.message),
            )
            .unwrap();
        let second_tree = alice.pending_tree("alice@a.example", room).unwrap();
        let pending = bob
            .process_message(
                "bob@b.example",
                room,
                &second.commit,
                "commit-2",
                "alice-device",
            )
            .unwrap();
        assert_eq!(pending.kind, "commit-pending");
        assert_eq!(pending.epoch, 2);
        assert_eq!(bob.group_state(room, "bob@b.example").unwrap().epoch, 1);
        assert!(bob.confirm_commit("bob@b.example", room, 3).is_err());
        alice.confirm_commit("alice@a.example", room, 2).unwrap();
        bob.confirm_commit("bob@b.example", room, 2).unwrap();
        assert_eq!(bob.group_state(room, "bob@b.example").unwrap().epoch, 2);
        charlie
            .join_welcome(
                "charlie@c.example",
                room,
                second.welcome.as_deref().unwrap(),
                second_tree.as_deref(),
                None,
            )
            .unwrap();
    }

    #[test]
    fn stored_proposals_are_committed_and_confirmed() {
        let mut alice = new_engine();
        let mut bob = new_engine();
        let room = "room@groups.example";
        let now = now_seconds();
        alice.create_identity("alice@a.example", now).unwrap();
        bob.create_identity("bob@b.example", now).unwrap();
        let bob_kp = bob.generate_key_package("bob@b.example", false).unwrap();
        let parsed = bob
            .parse_key_package(&bob_kp.message, Some("bob@b.example"))
            .unwrap();
        alice
            .create_group(
                "alice@a.example",
                room,
                &[12u8; 16],
                &test_group_extensions(room),
                None,
            )
            .unwrap();
        {
            let MlsEngine {
                identities,
                groups,
                conversations,
                ..
            } = &mut alice;
            let provider = identities.provider();
            let signer = identities.signature_key("alice@a.example").unwrap();
            let group = group_mut(groups, conversations, "alice@a.example", room).unwrap();
            group
                .propose_add_member(provider, &signer, &parsed)
                .unwrap();
        }
        let commit = alice.commit_pending("alice@a.example", room).unwrap();
        assert_eq!(commit.epoch, 1);
        let tree = alice.pending_tree("alice@a.example", room).unwrap();
        alice.confirm_commit("alice@a.example", room, 1).unwrap();
        let joined = bob
            .join_welcome(
                "bob@b.example",
                room,
                commit.welcome.as_deref().unwrap(),
                tree.as_deref(),
                None,
            )
            .unwrap();
        assert_eq!(joined.epoch, 1);
    }

    #[test]
    fn external_commit_joins_and_exchanges_application_messages() {
        let mut alice = new_engine();
        let mut bob = new_engine();
        let directory = tempfile::tempdir().unwrap();
        let charlie_path = directory.path().join("charlie.sqlite3");
        let mut charlie = MlsEngine::new(IdentityStore::open(&charlie_path).unwrap()).unwrap();
        let room = "room@groups.example";
        let now = now_seconds();
        for (engine, account) in [
            (&mut alice, "alice@a.example"),
            (&mut bob, "bob@b.example"),
            (&mut charlie, "charlie@c.example"),
        ] {
            engine.create_identity(account, now).unwrap();
        }
        let bob_kp = bob.generate_key_package("bob@b.example", false).unwrap();
        alice
            .create_group(
                "alice@a.example",
                room,
                &[10u8; 16],
                &test_group_extensions(room),
                None,
            )
            .unwrap();
        let first = alice
            .commit_with_adds(
                "alice@a.example",
                room,
                std::slice::from_ref(&bob_kp.message),
            )
            .unwrap();
        let first_tree = alice.pending_tree("alice@a.example", room).unwrap();
        alice.confirm_commit("alice@a.example", room, 1).unwrap();
        bob.join_welcome(
            "bob@b.example",
            room,
            first.welcome.as_deref().unwrap(),
            first_tree.as_deref(),
            None,
        )
        .unwrap();

        let state = alice.group_state(room, "alice@a.example").unwrap();
        let (_, external) = charlie
            .external_commit("charlie@c.example", room, &state.group_info, None, None)
            .unwrap();
        assert_eq!(external.epoch, 2);
        let group_info = parse_message(external.group_info.as_deref().unwrap()).unwrap();
        let MlsMessageBodyIn::GroupInfo(verifiable) = group_info.extract() else {
            panic!("external commit did not return GroupInfo");
        };
        assert!(verifiable.extensions().ratchet_tree().is_none());
        drop(charlie);
        let mut charlie = MlsEngine::new(IdentityStore::open(&charlie_path).unwrap()).unwrap();
        assert!(charlie.group_state(room, "charlie@c.example").is_err());
        assert!(charlie
            .encrypt_application(
                "charlie@c.example",
                room,
                "<envelope/>",
                "too-early-external",
            )
            .is_err());

        for (engine, account) in [(&mut alice, "alice@a.example"), (&mut bob, "bob@b.example")] {
            let pending = engine
                .process_message(
                    account,
                    room,
                    &external.commit,
                    "external-commit",
                    "charlie-device",
                )
                .unwrap();
            assert_eq!(pending.kind, "commit-pending");
        }
        charlie
            .confirm_commit("charlie@c.example", room, external.epoch)
            .unwrap();
        alice
            .confirm_commit("alice@a.example", room, external.epoch)
            .unwrap();
        bob.confirm_commit("bob@b.example", room, external.epoch)
            .unwrap();

        let encrypted = charlie
            .encrypt_application(
                "charlie@c.example",
                room,
                "<envelope xmlns='urn:xmpp:sce:1'><content><body xmlns='jabber:client'>External</body></content></envelope>",
                "external-message",
            )
            .unwrap();
        let decrypted = alice
            .process_application("alice@a.example", room, &encrypted, "external-message")
            .unwrap();
        assert_eq!(decrypted.kind, "application");
        assert_eq!(decrypted.sender_account, "charlie@c.example");
        assert_eq!(decrypted.sender_device.len(), 32);
    }

    #[test]
    fn refused_own_commit_can_be_aborted() {
        let mut alice = new_engine();
        let bob = new_engine();
        let room = "room@groups.example";
        let now = now_seconds();
        alice.create_identity("alice@a.example", now).unwrap();
        bob.create_identity("bob@b.example", now).unwrap();
        let bob_kp = bob.generate_key_package("bob@b.example", false).unwrap();
        alice
            .create_group(
                "alice@a.example",
                room,
                &[11u8; 16],
                &test_group_extensions(room),
                None,
            )
            .unwrap();
        let commit = alice
            .commit_with_adds(
                "alice@a.example",
                room,
                std::slice::from_ref(&bob_kp.message),
            )
            .unwrap();
        assert_eq!(commit.epoch, 1);
        alice.abort_pending_commit("alice@a.example", room).unwrap();
        assert_eq!(alice.group_state(room, "alice@a.example").unwrap().epoch, 0);
        assert!(alice.confirm_commit("alice@a.example", room, 1).is_err());
    }

    #[test]
    fn conversation_state_survives_reopen() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("mls.sqlite3");
        let account = "alice@a.example";
        {
            let store = IdentityStore::open(&path).unwrap();
            let mut engine = MlsEngine::new(store).unwrap();
            engine.create_identity(account, now_seconds()).unwrap();
            engine
                .create_group(
                    account,
                    account,
                    &[9u8; 16],
                    &test_extensions(account, account),
                    Some(account),
                )
                .unwrap();
        }
        {
            let store = IdentityStore::open(&path).unwrap();
            let engine = MlsEngine::new(store).unwrap();
            let state = engine.group_state(account, account).unwrap();
            assert_eq!(state.epoch, 0);
            assert_eq!(state.members[0].account, account);
            assert_eq!(state.members[0].device_id.len(), 32);
        }
    }

    #[test]
    fn identity_delete_clears_engine_state() {
        let mut engine = new_engine();
        let account = "alice@a.example";
        engine.create_identity(account, now_seconds()).unwrap();
        engine
            .create_group(
                account,
                account,
                &[9u8; 16],
                &test_extensions(account, account),
                Some(account),
            )
            .unwrap();
        assert!(engine.group_state(account, account).is_ok());

        assert!(engine.delete_identity(account).unwrap());
        assert!(engine.identities().load(account).unwrap().is_none());
        assert!(engine.group_state(account, account).is_err());
        assert!(engine
            .identities()
            .conversations(account)
            .unwrap()
            .is_empty());
    }
}
