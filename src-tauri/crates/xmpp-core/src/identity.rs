use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use openmls::prelude::SignatureScheme;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::{
    crypto::OpenMlsCrypto, random::OpenMlsRand, signatures::Signer, OpenMlsProvider,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tls_codec::{Deserialize as _, Serialize as _};
use zeroize::Zeroizing;

use crate::{
    protocol::{DeviceCertificate, DeviceCertificateTbs, LinkedDevice, MailCertificate, MailCertificateTbs},
    MlsProvider,
};

const CERTIFICATE_LABEL: &[u8] = b"XMPP-MLS DeviceCertificate v1";
const MAIL_CERTIFICATE_LABEL: &[u8] = b"XMPP-Mail MailCertificate v1";
const LINK_COMMIT_LABEL: &[u8] = b"XMPP-MLS Link Commit v1";
const LINK_NUMBER_LABEL: &[u8] = b"XMPP-MLS Link Number v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceIdentity {
    pub account: String,
    pub device_id: String,
    pub identity_public_key: String,
    pub signature_public_key: String,
    pub certificate: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingLinkData {
    pub account: String,
    pub device_id: String,
    pub signature_public_key: String,
    pub commitment: String,
    pub created_at: u64,
}

#[derive(Debug, Clone)]
pub struct LinkCommitment {
    pub linked_device: LinkedDevice,
    pub nonce: Zeroizing<Vec<u8>>,
    pub commitment: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkNumber(pub u32);

impl LinkNumber {
    pub fn formatted(self) -> String {
        format!("{:06}", self.0)
    }
}

pub struct IdentityStore {
    pub(crate) provider: MlsProvider,
}

impl IdentityStore {
    pub fn open(path: &Path) -> Result<Self> {
        let provider = MlsProvider::open(path)?;
        provider.connection().execute_batch(
            "CREATE TABLE IF NOT EXISTS xmpp_identity (
                account TEXT PRIMARY KEY,
                device_id BLOB NOT NULL,
                identity_public BLOB NOT NULL,
                signature_public BLOB NOT NULL,
                certificate BLOB NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS xmpp_conversations (
                account TEXT NOT NULL,
                conversation_jid TEXT NOT NULL,
                group_id BLOB NOT NULL,
                direct_peer TEXT,
                PRIMARY KEY (account, conversation_jid)
            );
            CREATE TABLE IF NOT EXISTS xmpp_processed_stanzas (
                account TEXT NOT NULL,
                sender_device TEXT NOT NULL,
                stanza_id TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (account, sender_device, stanza_id)
            );
            CREATE TABLE IF NOT EXISTS xmpp_pending_external (
                account TEXT NOT NULL,
                conversation_jid TEXT NOT NULL,
                PRIMARY KEY (account, conversation_jid)
            );
            CREATE TABLE IF NOT EXISTS xmpp_mail_state (
                account TEXT PRIMARY KEY,
                private_key TEXT,
                recovery_code TEXT,
                mailbox_cursor TEXT
            );
            CREATE TABLE IF NOT EXISTS xmpp_app_data (
                account TEXT NOT NULL,
                data_key TEXT NOT NULL,
                value TEXT NOT NULL,
                PRIMARY KEY (account, data_key)
            );
            CREATE TABLE IF NOT EXISTS xmpp_pending_link (
                account TEXT PRIMARY KEY,
                device_id BLOB NOT NULL,
                signature_public BLOB NOT NULL,
                linked_device BLOB NOT NULL,
                nonce BLOB NOT NULL,
                commitment BLOB NOT NULL,
                created_at INTEGER NOT NULL,
                revealed INTEGER NOT NULL DEFAULT 0,
                completed INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS xmpp_link_approvals (
                account TEXT NOT NULL,
                device_id BLOB NOT NULL,
                linked_device BLOB NOT NULL,
                commitment BLOB NOT NULL,
                existing_nonce BLOB NOT NULL,
                created_at INTEGER NOT NULL,
                completed INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (account, device_id)
            );
            CREATE TABLE IF NOT EXISTS xmpp_identity_reset (
                account TEXT PRIMARY KEY,
                device_id BLOB NOT NULL,
                identity_public BLOB NOT NULL,
                signature_public BLOB NOT NULL,
                certificate BLOB NOT NULL,
                created_at INTEGER NOT NULL
            );",
        )?;
        Ok(Self { provider })
    }

    pub fn in_memory() -> Result<Self> {
        let provider = MlsProvider::in_memory()?;
        provider.connection().execute_batch(
            "CREATE TABLE IF NOT EXISTS xmpp_identity (
                account TEXT PRIMARY KEY,
                device_id BLOB NOT NULL,
                identity_public BLOB NOT NULL,
                signature_public BLOB NOT NULL,
                certificate BLOB NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS xmpp_conversations (
                account TEXT NOT NULL,
                conversation_jid TEXT NOT NULL,
                group_id BLOB NOT NULL,
                direct_peer TEXT,
                PRIMARY KEY (account, conversation_jid)
            );
            CREATE TABLE IF NOT EXISTS xmpp_processed_stanzas (
                account TEXT NOT NULL,
                sender_device TEXT NOT NULL,
                stanza_id TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (account, sender_device, stanza_id)
            );
            CREATE TABLE IF NOT EXISTS xmpp_pending_external (
                account TEXT NOT NULL,
                conversation_jid TEXT NOT NULL,
                PRIMARY KEY (account, conversation_jid)
            );
            CREATE TABLE IF NOT EXISTS xmpp_mail_state (
                account TEXT PRIMARY KEY,
                private_key TEXT,
                recovery_code TEXT,
                mailbox_cursor TEXT
            );
            CREATE TABLE IF NOT EXISTS xmpp_app_data (
                account TEXT NOT NULL,
                data_key TEXT NOT NULL,
                value TEXT NOT NULL,
                PRIMARY KEY (account, data_key)
            );
            CREATE TABLE IF NOT EXISTS xmpp_pending_link (
                account TEXT PRIMARY KEY,
                device_id BLOB NOT NULL,
                signature_public BLOB NOT NULL,
                linked_device BLOB NOT NULL,
                nonce BLOB NOT NULL,
                commitment BLOB NOT NULL,
                created_at INTEGER NOT NULL,
                revealed INTEGER NOT NULL DEFAULT 0,
                completed INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS xmpp_link_approvals (
                account TEXT NOT NULL,
                device_id BLOB NOT NULL,
                linked_device BLOB NOT NULL,
                commitment BLOB NOT NULL,
                existing_nonce BLOB NOT NULL,
                created_at INTEGER NOT NULL,
                completed INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (account, device_id)
            );
            CREATE TABLE IF NOT EXISTS xmpp_identity_reset (
                account TEXT PRIMARY KEY,
                device_id BLOB NOT NULL,
                identity_public BLOB NOT NULL,
                signature_public BLOB NOT NULL,
                certificate BLOB NOT NULL,
                created_at INTEGER NOT NULL
            );",
        )?;
        Ok(Self { provider })
    }

    pub fn provider(&self) -> &MlsProvider {
        &self.provider
    }

    pub fn create_first_device(&self, account: &str, not_before: u64) -> Result<DeviceIdentity> {
        let account = normalize_account(account)?;
        if self.load(&account)?.is_some() {
            bail!("identity already exists for {account}");
        }
        let identity =
            SignatureKeyPair::generate(self.provider().crypto(), SignatureScheme::ED25519)
                .context("generate Ed25519 identity key")?;
        let device = SignatureKeyPair::generate(self.provider().crypto(), SignatureScheme::ED25519)
            .context("generate Ed25519 device key")?;
        let device_id = random_bytes::<16>(self.provider().crypto())?;
        self.save_new(&account, device_id, identity, device, not_before)
    }

    pub fn import_first_device(
        &self,
        account: &str,
        device_id: [u8; 16],
        identity_private: Vec<u8>,
        identity_public: Vec<u8>,
        device_private: Vec<u8>,
        device_public: Vec<u8>,
        not_before: u64,
    ) -> Result<DeviceIdentity> {
        let account = normalize_account(account)?;
        if identity_private.len() != 32 || identity_public.len() != 32 {
            bail!("Ed25519 identity keys must be 32 bytes");
        }
        if device_private.len() != 32 || device_public.len() != 32 {
            bail!("Ed25519 device keys must be 32 bytes");
        }
        let identity =
            SignatureKeyPair::from_raw(SignatureScheme::ED25519, identity_private, identity_public);
        let device =
            SignatureKeyPair::from_raw(SignatureScheme::ED25519, device_private, device_public);
        self.save_new(&account, device_id, identity, device, not_before)
    }

    fn save_new(
        &self,
        account: &str,
        device_id: [u8; 16],
        identity: SignatureKeyPair,
        device: SignatureKeyPair,
        not_before: u64,
    ) -> Result<DeviceIdentity> {
        let tbs = DeviceCertificateTbs {
            version: 1,
            account: account.as_bytes().to_vec().into(),
            device_id,
            signature_scheme: SignatureScheme::ED25519,
            signature_key: device.to_public_vec().into(),
            identity_key: identity
                .to_public_vec()
                .try_into()
                .map_err(|_| anyhow!("invalid identity public key length"))?,
            not_before,
        };
        let certificate = issue_certificate(&tbs, &identity, self.provider().crypto())?;
        let certificate_bytes = certificate.tls_serialize_detached()?;
        identity.store(self.provider.storage())?;
        device.store(self.provider.storage())?;
        self.provider.connection().execute(
            "INSERT INTO xmpp_identity
             (account, device_id, identity_public, signature_public, certificate, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                account,
                device_id.as_slice(),
                identity.to_public_vec(),
                device.to_public_vec(),
                certificate_bytes,
                now_seconds() as i64,
            ],
        )?;
        Ok(public_identity(
            account,
            device_id,
            &identity,
            &device,
            &certificate_bytes,
        ))
    }

    pub fn load(&self, account: &str) -> Result<Option<DeviceIdentity>> {
        let account = normalize_account(account)?;
        let mut statement = self.provider.connection().prepare(
            "SELECT device_id, identity_public, signature_public, certificate
             FROM xmpp_identity WHERE account = ?1",
        )?;
        let mut rows = statement.query([account.as_str()])?;
        let Some(row) = rows.next()? else {
            return Ok(None);
        };
        let device_id: Vec<u8> = row.get(0)?;
        let identity_public: Vec<u8> = row.get(1)?;
        let signature_public: Vec<u8> = row.get(2)?;
        let certificate: Vec<u8> = row.get(3)?;
        let device_id: [u8; 16] = device_id
            .try_into()
            .map_err(|_| anyhow!("invalid stored device ID"))?;
        let certificate_struct = DeviceCertificate::tls_deserialize(&mut certificate.as_slice())?;
        let device = SignatureKeyPair::read(
            self.provider.storage(),
            &signature_public,
            SignatureScheme::ED25519,
        )
        .ok_or_else(|| anyhow!("device private key is missing"))?;
        verify_certificate(&certificate_struct, self.provider().crypto(), now_seconds())?;
        if certificate_struct.tbs.account.as_slice() != account.as_bytes()
            || certificate_struct.tbs.device_id != device_id
            || certificate_struct.tbs.signature_key.as_slice() != device.to_public_vec()
            || certificate_struct.tbs.identity_key.as_slice() != identity_public
        {
            bail!("stored device certificate does not match its keys");
        }
        Ok(Some(DeviceIdentity {
            account,
            device_id: hex::encode(device_id),
            identity_public_key: BASE64.encode(identity_public),
            signature_public_key: BASE64.encode(signature_public),
            certificate: BASE64.encode(certificate),
        }))
    }

    pub fn save_mail_key(&self, account: &str, private_key: &str) -> Result<()> {
        let account = normalize_account(account)?;
        if private_key.is_empty() {
            bail!("mail private key must not be empty");
        }
        self.provider.connection().execute(
            "INSERT INTO xmpp_mail_state (account, private_key) VALUES (?1, ?2)
             ON CONFLICT(account) DO UPDATE SET private_key = excluded.private_key",
            rusqlite::params![account, private_key],
        )?;
        Ok(())
    }

    pub fn load_mail_key(&self, account: &str) -> Result<Option<String>> {
        let account = normalize_account(account)?;
        let mut statement = self
            .provider
            .connection()
            .prepare("SELECT private_key FROM xmpp_mail_state WHERE account = ?1")?;
        let mut rows = statement.query([account.as_str()])?;
        Ok(rows.next()?.map(|row| row.get(0)).transpose()?)
    }

    pub fn save_recovery_code(&self, account: &str, recovery_code: &str) -> Result<()> {
        let account = normalize_account(account)?;
        if recovery_code.len() != 32 {
            bail!("recovery code must contain 32 characters");
        }
        self.provider.connection().execute(
            "INSERT INTO xmpp_mail_state (account, recovery_code) VALUES (?1, ?2)
             ON CONFLICT(account) DO UPDATE SET recovery_code = excluded.recovery_code",
            rusqlite::params![account, recovery_code],
        )?;
        Ok(())
    }

    pub fn load_recovery_code(&self, account: &str) -> Result<Option<String>> {
        let account = normalize_account(account)?;
        let mut statement = self
            .provider
            .connection()
            .prepare("SELECT recovery_code FROM xmpp_mail_state WHERE account = ?1")?;
        let mut rows = statement.query([account.as_str()])?;
        Ok(rows.next()?.map(|row| row.get(0)).transpose()?)
    }

    pub fn save_mailbox_cursor(&self, account: &str, cursor: &str) -> Result<()> {
        let account = normalize_account(account)?;
        self.provider.connection().execute(
            "INSERT INTO xmpp_mail_state (account, mailbox_cursor) VALUES (?1, ?2)
             ON CONFLICT(account) DO UPDATE SET mailbox_cursor = excluded.mailbox_cursor",
            rusqlite::params![account, cursor],
        )?;
        Ok(())
    }

    pub fn load_mailbox_cursor(&self, account: &str) -> Result<Option<String>> {
        let account = normalize_account(account)?;
        let mut statement = self
            .provider
            .connection()
            .prepare("SELECT mailbox_cursor FROM xmpp_mail_state WHERE account = ?1")?;
        let mut rows = statement.query([account.as_str()])?;
        Ok(rows.next()?.map(|row| row.get(0)).transpose()?)
    }

    pub fn save_app_data(&self, account: &str, data_key: &str, value: &str) -> Result<()> {
        let account = normalize_account(account)?;
        if data_key.is_empty() {
            bail!("app data key must not be empty");
        }
        self.provider.connection().execute(
            "INSERT INTO xmpp_app_data (account, data_key, value) VALUES (?1, ?2, ?3)
             ON CONFLICT(account, data_key) DO UPDATE SET value = excluded.value",
            rusqlite::params![account, data_key, value],
        )?;
        Ok(())
    }

    pub fn load_app_data(&self, account: &str, data_key: &str) -> Result<Option<String>> {
        let account = normalize_account(account)?;
        let mut statement = self.provider.connection().prepare(
            "SELECT value FROM xmpp_app_data WHERE account = ?1 AND data_key = ?2",
        )?;
        let mut rows = statement.query(rusqlite::params![account, data_key])?;
        Ok(rows.next()?.map(|row| row.get(0)).transpose()?)
    }

    pub fn list_app_data(&self, account: &str, prefix: &str) -> Result<Vec<(String, String)>> {
        let account = normalize_account(account)?;
        let mut statement = self.provider.connection().prepare(
            "SELECT data_key, value FROM xmpp_app_data
             WHERE account = ?1 AND substr(data_key, 1, length(?2)) = ?2
             ORDER BY data_key",
        )?;
        let rows = statement.query_map(rusqlite::params![account, prefix], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn delete_app_data(&self, account: &str, data_key: &str) -> Result<bool> {
        let account = normalize_account(account)?;
        let changed = self.provider.connection().execute(
            "DELETE FROM xmpp_app_data WHERE account = ?1 AND data_key = ?2",
            rusqlite::params![account, data_key],
        )?;
        Ok(changed > 0)
    }

    pub fn signature_key(&self, account: &str) -> Result<SignatureKeyPair> {
        let account = normalize_account(account)?;
        let public: Vec<u8> = self.provider.connection().query_row(
            "SELECT signature_public FROM xmpp_identity WHERE account = ?1",
            [account],
            |row| row.get(0),
        )?;
        SignatureKeyPair::read(self.provider.storage(), &public, SignatureScheme::ED25519)
            .ok_or_else(|| anyhow!("device private key is missing"))
    }

    pub fn identity_key(&self, account: &str) -> Result<SignatureKeyPair> {
        let account = normalize_account(account)?;
        let public: Vec<u8> = self.provider.connection().query_row(
            "SELECT identity_public FROM xmpp_identity WHERE account = ?1",
            [account],
            |row| row.get(0),
        )?;
        SignatureKeyPair::read(self.provider.storage(), &public, SignatureScheme::ED25519)
            .ok_or_else(|| anyhow!("identity private key is missing"))
    }

    pub fn save_conversation(
        &self,
        account: &str,
        conversation_jid: &str,
        group_id: &[u8],
        direct_peer: Option<&str>,
    ) -> Result<()> {
        self.provider.connection().execute(
            "INSERT INTO xmpp_conversations (account, conversation_jid, group_id, direct_peer)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(account, conversation_jid) DO UPDATE SET
               group_id = excluded.group_id,
               direct_peer = excluded.direct_peer",
            rusqlite::params![account, conversation_jid, group_id, direct_peer],
        )?;
        Ok(())
    }

    pub fn conversations(&self, account: &str) -> Result<Vec<(String, Vec<u8>, Option<String>)>> {
        let mut statement = self.provider.connection().prepare(
            "SELECT conversation_jid, group_id, direct_peer
             FROM xmpp_conversations WHERE account = ?1",
        )?;
        let rows = statement.query_map([account], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Option<String>>(2)?,
            ))
        })?;
        let mut result = Vec::new();
        for row in rows {
            result.push(row?);
        }
        Ok(result)
    }

    pub fn set_pending_external(
        &self,
        account: &str,
        conversation_jid: &str,
        pending: bool,
    ) -> Result<()> {
        if pending {
            self.provider.connection().execute(
                "INSERT OR REPLACE INTO xmpp_pending_external (account, conversation_jid) VALUES (?1, ?2)",
                rusqlite::params![account, conversation_jid],
            )?;
        } else {
            self.provider.connection().execute(
                "DELETE FROM xmpp_pending_external WHERE account = ?1 AND conversation_jid = ?2",
                rusqlite::params![account, conversation_jid],
            )?;
        }
        Ok(())
    }

    pub fn is_pending_external(&self, account: &str, conversation_jid: &str) -> Result<bool> {
        let count: i64 = self.provider.connection().query_row(
            "SELECT COUNT(*) FROM xmpp_pending_external WHERE account = ?1 AND conversation_jid = ?2",
            rusqlite::params![account, conversation_jid],
            |row| row.get(0),
        )?;
        Ok(count != 0)
    }

    pub fn delete_conversation(&self, account: &str, conversation_jid: &str) -> Result<()> {
        self.provider.connection().execute(
            "DELETE FROM xmpp_conversations WHERE account = ?1 AND conversation_jid = ?2",
            rusqlite::params![account, conversation_jid],
        )?;
        self.set_pending_external(account, conversation_jid, false)
    }

    pub fn accounts(&self) -> Result<Vec<String>> {
        let mut statement = self
            .provider
            .connection()
            .prepare("SELECT account FROM xmpp_identity ORDER BY account")?;
        let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
        let mut accounts = Vec::new();
        for row in rows {
            accounts.push(row?);
        }
        Ok(accounts)
    }

    pub fn has_processed_stanza(
        &self,
        account: &str,
        sender_device: &str,
        stanza_id: &str,
    ) -> Result<bool> {
        let count: i64 = self.provider.connection().query_row(
            "SELECT COUNT(*) FROM xmpp_processed_stanzas
             WHERE account = ?1 AND sender_device = ?2 AND stanza_id = ?3",
            rusqlite::params![account, sender_device, stanza_id],
            |row| row.get(0),
        )?;
        Ok(count != 0)
    }

    pub fn record_processed_stanza(
        &self,
        account: &str,
        sender_device: &str,
        stanza_id: &str,
    ) -> Result<()> {
        self.provider.connection().execute(
            "INSERT INTO xmpp_processed_stanzas (account, sender_device, stanza_id, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![account, sender_device, stanza_id, now_seconds() as i64],
        )?;
        Ok(())
    }

    pub fn create_link_commitment(
        &self,
        account: &str,
        device_id: [u8; 16],
        device: &SignatureKeyPair,
    ) -> Result<LinkCommitment> {
        let linked_device = LinkedDevice {
            account: normalize_account(account)?.into_bytes().into(),
            device_id,
            signature_scheme: SignatureScheme::ED25519,
            signature_key: device.to_public_vec().into(),
        };
        let nonce = Zeroizing::new(random_bytes::<32>(self.provider().crypto())?.to_vec());
        let commitment = link_commitment(&linked_device, &nonce)?;
        Ok(LinkCommitment {
            linked_device,
            nonce,
            commitment,
        })
    }
}

pub fn issue_certificate(
    tbs: &DeviceCertificateTbs,
    identity: &SignatureKeyPair,
    crypto: &impl OpenMlsCrypto,
) -> Result<DeviceCertificate> {
    if tbs.version != 1 || tbs.identity_key.as_slice() != identity.to_public_vec() {
        bail!("certificate identity key mismatch");
    }
    let mut payload = CERTIFICATE_LABEL.to_vec();
    payload.push(0);
    payload.extend_from_slice(&tbs.tls_serialize_detached()?);
    let signature = identity
        .signer(crypto)
        .sign(&payload)
        .map_err(|_| anyhow!("identity signing failed"))?;
    Ok(DeviceCertificate {
        tbs: tbs.clone(),
        signature: signature
            .try_into()
            .map_err(|_| anyhow!("Ed25519 signature must be 64 bytes"))?,
    })
}

pub fn issue_mail_certificate(
    tbs: &MailCertificateTbs,
    identity: &SignatureKeyPair,
    crypto: &impl OpenMlsCrypto,
) -> Result<MailCertificate> {
    if tbs.version != 1 || tbs.identity_key.as_slice() != identity.to_public_vec() {
        bail!("mail certificate identity key mismatch");
    }
    let mut payload = MAIL_CERTIFICATE_LABEL.to_vec();
    payload.push(0);
    payload.extend_from_slice(&tbs.tls_serialize_detached()?);
    let signature = identity
        .signer(crypto)
        .sign(&payload)
        .map_err(|_| anyhow!("identity signing failed"))?;
    Ok(MailCertificate {
        tbs: tbs.clone(),
        signature: signature
            .try_into()
            .map_err(|_| anyhow!("Ed25519 signature must be 64 bytes"))?,
    })
}

pub fn verify_certificate(
    certificate: &DeviceCertificate,
    crypto: &impl OpenMlsCrypto,
    now: u64,
) -> Result<()> {
    if certificate.tbs.version != 1 {
        bail!("unsupported device certificate version");
    }
    if certificate.tbs.not_before > now.saturating_add(86_400) {
        bail!("device certificate is too far in the future");
    }
    let mut payload = CERTIFICATE_LABEL.to_vec();
    payload.push(0);
    payload.extend_from_slice(&certificate.tbs.tls_serialize_detached()?);
    crypto
        .verify_signature(
            SignatureScheme::ED25519,
            &payload,
            certificate.tbs.identity_key.as_slice(),
            certificate.signature.as_slice(),
        )
        .map_err(|_| anyhow!("invalid device certificate signature"))?;
    Ok(())
}

pub fn link_commitment(linked_device: &LinkedDevice, new_nonce: &[u8]) -> Result<[u8; 32]> {
    if new_nonce.len() != 32 {
        bail!("link nonce must be 32 bytes");
    }
    let mut hash = Sha256::new();
    hash.update(LINK_COMMIT_LABEL);
    hash.update([0]);
    hash.update(linked_device.tls_serialize_detached()?);
    hash.update(new_nonce);
    Ok(hash.finalize().into())
}

pub fn link_number(
    linked_device: &LinkedDevice,
    identity_key: &[u8; 32],
    new_nonce: &[u8],
    existing_nonce: &[u8],
) -> Result<LinkNumber> {
    if new_nonce.len() != 32 || existing_nonce.len() != 32 {
        bail!("link nonces must be 32 bytes");
    }
    let mut hash = Sha256::new();
    hash.update(LINK_NUMBER_LABEL);
    hash.update([0]);
    hash.update(linked_device.tls_serialize_detached()?);
    hash.update(identity_key);
    hash.update(new_nonce);
    hash.update(existing_nonce);
    let digest = hash.finalize();
    let first = u64::from_be_bytes(digest[..8].try_into()?);
    Ok(LinkNumber((first % 1_000_000) as u32))
}

fn public_identity(
    account: &str,
    device_id: [u8; 16],
    identity: &SignatureKeyPair,
    device: &SignatureKeyPair,
    certificate: &[u8],
) -> DeviceIdentity {
    DeviceIdentity {
        account: account.to_owned(),
        device_id: hex::encode(device_id),
        identity_public_key: BASE64.encode(identity.to_public_vec()),
        signature_public_key: BASE64.encode(device.to_public_vec()),
        certificate: BASE64.encode(certificate),
    }
}

pub(crate) fn normalize_account(account: &str) -> Result<String> {
    let account = account.trim().to_lowercase();
    if account.is_empty() || account.contains('/') || !account.contains('@') {
        bail!("a normalized bare JID is required");
    }
    Ok(account)
}

pub(crate) fn random_bytes<const N: usize>(
    crypto: &(impl OpenMlsCrypto + OpenMlsRand),
) -> Result<[u8; N]> {
    crypto
        .random_array::<N>()
        .map_err(|_| anyhow!("secure random generation failed"))
}

pub(crate) fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn specification_link_vector() {
        let linked_device = LinkedDevice {
            account: b"alice@a.example".to_vec().into(),
            device_id: hex::decode("a1b2c3d4e5f60718293a4b5c6d7e8f90")
                .unwrap()
                .try_into()
                .unwrap(),
            signature_scheme: SignatureScheme::ED25519,
            signature_key: BASE64
                .decode("Kay64UG8yvCyLhqU000LxzYeUm0L/hLIl5S8kyKWbdc=")
                .unwrap()
                .into(),
        };
        let identity_key: [u8; 32] = BASE64
            .decode("A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=")
            .unwrap()
            .try_into()
            .unwrap();
        let new_nonce = BASE64
            .decode("ERERERERERERERERERERERERERERERERERERERERERE=")
            .unwrap();
        let existing_nonce = BASE64
            .decode("IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=")
            .unwrap();
        assert_eq!(
            BASE64.encode(link_commitment(&linked_device, &new_nonce).unwrap()),
            "3AJG37OonB4ZJZ9VNkjDMH660ArxEv4faC726HjDwf8="
        );
        assert_eq!(
            link_number(&linked_device, &identity_key, &new_nonce, &existing_nonce)
                .unwrap()
                .formatted(),
            "827876"
        );
    }

    #[test]
    fn certificate_round_trip_and_persistence() {
        let store = IdentityStore::in_memory().unwrap();
        let identity = store
            .create_first_device("Alice@A.Example", now_seconds())
            .unwrap();
        assert_eq!(identity.account, "alice@a.example");
        assert_eq!(identity.device_id.len(), 32);
        let loaded = store.load("alice@a.example").unwrap().unwrap();
        assert_eq!(loaded.certificate, identity.certificate);
        let certificate = DeviceCertificate::tls_deserialize(
            &mut BASE64.decode(identity.certificate).unwrap().as_slice(),
        )
        .unwrap();
        verify_certificate(&certificate, store.provider().crypto(), now_seconds()).unwrap();
    }

    #[test]
    fn mail_state_round_trip_is_per_account() {
        let store = IdentityStore::in_memory().unwrap();
        store
            .save_mail_key("Alice@A.Example", "private-key")
            .unwrap();
        store
            .save_recovery_code("alice@a.example", "M4XW6ZDJNZTSA3LBNFWCA5DPOBUWG4ZA")
            .unwrap();
        store
            .save_mailbox_cursor("alice@a.example", "opaque-cursor")
            .unwrap();
        assert_eq!(
            store.load_mail_key("alice@a.example").unwrap().as_deref(),
            Some("private-key")
        );
        assert_eq!(
            store
                .load_recovery_code("alice@a.example")
                .unwrap()
                .as_deref(),
            Some("M4XW6ZDJNZTSA3LBNFWCA5DPOBUWG4ZA")
        );
        assert_eq!(
            store
                .load_mailbox_cursor("alice@a.example")
                .unwrap()
                .as_deref(),
            Some("opaque-cursor")
        );
        assert_eq!(store.load_mail_key("bob@b.example").unwrap(), None);
    }

    #[test]
    fn app_data_round_trip_is_per_account() {
        let store = IdentityStore::in_memory().unwrap();
        store
            .save_app_data("Alice@A.Example", "group-info-key:space", "secret")
            .unwrap();
        assert_eq!(
            store
                .load_app_data("alice@a.example", "group-info-key:space")
                .unwrap()
                .as_deref(),
            Some("secret")
        );
        assert_eq!(
            store
                .load_app_data("bob@b.example", "group-info-key:space")
                .unwrap(),
            None
        );
        store
            .save_app_data("alice@a.example", "group-info-key:space", "updated")
            .unwrap();
        assert_eq!(
            store
                .load_app_data("alice@a.example", "group-info-key:space")
                .unwrap()
                .as_deref(),
            Some("updated")
        );
        assert!(store
            .delete_app_data("alice@a.example", "group-info-key:space")
            .unwrap());
        assert_eq!(
            store
                .load_app_data("alice@a.example", "group-info-key:space")
                .unwrap(),
            None
        );
    }
}
