use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use openmls::prelude::SignatureScheme;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use rusqlite::OptionalExtension;
use tls_codec::Serialize as _;

use crate::{
    identity::{issue_certificate, normalize_account, now_seconds, random_bytes},
    protocol::DeviceCertificateTbs,
    DeviceIdentity, IdentityStore,
};

struct StagedIdentityRow {
    device_id: [u8; 16],
    identity_public: Vec<u8>,
    signature_public: Vec<u8>,
    certificate: Vec<u8>,
}

impl IdentityStore {
    pub fn prepare_identity_reset(&self, account: &str, not_before: u64) -> Result<DeviceIdentity> {
        let account = normalize_account(account)?;
        let previous = self.staged_identity_row(&account)?;
        let identity = SignatureKeyPair::generate(self.provider.crypto(), SignatureScheme::ED25519)
            .context("generate reset identity key")?;
        let device = SignatureKeyPair::generate(self.provider.crypto(), SignatureScheme::ED25519)
            .context("generate reset device key")?;
        let device_id = random_bytes::<16>(self.provider.crypto())?;
        let certificate = issue_certificate(
            &DeviceCertificateTbs {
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
            },
            &identity,
            self.provider.crypto(),
        )?;
        let certificate_bytes = certificate.tls_serialize_detached()?;
        identity.store(self.provider.storage())?;
        device.store(self.provider.storage())?;
        self.provider.connection().execute(
            "INSERT OR REPLACE INTO xmpp_identity_reset
             (account, device_id, identity_public, signature_public, certificate, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                account,
                device_id.as_slice(),
                identity.to_public_vec(),
                device.to_public_vec(),
                certificate_bytes,
                not_before as i64,
            ],
        )?;
        if let Some(previous) = previous {
            self.delete_key(&previous.identity_public);
            self.delete_key(&previous.signature_public);
        }
        Ok(DeviceIdentity {
            account,
            device_id: hex::encode(device_id),
            identity_public_key: BASE64.encode(identity.to_public_vec()),
            signature_public_key: BASE64.encode(device.to_public_vec()),
            certificate: BASE64.encode(certificate_bytes),
        })
    }

    pub fn pending_identity_reset(&self, account: &str) -> Result<Option<DeviceIdentity>> {
        let account = normalize_account(account)?;
        Ok(self
            .staged_identity_row(&account)?
            .map(|row| staged_public_identity(&account, &row)))
    }

    pub fn commit_identity_reset(
        &self,
        account: &str,
        expected_identity_key: Option<&str>,
    ) -> Result<DeviceIdentity> {
        let account = normalize_account(account)?;
        let staged = self
            .staged_identity_row(&account)?
            .ok_or_else(|| anyhow!("staged identity reset is missing"))?;
        let public = staged_public_identity(&account, &staged);
        if let Some(expected) = expected_identity_key {
            if expected != public.identity_public_key {
                bail!("staged identity does not match the server identity");
            }
        }
        let previous = self
            .provider
            .connection()
            .query_row(
                "SELECT identity_public, signature_public FROM xmpp_identity WHERE account = ?1",
                [&account],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?;
        let transaction = self.provider.connection().unchecked_transaction()?;
        transaction.execute("DELETE FROM xmpp_identity WHERE account = ?1", [&account])?;
        transaction.execute(
            "INSERT INTO xmpp_identity
             (account, device_id, identity_public, signature_public, certificate, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                account,
                staged.device_id.as_slice(),
                staged.identity_public,
                staged.signature_public,
                staged.certificate,
                now_seconds() as i64,
            ],
        )?;
        for table in [
            "xmpp_conversations",
            "xmpp_processed_stanzas",
            "xmpp_pending_external",
            "xmpp_pending_link",
            "xmpp_link_approvals",
        ] {
            transaction.execute(
                &format!("DELETE FROM {table} WHERE account = ?1"),
                [&account],
            )?;
        }
        transaction.execute(
            "DELETE FROM xmpp_identity_reset WHERE account = ?1",
            [&account],
        )?;
        transaction.commit()?;
        if let Some((identity_public, signature_public)) = previous {
            self.delete_key(&identity_public);
            self.delete_key(&signature_public);
        }
        Ok(public)
    }

    pub fn abort_identity_reset(&self, account: &str) -> Result<bool> {
        let account = normalize_account(account)?;
        let Some(staged) = self.staged_identity_row(&account)? else {
            return Ok(false);
        };
        self.provider.connection().execute(
            "DELETE FROM xmpp_identity_reset WHERE account = ?1",
            [&account],
        )?;
        self.delete_key(&staged.identity_public);
        self.delete_key(&staged.signature_public);
        Ok(true)
    }

    fn staged_identity_row(&self, account: &str) -> Result<Option<StagedIdentityRow>> {
        let raw = self
            .provider
            .connection()
            .query_row(
                "SELECT device_id, identity_public, signature_public, certificate
                 FROM xmpp_identity_reset WHERE account = ?1",
                [account],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, Vec<u8>>(3)?,
                    ))
                },
            )
            .optional()?;
        let Some((device_id, identity_public, signature_public, certificate)) = raw else {
            return Ok(None);
        };
        Ok(Some(StagedIdentityRow {
            device_id: device_id
                .try_into()
                .map_err(|_| anyhow!("invalid staged device ID"))?,
            identity_public,
            signature_public,
            certificate,
        }))
    }

    fn delete_key(&self, public_key: &[u8]) {
        let _ = SignatureKeyPair::delete(
            self.provider.storage(),
            public_key,
            SignatureScheme::ED25519,
        );
    }

    pub fn delete_orphaned_identity(
        &self,
        account: &str,
        server_identity_key: &str,
    ) -> Result<bool> {
        let account = normalize_account(account)?;
        let Some(identity) = self.load(&account)? else {
            return Ok(false);
        };
        let local_key = BASE64
            .decode(identity.identity_public_key)
            .context("invalid local identity key")?;
        let server_key = BASE64
            .decode(server_identity_key)
            .context("invalid server identity key")?;
        if local_key == server_key {
            return Ok(false);
        }
        for table in [
            "xmpp_conversations",
            "xmpp_processed_stanzas",
            "xmpp_pending_external",
            "xmpp_mail_state",
            "xmpp_pending_link",
            "xmpp_link_approvals",
            "xmpp_identity_reset",
        ] {
            let count: i64 = self.provider.connection().query_row(
                &format!("SELECT COUNT(*) FROM {table} WHERE account = ?1"),
                [&account],
                |row| row.get(0),
            )?;
            if count > 0 {
                return Ok(false);
            }
        }
        self.delete_identity(&account)
    }

    pub fn delete_identity(&self, account: &str) -> Result<bool> {
        let account = normalize_account(account)?;
        let aborted = self.abort_identity_reset(&account)?;
        let previous = self
            .provider
            .connection()
            .query_row(
                "SELECT identity_public, signature_public FROM xmpp_identity WHERE account = ?1",
                [&account],
                |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )
            .optional()?;
        let pending_signature = self
            .provider
            .connection()
            .query_row(
                "SELECT signature_public FROM xmpp_pending_link WHERE account = ?1",
                [&account],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        let Some((identity_public, signature_public)) = previous else {
            return Ok(aborted);
        };
        let transaction = self.provider.connection().unchecked_transaction()?;
        for table in [
            "xmpp_identity",
            "xmpp_conversations",
            "xmpp_processed_stanzas",
            "xmpp_pending_external",
            "xmpp_pending_link",
            "xmpp_link_approvals",
        ] {
            transaction.execute(
                &format!("DELETE FROM {table} WHERE account = ?1"),
                [&account],
            )?;
        }
        transaction.commit()?;
        self.delete_key(&identity_public);
        self.delete_key(&signature_public);
        if let Some(public) = pending_signature {
            self.delete_key(&public);
        }
        Ok(true)
    }
}

fn staged_public_identity(account: &str, row: &StagedIdentityRow) -> DeviceIdentity {
    DeviceIdentity {
        account: account.to_owned(),
        device_id: hex::encode(row.device_id),
        identity_public_key: BASE64.encode(&row.identity_public),
        signature_public_key: BASE64.encode(&row.signature_public),
        certificate: BASE64.encode(&row.certificate),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_preserves_the_old_identity_until_commit() {
        let store = IdentityStore::in_memory().unwrap();
        let account = "alice@a.example";
        let old = store.create_first_device(account, now_seconds()).unwrap();
        store
            .save_conversation(account, "bob@b.example", b"group", Some("bob@b.example"))
            .unwrap();

        let staged = store
            .prepare_identity_reset(account, now_seconds())
            .unwrap();
        assert_ne!(staged.device_id, old.device_id);
        assert_eq!(
            store.load(account).unwrap().unwrap().device_id,
            old.device_id
        );
        assert_eq!(
            store
                .pending_identity_reset(account)
                .unwrap()
                .unwrap()
                .device_id,
            staged.device_id
        );
        assert!(store
            .commit_identity_reset(account, Some(&old.identity_public_key))
            .is_err());
        assert_eq!(
            store.load(account).unwrap().unwrap().device_id,
            old.device_id
        );

        let committed = store
            .commit_identity_reset(account, Some(&staged.identity_public_key))
            .unwrap();
        assert_eq!(committed.device_id, staged.device_id);
        assert_eq!(
            store.load(account).unwrap().unwrap().device_id,
            staged.device_id
        );
        assert!(store.conversations(account).unwrap().is_empty());
        assert!(store.pending_identity_reset(account).unwrap().is_none());
    }

    #[test]
    fn abort_discards_only_the_staged_identity() {
        let store = IdentityStore::in_memory().unwrap();
        let account = "alice@a.example";
        let old = store.create_first_device(account, now_seconds()).unwrap();
        store
            .prepare_identity_reset(account, now_seconds())
            .unwrap();

        assert!(store.abort_identity_reset(account).unwrap());
        assert!(!store.abort_identity_reset(account).unwrap());
        assert_eq!(
            store.load(account).unwrap().unwrap().device_id,
            old.device_id
        );
        assert!(store.pending_identity_reset(account).unwrap().is_none());
    }

    #[test]
    fn orphan_cleanup_deletes_only_a_mismatched_identity_without_data() {
        let store = IdentityStore::in_memory().unwrap();
        let other_store = IdentityStore::in_memory().unwrap();
        let account = "alice@a.example";
        let old = store.create_first_device(account, now_seconds()).unwrap();
        let other = other_store
            .create_first_device(account, now_seconds())
            .unwrap();

        assert!(!store
            .delete_orphaned_identity(account, &old.identity_public_key)
            .unwrap());
        assert!(store
            .delete_orphaned_identity(account, &other.identity_public_key)
            .unwrap());
        assert!(store.load(account).unwrap().is_none());
        assert!(!store
            .delete_orphaned_identity(account, &other.identity_public_key)
            .unwrap());
    }

    #[test]
    fn orphan_cleanup_preserves_local_conversations_until_confirmed_delete() {
        let store = IdentityStore::in_memory().unwrap();
        let other_store = IdentityStore::in_memory().unwrap();
        let account = "alice@a.example";
        let old = store.create_first_device(account, now_seconds()).unwrap();
        let other = other_store
            .create_first_device(account, now_seconds())
            .unwrap();
        store
            .save_conversation(account, "bob@b.example", b"group", Some("bob@b.example"))
            .unwrap();

        assert!(!store
            .delete_orphaned_identity(account, &other.identity_public_key)
            .unwrap());
        assert_eq!(
            store.load(account).unwrap().unwrap().device_id,
            old.device_id
        );
        assert!(store.delete_identity(account).unwrap());
        assert!(store.load(account).unwrap().is_none());
        assert!(store.conversations(account).unwrap().is_empty());
        assert!(!store.delete_identity(account).unwrap());
    }

    #[test]
    fn confirmed_identity_delete_preserves_independent_mail_state() {
        let store = IdentityStore::in_memory().unwrap();
        let other_store = IdentityStore::in_memory().unwrap();
        let account = "alice@a.example";
        store.create_first_device(account, now_seconds()).unwrap();
        let other = other_store
            .create_first_device(account, now_seconds())
            .unwrap();
        store.save_mail_key(account, "mail-secret").unwrap();

        assert!(!store
            .delete_orphaned_identity(account, &other.identity_public_key)
            .unwrap());
        assert!(store.delete_identity(account).unwrap());
        assert_eq!(
            store.load_mail_key(account).unwrap().as_deref(),
            Some("mail-secret")
        );
    }
}
