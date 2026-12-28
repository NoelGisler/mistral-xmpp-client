use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use openmls::prelude::SignatureScheme;
use openmls_basic_credential::SignatureKeyPair;
use openmls_traits::OpenMlsProvider;
use rusqlite::OptionalExtension;
use tls_codec::{Deserialize as _, Serialize as _};

use crate::{
    identity::{
        issue_certificate, link_commitment, link_number, normalize_account, now_seconds,
        random_bytes, verify_certificate,
    },
    protocol::{DeviceCertificate, DeviceCertificateTbs, LinkedDevice},
    DeviceIdentity, IdentityStore, PendingLinkData,
};

const LINK_TIMEOUT_SECONDS: u64 = 10 * 60;
const ED25519_SCHEME: &str = "0x0807";

struct PendingLinkRow {
    device_id: [u8; 16],
    signature_public: Vec<u8>,
    linked_device: LinkedDevice,
    nonce: Vec<u8>,
    commitment: [u8; 32],
    created_at: u64,
    revealed: bool,
    completed: bool,
}

struct LinkApprovalRow {
    linked_device: LinkedDevice,
    commitment: [u8; 32],
    existing_nonce: Vec<u8>,
    created_at: u64,
    completed: bool,
}

impl IdentityStore {
    pub fn begin_link(&self, account: &str) -> Result<PendingLinkData> {
        let account = normalize_account(account)?;
        if self.load(&account)?.is_some() {
            bail!("identity already exists for {account}");
        }
        let previous = self.pending_link_row(&account)?;
        let device = SignatureKeyPair::generate(self.provider.crypto(), SignatureScheme::ED25519)
            .context("generate link device key")?;
        let device_id = random_bytes::<16>(self.provider.crypto())?;
        let linked_device = LinkedDevice {
            account: account.as_bytes().to_vec().into(),
            device_id,
            signature_scheme: SignatureScheme::ED25519,
            signature_key: device.to_public_vec().into(),
        };
        let nonce = random_bytes::<32>(self.provider.crypto())?;
        let commitment = link_commitment(&linked_device, &nonce)?;
        let created_at = now_seconds();
        device.store(self.provider.storage())?;
        self.provider.connection().execute(
            "INSERT OR REPLACE INTO xmpp_pending_link
             (account, device_id, signature_public, linked_device, nonce, commitment, created_at, revealed, completed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, 0)",
            rusqlite::params![
                account,
                device_id.as_slice(),
                device.to_public_vec(),
                linked_device.tls_serialize_detached()?,
                nonce.as_slice(),
                commitment.as_slice(),
                created_at as i64,
            ],
        )?;
        if let Some(previous) = previous {
            let _ = SignatureKeyPair::delete(
                self.provider.storage(),
                &previous.signature_public,
                SignatureScheme::ED25519,
            );
        }
        Ok(PendingLinkData {
            account,
            device_id: hex::encode(device_id),
            signature_public_key: BASE64.encode(device.to_public_vec()),
            commitment: BASE64.encode(commitment),
            created_at,
        })
    }

    pub fn pending_link(&self, account: &str) -> Result<Option<PendingLinkData>> {
        let account = normalize_account(account)?;
        let Some(row) = self.pending_link_row(&account)? else {
            return Ok(None);
        };
        if row.completed {
            return Ok(None);
        }
        Ok(Some(PendingLinkData {
            account,
            device_id: hex::encode(row.device_id),
            signature_public_key: BASE64.encode(row.signature_public),
            commitment: BASE64.encode(row.commitment),
            created_at: row.created_at,
        }))
    }

    pub fn reveal_link_nonce(&self, account: &str) -> Result<String> {
        let account = normalize_account(account)?;
        let row = self
            .pending_link_row(&account)?
            .ok_or_else(|| anyhow!("pending link is missing"))?;
        ensure_pending(row.created_at, row.completed, now_seconds())?;
        if row.revealed {
            bail!("link nonce was already revealed");
        }
        let updated = self.provider.connection().execute(
            "UPDATE xmpp_pending_link SET revealed = 1
             WHERE account = ?1 AND revealed = 0 AND completed = 0",
            [&account],
        )?;
        if updated != 1 {
            bail!("link nonce was already revealed");
        }
        Ok(BASE64.encode(row.nonce))
    }

    pub fn pending_link_number(
        &self,
        account: &str,
        identity_key: &str,
        existing_nonce: &str,
    ) -> Result<String> {
        let account = normalize_account(account)?;
        let row = self
            .pending_link_row(&account)?
            .ok_or_else(|| anyhow!("pending link is missing"))?;
        ensure_pending(row.created_at, row.completed, now_seconds())?;
        if !row.revealed {
            bail!("link nonce has not been revealed");
        }
        let identity_key = decode_array::<32>(identity_key, "identity key")?;
        let existing_nonce = BASE64.decode(existing_nonce)?;
        Ok(link_number(
            &row.linked_device,
            &identity_key,
            &row.nonce,
            &existing_nonce,
        )?
        .formatted())
    }

    pub fn complete_link(
        &self,
        account: &str,
        certificate: &str,
        expected_identity_key: &str,
    ) -> Result<DeviceIdentity> {
        let account = normalize_account(account)?;
        let row = self
            .pending_link_row(&account)?
            .ok_or_else(|| anyhow!("pending link is missing"))?;
        ensure_pending(row.created_at, row.completed, now_seconds())?;
        if !row.revealed {
            bail!("link nonce has not been revealed");
        }
        if self.load(&account)?.is_some() {
            bail!("identity already exists for {account}");
        }
        let certificate_bytes = BASE64.decode(certificate)?;
        let certificate_struct =
            DeviceCertificate::tls_deserialize(&mut certificate_bytes.as_slice())?;
        verify_certificate(&certificate_struct, self.provider.crypto(), now_seconds())?;
        let expected_identity = decode_array::<32>(expected_identity_key, "identity key")?;
        if certificate_struct.tbs.account.as_slice() != account.as_bytes()
            || certificate_struct.tbs.device_id != row.device_id
            || certificate_struct.tbs.signature_scheme != SignatureScheme::ED25519
            || certificate_struct.tbs.signature_key.as_slice() != row.signature_public
            || certificate_struct.tbs.identity_key != expected_identity
        {
            bail!("link certificate does not match the pending device");
        }
        let created_at = now_seconds();
        let transaction = self.provider.connection().unchecked_transaction()?;
        transaction.execute(
            "INSERT INTO xmpp_identity
             (account, device_id, identity_public, signature_public, certificate, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                account,
                row.device_id.as_slice(),
                expected_identity.as_slice(),
                row.signature_public,
                certificate_bytes,
                created_at as i64,
            ],
        )?;
        transaction.execute(
            "UPDATE xmpp_pending_link SET completed = 1, nonce = x'' WHERE account = ?1",
            [&account],
        )?;
        transaction.commit()?;
        Ok(DeviceIdentity {
            account,
            device_id: hex::encode(row.device_id),
            identity_public_key: BASE64.encode(expected_identity),
            signature_public_key: BASE64.encode(row.signature_public),
            certificate: BASE64.encode(certificate_bytes),
        })
    }

    pub fn begin_link_approval(
        &self,
        account: &str,
        device_id: &str,
        signature_key: &str,
        signature_scheme: &str,
        commitment: &str,
    ) -> Result<String> {
        let account = normalize_account(account)?;
        let local = self
            .load(&account)?
            .ok_or_else(|| anyhow!("local identity is missing"))?;
        self.identity_key(&account)?;
        let device_id = decode_device_id(device_id)?;
        if local.device_id == hex::encode(device_id) {
            bail!("a device cannot approve itself");
        }
        if signature_scheme != ED25519_SCHEME {
            bail!("unsupported link signature scheme");
        }
        let signature_key = decode_array::<32>(signature_key, "signature key")?;
        let commitment = decode_array::<32>(commitment, "link commitment")?;
        if self.approval_row(&account, &device_id)?.is_some() {
            bail!("confirmation was already sent for this device");
        }
        let linked_device = LinkedDevice {
            account: account.as_bytes().to_vec().into(),
            device_id,
            signature_scheme: SignatureScheme::ED25519,
            signature_key: signature_key.to_vec().into(),
        };
        let existing_nonce = random_bytes::<32>(self.provider.crypto())?;
        self.provider.connection().execute(
            "INSERT INTO xmpp_link_approvals
             (account, device_id, linked_device, commitment, existing_nonce, created_at, completed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0)",
            rusqlite::params![
                account,
                device_id.as_slice(),
                linked_device.tls_serialize_detached()?,
                commitment.as_slice(),
                existing_nonce.as_slice(),
                now_seconds() as i64,
            ],
        )?;
        Ok(BASE64.encode(existing_nonce))
    }

    pub fn approve_link(
        &self,
        account: &str,
        device_id: &str,
        new_nonce: &str,
        entered_code: &str,
    ) -> Result<String> {
        let account = normalize_account(account)?;
        let device_id = decode_device_id(device_id)?;
        let row = self
            .approval_row(&account, &device_id)?
            .ok_or_else(|| anyhow!("link approval is missing"))?;
        if row.completed {
            bail!("link approval was already used");
        }
        if !link_fresh(row.created_at, now_seconds()) {
            self.finish_approval(&account, &device_id)?;
            bail!("link exchange expired");
        }
        self.finish_approval(&account, &device_id)?;
        let new_nonce = BASE64.decode(new_nonce)?;
        if link_commitment(&row.linked_device, &new_nonce)? != row.commitment {
            bail!("link commitment mismatch; pending device must be removed");
        }
        let identity = self.identity_key(&account)?;
        let identity_public: [u8; 32] = identity
            .to_public_vec()
            .try_into()
            .map_err(|_| anyhow!("invalid identity public key length"))?;
        let expected = link_number(
            &row.linked_device,
            &identity_public,
            &new_nonce,
            &row.existing_nonce,
        )?
        .formatted();
        let entered = entered_code.trim().replace(' ', "");
        if entered.len() != 6 || !entered.bytes().all(|byte| byte.is_ascii_digit()) {
            bail!("link code must contain six digits");
        }
        if entered != expected {
            bail!("link code mismatch; pending device must be removed");
        }
        let certificate = issue_certificate(
            &DeviceCertificateTbs {
                version: 1,
                account: row.linked_device.account.clone(),
                device_id: row.linked_device.device_id,
                signature_scheme: row.linked_device.signature_scheme,
                signature_key: row.linked_device.signature_key.clone(),
                identity_key: identity_public,
                not_before: now_seconds(),
            },
            &identity,
            self.provider.crypto(),
        )?;
        Ok(BASE64.encode(certificate.tls_serialize_detached()?))
    }

    fn pending_link_row(&self, account: &str) -> Result<Option<PendingLinkRow>> {
        let raw = self.provider.connection().query_row(
            "SELECT device_id, signature_public, linked_device, nonce, commitment, created_at, revealed, completed
             FROM xmpp_pending_link WHERE account = ?1",
            [account],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, Vec<u8>>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, bool>(6)?,
                    row.get::<_, bool>(7)?,
                ))
            },
        ).optional()?;
        let Some((
            device_id,
            signature_public,
            linked_device,
            nonce,
            commitment,
            created_at,
            revealed,
            completed,
        )) = raw
        else {
            return Ok(None);
        };
        Ok(Some(PendingLinkRow {
            device_id: device_id
                .try_into()
                .map_err(|_| anyhow!("invalid stored device ID"))?,
            signature_public,
            linked_device: LinkedDevice::tls_deserialize(&mut linked_device.as_slice())?,
            nonce,
            commitment: commitment
                .try_into()
                .map_err(|_| anyhow!("invalid stored commitment"))?,
            created_at: created_at.try_into()?,
            revealed,
            completed,
        }))
    }

    fn approval_row(&self, account: &str, device_id: &[u8; 16]) -> Result<Option<LinkApprovalRow>> {
        let raw = self
            .provider
            .connection()
            .query_row(
                "SELECT linked_device, commitment, existing_nonce, created_at, completed
             FROM xmpp_link_approvals WHERE account = ?1 AND device_id = ?2",
                rusqlite::params![account, device_id.as_slice()],
                |row| {
                    Ok((
                        row.get::<_, Vec<u8>>(0)?,
                        row.get::<_, Vec<u8>>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, bool>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((linked_device, commitment, existing_nonce, created_at, completed)) = raw else {
            return Ok(None);
        };
        Ok(Some(LinkApprovalRow {
            linked_device: LinkedDevice::tls_deserialize(&mut linked_device.as_slice())?,
            commitment: commitment
                .try_into()
                .map_err(|_| anyhow!("invalid stored commitment"))?,
            existing_nonce,
            created_at: created_at.try_into()?,
            completed,
        }))
    }

    fn finish_approval(&self, account: &str, device_id: &[u8; 16]) -> Result<()> {
        self.provider.connection().execute(
            "UPDATE xmpp_link_approvals SET completed = 1, existing_nonce = x''
             WHERE account = ?1 AND device_id = ?2",
            rusqlite::params![account, device_id.as_slice()],
        )?;
        Ok(())
    }
}

fn ensure_pending(created_at: u64, completed: bool, now: u64) -> Result<()> {
    if completed {
        bail!("pending link was already completed");
    }
    if !link_fresh(created_at, now) {
        bail!("link exchange expired");
    }
    Ok(())
}

fn link_fresh(created_at: u64, now: u64) -> bool {
    created_at <= now.saturating_add(60) && now.saturating_sub(created_at) <= LINK_TIMEOUT_SECONDS
}

fn decode_device_id(value: &str) -> Result<[u8; 16]> {
    if value.len() != 32
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("device ID must contain 32 lowercase hexadecimal characters");
    }
    hex::decode(value)?
        .try_into()
        .map_err(|_| anyhow!("device ID must contain 16 bytes"))
}

fn decode_array<const N: usize>(value: &str, label: &str) -> Result<[u8; N]> {
    BASE64
        .decode(value)?
        .try_into()
        .map_err(|_| anyhow!("{label} has an invalid length"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_devices_complete_the_specification_link_flow() {
        let new_device = IdentityStore::in_memory().unwrap();
        let existing_device = IdentityStore::in_memory().unwrap();
        let account = "alice@a.example";
        let existing = existing_device
            .create_first_device(account, now_seconds())
            .unwrap();
        let pending = new_device.begin_link(account).unwrap();

        let existing_nonce = existing_device
            .begin_link_approval(
                account,
                &pending.device_id,
                &pending.signature_public_key,
                ED25519_SCHEME,
                &pending.commitment,
            )
            .unwrap();
        let new_nonce = new_device.reveal_link_nonce(account).unwrap();
        assert!(new_device.reveal_link_nonce(account).is_err());
        let code = new_device
            .pending_link_number(account, &existing.identity_public_key, &existing_nonce)
            .unwrap();
        let certificate = existing_device
            .approve_link(account, &pending.device_id, &new_nonce, &code)
            .unwrap();
        let completed = new_device
            .complete_link(account, &certificate, &existing.identity_public_key)
            .unwrap();

        assert_eq!(completed.device_id, pending.device_id);
        assert_eq!(completed.identity_public_key, existing.identity_public_key);
        assert_eq!(
            new_device.load(account).unwrap().unwrap().certificate,
            certificate
        );
        assert!(new_device.identity_key(account).is_err());
        assert!(existing_device
            .approve_link(account, &pending.device_id, &new_nonce, &code)
            .is_err());
    }

    #[test]
    fn wrong_code_burns_the_approval_attempt() {
        let new_device = IdentityStore::in_memory().unwrap();
        let existing_device = IdentityStore::in_memory().unwrap();
        let account = "alice@a.example";
        let existing = existing_device
            .create_first_device(account, now_seconds())
            .unwrap();
        let pending = new_device.begin_link(account).unwrap();
        assert!(existing_device
            .begin_link_approval(
                account,
                &pending.device_id.to_uppercase(),
                &pending.signature_public_key,
                ED25519_SCHEME,
                &pending.commitment,
            )
            .is_err());
        let existing_nonce = existing_device
            .begin_link_approval(
                account,
                &pending.device_id,
                &pending.signature_public_key,
                ED25519_SCHEME,
                &pending.commitment,
            )
            .unwrap();
        let new_nonce = new_device.reveal_link_nonce(account).unwrap();
        let expected = new_device
            .pending_link_number(account, &existing.identity_public_key, &existing_nonce)
            .unwrap();
        let wrong = if expected == "000000" {
            "000001"
        } else {
            "000000"
        };

        let error = existing_device
            .approve_link(account, &pending.device_id, &new_nonce, wrong)
            .unwrap_err();
        assert!(error.to_string().contains("link code mismatch"));
        assert!(existing_device
            .approve_link(account, &pending.device_id, &new_nonce, &expected)
            .is_err());
    }
}
