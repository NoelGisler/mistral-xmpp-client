use openmls::prelude::{SignatureScheme, TlsDeserialize, TlsSerialize, TlsSize, VLBytes};
use serde::{Deserialize, Serialize};

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TlsSerialize, TlsDeserialize, TlsSize,
)]
pub struct DeviceCertificateTbs {
    pub version: u8,
    pub account: VLBytes,
    pub device_id: [u8; 16],
    pub signature_scheme: SignatureScheme,
    pub signature_key: VLBytes,
    pub identity_key: [u8; 32],
    pub not_before: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct DeviceCertificate {
    pub tbs: DeviceCertificateTbs,
    pub signature: [u8; 64],
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TlsSerialize, TlsDeserialize, TlsSize,
)]
pub struct MailCertificateTbs {
    pub version: u8,
    pub account: VLBytes,
    pub device_id: [u8; 16],
    pub mail_signature_key: [u8; 32],
    pub identity_key: [u8; 32],
    pub not_before: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserialize, TlsSize)]
pub struct MailCertificate {
    pub tbs: MailCertificateTbs,
    pub signature: [u8; 64],
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TlsSerialize, TlsDeserialize, TlsSize,
)]
pub struct LinkedDevice {
    pub account: VLBytes,
    pub device_id: [u8; 16],
    pub signature_scheme: SignatureScheme,
    pub signature_key: VLBytes,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TlsSerialize, TlsDeserialize, TlsSize,
)]
pub struct StanzaBinding {
    pub version: u8,
    pub stanza_id: VLBytes,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TlsSerialize, TlsDeserialize, TlsSize,
)]
#[repr(u8)]
pub enum ConversationType {
    Direct = 1,
    Group = 2,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TlsSerialize, TlsDeserialize, TlsSize,
)]
pub struct Address {
    pub jid: VLBytes,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TlsSerialize, TlsDeserialize, TlsSize,
)]
pub struct XmppConversation {
    pub version: u8,
    pub conversation_type: ConversationType,
    pub addresses: Vec<Address>,
}

impl XmppConversation {
    pub fn direct(accounts: &[String]) -> Self {
        let mut accounts = accounts.to_vec();
        accounts.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        accounts.dedup();
        Self::new(ConversationType::Direct, accounts)
    }

    pub fn group(jid: String) -> Self {
        Self::new(ConversationType::Group, vec![jid])
    }

    fn new(conversation_type: ConversationType, accounts: Vec<String>) -> Self {
        Self {
            version: 1,
            conversation_type,
            addresses: accounts
                .into_iter()
                .map(|jid| Address {
                    jid: jid.into_bytes().into(),
                })
                .collect(),
        }
    }

    pub fn jids(&self) -> impl Iterator<Item = &[u8]> {
        self.addresses.iter().map(|address| address.jid.as_slice())
    }
}
