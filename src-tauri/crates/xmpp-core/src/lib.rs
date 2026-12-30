pub mod backup;
pub mod discovery;
pub mod identity;
mod identity_link;
mod identity_reset;
pub mod mls;
pub mod protocol;
pub mod provider;
pub mod transport;

pub use backup::{decrypt_backup, encrypt_backup};
pub use discovery::{autodetect, DetectedConnection};
pub use identity::{DeviceIdentity, IdentityStore, LinkCommitment, LinkNumber, PendingLinkData};
pub use mls::{CommitData, GroupData, KeyPackageData, MlsEngine, ProcessedData};
pub use protocol::{
    ConversationType, DeviceCertificate, DeviceCertificateTbs, LinkedDevice, MailCertificate,
    MailCertificateTbs, StanzaBinding, XmppConversation,
};
pub use provider::{JsonCodec, MlsProvider};
pub use transport::{DirectTlsManager, DirectTlsReadResult};

pub const MLS_CIPHERSUITE: openmls::prelude::Ciphersuite =
    openmls::prelude::Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
pub const MLS_NAMESPACE: &str = "urn:xmpp:mls:0";
pub const DEVICE_CERTIFICATE_EXTENSION: u16 = 0xF5A1;
pub const XMPP_CONVERSATION_EXTENSION: u16 = 0xF5A0;

#[cfg(test)]
mod send_tests {
    #[test]
    fn engine_can_be_guarded_by_a_mutex() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}
        assert_send::<crate::MlsEngine>();
        assert_sync::<std::sync::Mutex<crate::MlsEngine>>();
    }
}
