mod logging;

use std::{
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use tauri::Manager;
use xmpp_core::{
    autodetect, decrypt_backup, encrypt_backup, CommitData, DetectedConnection, DeviceIdentity,
    DirectTlsManager, DirectTlsReadResult, GroupData, IdentityStore, KeyPackageData, MlsEngine,
    PendingLinkData, ProcessedData,
};

struct AppState {
    mls: Mutex<MlsEngine>,
    transport: DirectTlsManager,
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let directory = app.path().app_data_dir()?;
            std::fs::create_dir_all(&directory)?;
            let log_dir = app
                .path()
                .app_log_dir()
                .unwrap_or_else(|_| directory.clone());
            logging::init(log_dir, Some(app.handle().clone()));
            let default_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                log::error!("PANIC: {info}");
                default_hook(info);
            }));
            let identities = IdentityStore::open(&directory.join("xmpp-mls.sqlite3"))?;
            app.manage(AppState {
                mls: Mutex::new(MlsEngine::new(identities)?),
                transport: DirectTlsManager::new(),
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            logging_status,
            logging_write,
            direct_tls_autodetect,
            direct_tls_connect,
            direct_tls_write,
            direct_tls_read,
            direct_tls_close,
            mls_identity,
            mls_initialize,
            mls_begin_link,
            mls_pending_link,
            mls_reveal_link,
            mls_link_number,
            mls_complete_link,
            mls_begin_approval,
            mls_approve_link,
            mls_prepare_reset,
            mls_pending_reset,
            mls_commit_reset,
            mls_abort_reset,
            mls_delete_identity,
            mls_delete_orphaned_identity,
            mls_generate_key_package,
            mls_create_group,
            mls_join_welcome,
            mls_external_commit,
            mls_commit_pending,
            mls_commit_with_adds,
            mls_abort_pending_commit,
            mls_confirm_commit,
            mls_pending_tree,
            mls_has_pending_proposals,
            mls_process_application,
            mls_process_message,
            mls_encrypt_application,
            mls_group_state,
            mls_create_mail_group,
            mls_export_topic_key,
            mls_export_pending_topic_key,
            mls_store_proposal,
            mls_mail_create_group_info,
            mls_create_mail_certificate,
            mls_identity_public_key,
            mail_key_load,
            mail_key_save,
            recovery_code_load,
            recovery_code_save,
            mail_cursor_load,
            mail_cursor_save,
            app_data_load,
            app_data_save,
            app_data_delete,
            app_data_list,
            backup_encrypt,
            backup_decrypt,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[tauri::command]
fn logging_status() -> String {
    logging::log_file_path()
}

#[tauri::command]
fn logging_write(level: String, message: String) {
    logging::write_frontend(&level, &message);
}

#[tauri::command]
async fn direct_tls_autodetect(domain: String) -> Result<DetectedConnection, String> {
    log::info!("autodetect started for domain={domain}");
    let result = autodetect(&domain).await;
    match &result {
        Ok(detected) => log::info!(
            "autodetect resolved host={} port={} source={}",
            detected.host,
            detected.port,
            detected.source
        ),
        Err(error) => log::error!("autodetect failed: {error:#}"),
    }
    result.map_err(error_string)
}

#[tauri::command]
async fn direct_tls_connect(
    state: tauri::State<'_, AppState>,
    host: String,
    port: u16,
    server_name: String,
    ca_certificate_pem: Option<String>,
) -> Result<u64, String> {
    log::info!("direct TLS connect started for {host}:{port}, SNI={server_name}");
    let result = state
        .transport
        .connect(&host, port, &server_name, ca_certificate_pem.as_deref())
        .await;
    match &result {
        Ok(id) => log::info!("direct TLS connected, connection={id}"),
        Err(error) => log::error!("direct TLS connect failed: {error:#}"),
    }
    result.map_err(error_string)
}

#[tauri::command]
async fn direct_tls_write(
    state: tauri::State<'_, AppState>,
    id: u64,
    data: String,
) -> Result<(), String> {
    state
        .transport
        .write(id, data.as_bytes())
        .await
        .map_err(error_string)
}

#[tauri::command]
async fn direct_tls_read(
    state: tauri::State<'_, AppState>,
    id: u64,
    max_bytes: Option<usize>,
) -> Result<DirectTlsReadResult, String> {
    state
        .transport
        .read(id, max_bytes.unwrap_or(65_536))
        .await
        .map_err(error_string)
}

#[tauri::command]
async fn direct_tls_close(state: tauri::State<'_, AppState>, id: u64) -> Result<(), String> {
    state.transport.close(id).await.map_err(error_string)
}

#[tauri::command]
fn mls_identity(
    state: tauri::State<'_, AppState>,
    account: String,
) -> Result<Option<DeviceIdentity>, String> {
    with_mls(&state, |mls| mls.identities().load(&account))
}

#[tauri::command]
fn mls_initialize(
    state: tauri::State<'_, AppState>,
    account: String,
) -> Result<DeviceIdentity, String> {
    with_mls(&state, |mls| {
        if let Some(identity) = mls.identities().load(&account)? {
            return Ok(identity);
        }
        mls.create_identity(&account, now_seconds())
    })
}

#[tauri::command]
fn mls_begin_link(
    state: tauri::State<'_, AppState>,
    account: String,
) -> Result<PendingLinkData, String> {
    with_mls(&state, |mls| mls.identities().begin_link(&account))
}

#[tauri::command]
fn mls_pending_link(
    state: tauri::State<'_, AppState>,
    account: String,
) -> Result<Option<PendingLinkData>, String> {
    with_mls(&state, |mls| mls.identities().pending_link(&account))
}

#[tauri::command]
fn mls_reveal_link(state: tauri::State<'_, AppState>, account: String) -> Result<String, String> {
    with_mls(&state, |mls| mls.identities().reveal_link_nonce(&account))
}

#[tauri::command]
fn mls_link_number(
    state: tauri::State<'_, AppState>,
    account: String,
    identity_key: String,
    existing_nonce: String,
) -> Result<String, String> {
    with_mls(&state, |mls| {
        mls.identities()
            .pending_link_number(&account, &identity_key, &existing_nonce)
    })
}

#[tauri::command]
fn mls_complete_link(
    state: tauri::State<'_, AppState>,
    account: String,
    certificate: String,
    expected_identity_key: String,
) -> Result<DeviceIdentity, String> {
    with_mls(&state, |mls| {
        mls.identities()
            .complete_link(&account, &certificate, &expected_identity_key)
    })
}

#[tauri::command]
fn mls_begin_approval(
    state: tauri::State<'_, AppState>,
    account: String,
    device_id: String,
    signature_key: String,
    signature_scheme: String,
    commitment: String,
) -> Result<String, String> {
    with_mls(&state, |mls| {
        mls.identities().begin_link_approval(
            &account,
            &device_id,
            &signature_key,
            &signature_scheme,
            &commitment,
        )
    })
}

#[tauri::command]
fn mls_approve_link(
    state: tauri::State<'_, AppState>,
    account: String,
    device_id: String,
    new_nonce: String,
    entered_code: String,
) -> Result<String, String> {
    with_mls(&state, |mls| {
        mls.identities()
            .approve_link(&account, &device_id, &new_nonce, &entered_code)
    })
}

#[tauri::command]
fn mls_prepare_reset(
    state: tauri::State<'_, AppState>,
    account: String,
) -> Result<DeviceIdentity, String> {
    with_mls(&state, |mls| {
        mls.prepare_identity_reset(&account, now_seconds())
    })
}

#[tauri::command]
fn mls_pending_reset(
    state: tauri::State<'_, AppState>,
    account: String,
) -> Result<Option<DeviceIdentity>, String> {
    with_mls(&state, |mls| {
        mls.identities().pending_identity_reset(&account)
    })
}

#[tauri::command]
fn mls_commit_reset(
    state: tauri::State<'_, AppState>,
    account: String,
    expected_identity_key: Option<String>,
) -> Result<DeviceIdentity, String> {
    with_mls(&state, |mls| {
        mls.commit_identity_reset(&account, expected_identity_key.as_deref())
    })
}

#[tauri::command]
fn mls_abort_reset(state: tauri::State<'_, AppState>, account: String) -> Result<bool, String> {
    with_mls(&state, |mls| mls.abort_identity_reset(&account))
}

#[tauri::command]
fn mls_delete_identity(state: tauri::State<'_, AppState>, account: String) -> Result<bool, String> {
    with_mls(&state, |mls| mls.delete_identity(&account))
}

#[tauri::command]
fn mls_delete_orphaned_identity(
    state: tauri::State<'_, AppState>,
    account: String,
    server_identity_key: String,
) -> Result<bool, String> {
    with_mls(&state, |mls| {
        mls.delete_orphaned_identity(&account, &server_identity_key)
    })
}

#[tauri::command]
fn mls_generate_key_package(
    state: tauri::State<'_, AppState>,
    account: String,
    last_resort: Option<bool>,
) -> Result<KeyPackageData, String> {
    with_mls(&state, |mls| {
        mls.generate_key_package(&account, last_resort.unwrap_or(false))
    })
}

#[tauri::command]
fn mls_create_group(
    state: tauri::State<'_, AppState>,
    account: String,
    conversation_jid: String,
    group_id: String,
    extensions: String,
    direct_peer: Option<String>,
) -> Result<GroupData, String> {
    let group_id = decode_base64(&group_id)?;
    let extensions = decode_base64(&extensions)?;
    with_mls(&state, |mls| {
        mls.create_group(
            &account,
            &conversation_jid,
            &group_id,
            &extensions,
            direct_peer.as_deref(),
        )
    })
}

#[tauri::command]
fn mls_join_welcome(
    state: tauri::State<'_, AppState>,
    account: String,
    conversation_jid: String,
    welcome: String,
    tree: Option<String>,
    direct_peer: Option<String>,
) -> Result<GroupData, String> {
    with_mls(&state, |mls| {
        mls.join_welcome(
            &account,
            &conversation_jid,
            &welcome,
            tree.as_deref(),
            direct_peer.as_deref(),
        )
    })
}

#[tauri::command]
fn mls_external_commit(
    state: tauri::State<'_, AppState>,
    account: String,
    conversation_jid: String,
    group_info: String,
    tree: Option<String>,
    direct_peer: Option<String>,
) -> Result<(GroupData, CommitData), String> {
    with_mls(&state, |mls| {
        mls.external_commit(
            &account,
            &conversation_jid,
            &group_info,
            tree.as_deref(),
            direct_peer.as_deref(),
        )
    })
}

#[tauri::command]
fn mls_commit_pending(
    state: tauri::State<'_, AppState>,
    account: String,
    conversation_jid: String,
) -> Result<CommitData, String> {
    with_mls(&state, |mls| {
        mls.commit_pending(&account, &conversation_jid)
    })
}

#[tauri::command]
fn mls_commit_with_adds(
    state: tauri::State<'_, AppState>,
    account: String,
    conversation_jid: String,
    key_packages: Vec<String>,
) -> Result<CommitData, String> {
    with_mls(&state, |mls| {
        mls.commit_with_adds(&account, &conversation_jid, &key_packages)
    })
}

#[tauri::command]
fn mls_abort_pending_commit(
    state: tauri::State<'_, AppState>,
    account: String,
    conversation_jid: String,
) -> Result<(), String> {
    with_mls(&state, |mls| {
        mls.abort_pending_commit(&account, &conversation_jid)
    })
}

#[tauri::command]
fn mls_confirm_commit(
    state: tauri::State<'_, AppState>,
    account: String,
    conversation_jid: String,
    expected_epoch: u64,
) -> Result<GroupData, String> {
    with_mls(&state, |mls| {
        mls.confirm_commit(&account, &conversation_jid, expected_epoch)
    })
}

#[tauri::command]
fn mls_pending_tree(
    state: tauri::State<'_, AppState>,
    account: String,
    conversation_jid: String,
) -> Result<Option<String>, String> {
    with_mls(&state, |mls| mls.pending_tree(&account, &conversation_jid))
}

#[tauri::command]
fn mls_has_pending_proposals(
    state: tauri::State<'_, AppState>,
    account: String,
    conversation_jid: String,
) -> Result<bool, String> {
    with_mls(&state, |mls| {
        mls.has_pending_proposals(&account, &conversation_jid)
    })
}

#[tauri::command]
fn mls_process_application(
    state: tauri::State<'_, AppState>,
    account: String,
    conversation_jid: String,
    encoded: String,
    stanza_id: String,
) -> Result<ProcessedData, String> {
    with_mls(&state, |mls| {
        mls.process_application(&account, &conversation_jid, &encoded, &stanza_id)
    })
}

#[tauri::command]
fn mls_process_message(
    state: tauri::State<'_, AppState>,
    account: String,
    conversation_jid: String,
    encoded: String,
    stanza_id: String,
    sender_device: String,
) -> Result<ProcessedData, String> {
    with_mls(&state, |mls| {
        mls.process_message(
            &account,
            &conversation_jid,
            &encoded,
            &stanza_id,
            &sender_device,
        )
    })
}

#[tauri::command]
fn mls_encrypt_application(
    state: tauri::State<'_, AppState>,
    account: String,
    conversation_jid: String,
    envelope_xml: String,
    stanza_id: String,
) -> Result<String, String> {
    with_mls(&state, |mls| {
        mls.encrypt_application(&account, &conversation_jid, &envelope_xml, &stanza_id)
    })
}

#[tauri::command]
fn mls_group_state(
    state: tauri::State<'_, AppState>,
    account: String,
    conversation_jid: String,
) -> Result<GroupData, String> {
    with_mls(&state, |mls| mls.group_state(&conversation_jid, &account))
}

#[tauri::command]
fn mls_export_topic_key(
    state: tauri::State<'_, AppState>,
    account: String,
    conversation_jid: String,
) -> Result<String, String> {
    with_mls(&state, |mls| mls.export_topic_key(&account, &conversation_jid))
}

#[tauri::command]
fn mls_export_pending_topic_key(
    state: tauri::State<'_, AppState>,
    account: String,
    conversation_jid: String,
) -> Result<String, String> {
    with_mls(&state, |mls| {
        mls.export_pending_topic_key(&account, &conversation_jid)
    })
}

#[tauri::command]
fn mls_store_proposal(
    state: tauri::State<'_, AppState>,
    account: String,
    conversation_jid: String,
    proposal: String,
) -> Result<(), String> {
    with_mls(&state, |mls| {
        mls.store_proposal(&account, &conversation_jid, &proposal)
    })
}

#[tauri::command]
fn mls_mail_create_group_info(
    state: tauri::State<'_, AppState>,
    account: String,
    conversation_jid: String,
) -> Result<String, String> {
    with_mls(&state, |mls| {
        mls.mail_create_group_info(&account, &conversation_jid)
    })
}

#[tauri::command]
fn mls_create_mail_group(
    state: tauri::State<'_, AppState>,
    account: String,
    conversation_jid: String,
    group_id: String,
) -> Result<GroupData, String> {
    let group_id_bytes = decode_base64(&group_id)?;
    with_mls(&state, |mls| {
        mls.create_mail_group(&account, &conversation_jid, &group_id_bytes)
    })
}

#[tauri::command]
fn mls_create_mail_certificate(
    state: tauri::State<'_, AppState>,
    account: String,
    mail_signature_key: String,
    not_before: u64,
) -> Result<String, String> {
    let key_bytes = decode_base64(&mail_signature_key)?;
    let key: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| "mail signature key must be 32 bytes".to_owned())?;
    with_mls(&state, |mls| {
        mls.create_mail_certificate(&account, &key, not_before)
    })
}

#[tauri::command]
fn mls_identity_public_key(
    state: tauri::State<'_, AppState>,
    account: String,
) -> Result<String, String> {
    with_mls(&state, |mls| mls.identity_public_key(&account))
}

#[tauri::command]
fn mail_key_load(
    state: tauri::State<'_, AppState>,
    account: String,
) -> Result<Option<String>, String> {
    with_mls(&state, |mls| mls.identities().load_mail_key(&account))
}

#[tauri::command]
fn mail_key_save(
    state: tauri::State<'_, AppState>,
    account: String,
    private_key: String,
) -> Result<(), String> {
    with_mls(&state, |mls| {
        mls.identities().save_mail_key(&account, &private_key)
    })
}

#[tauri::command]
fn recovery_code_load(
    state: tauri::State<'_, AppState>,
    account: String,
) -> Result<Option<String>, String> {
    with_mls(&state, |mls| mls.identities().load_recovery_code(&account))
}

#[tauri::command]
fn recovery_code_save(
    state: tauri::State<'_, AppState>,
    account: String,
    recovery_code: String,
) -> Result<(), String> {
    with_mls(&state, |mls| {
        mls.identities()
            .save_recovery_code(&account, &recovery_code)
    })
}

#[tauri::command]
fn mail_cursor_load(
    state: tauri::State<'_, AppState>,
    account: String,
) -> Result<Option<String>, String> {
    with_mls(&state, |mls| mls.identities().load_mailbox_cursor(&account))
}

#[tauri::command]
fn mail_cursor_save(
    state: tauri::State<'_, AppState>,
    account: String,
    cursor: String,
) -> Result<(), String> {
    with_mls(&state, |mls| {
        mls.identities().save_mailbox_cursor(&account, &cursor)
    })
}

#[tauri::command]
fn app_data_load(
    state: tauri::State<'_, AppState>,
    account: String,
    data_key: String,
) -> Result<Option<String>, String> {
    with_mls(&state, |mls| mls.identities().load_app_data(&account, &data_key))
}

#[tauri::command]
fn app_data_save(
    state: tauri::State<'_, AppState>,
    account: String,
    data_key: String,
    value: String,
) -> Result<(), String> {
    with_mls(&state, |mls| {
        mls.identities().save_app_data(&account, &data_key, &value)
    })
}

#[tauri::command]
fn app_data_delete(
    state: tauri::State<'_, AppState>,
    account: String,
    data_key: String,
) -> Result<bool, String> {
    with_mls(&state, |mls| mls.identities().delete_app_data(&account, &data_key))
}

#[tauri::command]
fn app_data_list(
    state: tauri::State<'_, AppState>,
    account: String,
    prefix: String,
) -> Result<Vec<(String, String)>, String> {
    with_mls(&state, |mls| mls.identities().list_app_data(&account, &prefix))
}

#[tauri::command]
fn backup_encrypt(plaintext: String, passphrase: String) -> Result<String, String> {
    let plaintext = decode_base64(&plaintext)?;
    let encrypted = encrypt_backup(&plaintext, &passphrase).map_err(error_string)?;
    Ok(BASE64.encode(encrypted))
}

#[tauri::command]
fn backup_decrypt(encrypted: String, passphrase: String) -> Result<String, String> {
    let encrypted = decode_base64(&encrypted)?;
    let plaintext = decrypt_backup(&encrypted, &passphrase).map_err(error_string)?;
    Ok(BASE64.encode(plaintext))
}

fn with_mls<T>(
    state: &tauri::State<'_, AppState>,
    operation: impl FnOnce(&mut MlsEngine) -> anyhow::Result<T>,
) -> Result<T, String> {
    let mut mls = state
        .mls
        .lock()
        .map_err(|_| "MLS state lock poisoned".to_owned())?;
    operation(&mut mls).map_err(error_string)
}

fn decode_base64(value: &str) -> Result<Vec<u8>, String> {
    BASE64.decode(value).map_err(error_string)
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn error_string(error: impl std::fmt::Display) -> String {
    error.to_string()
}
