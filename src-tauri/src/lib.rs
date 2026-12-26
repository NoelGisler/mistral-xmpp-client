mod connection;
mod storage;
mod mls;

use connection::{ConnectionManager, ConnectOptions};
use storage::{TokenStore, SessionToken};
use mls::MlsState;
use tauri::Manager;

struct AppState {
    connections: Arc<ConnectionManager>,
    tokens: Arc<TokenStore>,
    mls: Arc<MlsState>,
}

use std::sync::Arc;

#[tauri::command]
async fn xmpp_connect(
    state: tauri::State<'_, AppState>,
    opts: ConnectOptions,
) -> Result<String, String> {
    state.connections.connect(opts).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn xmpp_send(
    state: tauri::State<'_, AppState>,
    connection_id: String,
    data: String,
) -> Result<(), String> {
    state.connections.send(&connection_id, &data).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn xmpp_disconnect(
    state: tauri::State<'_, AppState>,
    connection_id: String,
) -> Result<(), String> {
    state.connections.disconnect(&connection_id).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn token_get(
    state: tauri::State<'_, AppState>,
    key: String,
) -> Result<Option<SessionToken>, String> {
    Ok(state.tokens.get(&key).await)
}

#[tauri::command]
async fn token_set(
    state: tauri::State<'_, AppState>,
    key: String,
    token: SessionToken,
) -> Result<(), String> {
    state.tokens.set(&key, token).await;
    Ok(())
}

#[tauri::command]
async fn token_update(
    state: tauri::State<'_, AppState>,
    key: String,
    patch: serde_json::Value,
) -> Result<(), String> {
    state.tokens.update(&key, |t| {
        if let Ok(p) = serde_json::from_value::<SessionToken>(patch) {
            if p.sm_id.is_some() { t.sm_id = p.sm_id; }
            if p.sm_last_handled.is_some() { t.sm_last_handled = p.sm_last_handled; }
            if p.sm_last_sent.is_some() { t.sm_last_sent = p.sm_last_sent; }
            if p.auth_token.is_some() { t.auth_token = p.auth_token; }
            if p.bound_resource.is_some() { t.bound_resource = p.bound_resource; }
            if p.bare_jid.is_some() { t.bare_jid = p.bare_jid; }
            if p.mls_identity_seed.is_some() { t.mls_identity_seed = p.mls_identity_seed; }
            if p.mls_device_id.is_some() { t.mls_device_id = p.mls_device_id; }
            if p.mls_signature_seed.is_some() { t.mls_signature_seed = p.mls_signature_seed; }
            for (k, v) in p.extensions {
                t.extensions.insert(k, v);
            }
        }
    }).await;
    Ok(())
}

#[tauri::command]
async fn token_delete(
    state: tauri::State<'_, AppState>,
    key: String,
) -> Result<(), String> {
    state.tokens.delete(&key).await;
    Ok(())
}

// ─── MLS Commands ────────────────────────────────────────────────

#[tauri::command]
async fn mls_init_identity(
    state: tauri::State<'_, AppState>,
    bare_jid: String,
) -> Result<String, String> {
    state.mls.init_identity(&bare_jid).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn mls_get_signature_public_key(
    state: tauri::State<'_, AppState>,
) -> Result<String, String> {
    state.mls.get_signature_public_key().await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn mls_generate_key_package(
    state: tauri::State<'_, AppState>,
    last_resort: bool,
) -> Result<mls::KeyPackageResult, String> {
    state.mls.generate_key_package(last_resort).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn mls_create_group(
    state: tauri::State<'_, AppState>,
    conversation_jid: String,
) -> Result<mls::CreateGroupResult, String> {
    state.mls.create_group(&conversation_jid).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn mls_process_welcome(
    state: tauri::State<'_, AppState>,
    conversation_jid: String,
    welcome_b64: String,
    ratchet_tree_b64: Option<String>,
) -> Result<(), String> {
    state.mls.process_welcome(&conversation_jid, &welcome_b64, ratchet_tree_b64.as_deref())
        .await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn mls_commit_to_pending_proposals(
    state: tauri::State<'_, AppState>,
    conversation_jid: String,
) -> Result<mls::CommitResult, String> {
    state.mls.commit_to_pending_proposals(&conversation_jid).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn mls_process_message(
    state: tauri::State<'_, AppState>,
    conversation_jid: String,
    message_b64: String,
) -> Result<mls::ProcessMessageResult, String> {
    state.mls.process_message(&conversation_jid, &message_b64).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn mls_join_by_external_commit(
    state: tauri::State<'_, AppState>,
    conversation_jid: String,
    group_info_b64: String,
    tree_b64: Option<String>,
) -> Result<mls::CommitResult, String> {
    state.mls.join_by_external_commit(&conversation_jid, &group_info_b64, tree_b64.as_deref())
        .await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn mls_encrypt_message(
    state: tauri::State<'_, AppState>,
    conversation_jid: String,
    plaintext_b64: String,
    aad_b64: String,
) -> Result<mls::EncryptResult, String> {
    state.mls.encrypt_message(&conversation_jid, &plaintext_b64, &aad_b64)
        .await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn mls_decrypt_message(
    state: tauri::State<'_, AppState>,
    conversation_jid: String,
    ciphertext_b64: String,
    aad_b64: String,
) -> Result<mls::DecryptResult, String> {
    state.mls.decrypt_message(&conversation_jid, &ciphertext_b64, &aad_b64)
        .await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn mls_export_ratchet_tree(
    state: tauri::State<'_, AppState>,
    conversation_jid: String,
) -> Result<String, String> {
    state.mls.export_ratchet_tree(&conversation_jid).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn mls_get_epoch(
    state: tauri::State<'_, AppState>,
    conversation_jid: String,
) -> Result<u64, String> {
    state.mls.get_epoch(&conversation_jid).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn mls_get_members(
    state: tauri::State<'_, AppState>,
    conversation_jid: String,
) -> Result<Vec<mls::MlsMemberInfo>, String> {
    state.mls.get_members(&conversation_jid).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn mls_has_group(
    state: tauri::State<'_, AppState>,
    conversation_jid: String,
) -> Result<bool, String> {
    Ok(state.mls.has_group(&conversation_jid).await)
}

#[tauri::command]
async fn mls_remove_group(
    state: tauri::State<'_, AppState>,
    conversation_jid: String,
) -> Result<(), String> {
    state.mls.remove_group(&conversation_jid).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn mls_get_pending_proposal_count(
    state: tauri::State<'_, AppState>,
    conversation_jid: String,
) -> Result<usize, String> {
    state.mls.get_pending_proposal_count(&conversation_jid).await.map_err(|e| e.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let conn_mgr = Arc::new(ConnectionManager::new(app.handle().clone()));
            let token_store = Arc::new(TokenStore::new());
            let mls_state = Arc::new(MlsState::new());
            app.manage(AppState {
                connections: conn_mgr,
                tokens: token_store,
                mls: mls_state,
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            xmpp_connect,
            xmpp_send,
            xmpp_disconnect,
            token_get,
            token_set,
            token_update,
            token_delete,
            mls_init_identity,
            mls_get_signature_public_key,
            mls_generate_key_package,
            mls_create_group,
            mls_process_welcome,
            mls_commit_to_pending_proposals,
            mls_process_message,
            mls_join_by_external_commit,
            mls_encrypt_message,
            mls_decrypt_message,
            mls_export_ratchet_tree,
            mls_get_epoch,
            mls_get_members,
            mls_has_group,
            mls_remove_group,
            mls_get_pending_proposal_count,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
