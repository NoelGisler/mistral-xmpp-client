import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";

export interface DirectTlsReadResult {
  data: string;
  closed: boolean;
}

export interface DetectedConnection {
  host: string;
  port: number;
  source: string;
}

export interface LogEvent {
  level: string;
  message: string;
  target: string;
}

export interface DeviceIdentity {
  account: string;
  device_id: string;
  identity_public_key: string;
  signature_public_key: string;
  certificate: string;
}

export interface PendingLinkData {
  account: string;
  device_id: string;
  signature_public_key: string;
  commitment: string;
  created_at: number;
}

export interface KeyPackageData {
  message: string;
  hash_ref: string;
  last_resort: boolean;
}

export interface MemberData {
  account: string;
  device_id: string;
  identity_key: string;
  leaf_index: number;
}

export interface GroupData {
  group_id: string;
  epoch: number;
  group_info: string;
  members: MemberData[];
}

export interface CommitData {
  commit: string;
  welcome: string | null;
  group_info: string | null;
  epoch: number;
}

export interface ProcessedData {
  kind: "application" | "proposal" | "commit-pending" | "own-commit-pending" | "commit";
  plaintext: string | null;
  epoch: number;
  commit: CommitData | null;
  sender_account: string;
  sender_device: string;
}

export function isTauri(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

export async function nativeInvoke<T>(command: string, args: Record<string, unknown> = {}): Promise<T> {
  if (!isTauri()) {
    throw new Error("Diese Verbindung benötigt die native Tauri-Laufzeit.");
  }
  return invoke<T>(command, args);
}

export const native = {
  loggingStatus: () => nativeInvoke<string>("logging_status"),
  loggingWrite: (level: string, message: string) =>
    nativeInvoke<void>("logging_write", { level, message }),
  directTlsAutodetect: (domain: string) =>
    nativeInvoke<DetectedConnection>("direct_tls_autodetect", { domain }),
  directTlsConnect: (host: string, port: number, serverName: string, caCertificatePem?: string) =>
    nativeInvoke<number>("direct_tls_connect", {
      host,
      port,
      serverName,
      caCertificatePem: caCertificatePem ?? null,
    }),
  directTlsWrite: (id: number, data: string) =>
    nativeInvoke<void>("direct_tls_write", { id, data }),
  directTlsRead: (id: number, maxBytes = 65536) =>
    nativeInvoke<DirectTlsReadResult>("direct_tls_read", { id, maxBytes }),
  directTlsClose: (id: number) => nativeInvoke<void>("direct_tls_close", { id }),
  mlsIdentity: (account: string) => nativeInvoke<DeviceIdentity | null>("mls_identity", { account }),
  mlsInitialize: (account: string) => nativeInvoke<DeviceIdentity>("mls_initialize", { account }),
  mlsBeginLink: (account: string) => nativeInvoke<PendingLinkData>("mls_begin_link", { account }),
  mlsPendingLink: (account: string) => nativeInvoke<PendingLinkData | null>("mls_pending_link", { account }),
  mlsRevealLink: (account: string) => nativeInvoke<string>("mls_reveal_link", { account }),
  mlsLinkNumber: (account: string, identityKey: string, existingNonce: string) =>
    nativeInvoke<string>("mls_link_number", { account, identityKey, existingNonce }),
  mlsCompleteLink: (account: string, certificate: string, expectedIdentityKey: string) =>
    nativeInvoke<DeviceIdentity>("mls_complete_link", { account, certificate, expectedIdentityKey }),
  mlsBeginApproval: (account: string, deviceId: string, signatureKey: string, signatureScheme: string, commitment: string) =>
    nativeInvoke<string>("mls_begin_approval", { account, deviceId, signatureKey, signatureScheme, commitment }),
  mlsApproveLink: (account: string, deviceId: string, newNonce: string, enteredCode: string) =>
    nativeInvoke<string>("mls_approve_link", { account, deviceId, newNonce, enteredCode }),
  mlsPrepareReset: (account: string) => nativeInvoke<DeviceIdentity>("mls_prepare_reset", { account }),
  mlsPendingReset: (account: string) => nativeInvoke<DeviceIdentity | null>("mls_pending_reset", { account }),
  mlsCommitReset: (account: string, expectedIdentityKey?: string) =>
    nativeInvoke<DeviceIdentity>("mls_commit_reset", { account, expectedIdentityKey: expectedIdentityKey ?? null }),
  mlsAbortReset: (account: string) => nativeInvoke<boolean>("mls_abort_reset", { account }),
  mlsDeleteIdentity: (account: string) => nativeInvoke<boolean>("mls_delete_identity", { account }),
  mlsDeleteOrphanedIdentity: (account: string, serverIdentityKey: string) =>
    nativeInvoke<boolean>("mls_delete_orphaned_identity", { account, serverIdentityKey }),
  mlsKeyPackage: (account: string, lastResort = false) =>
    nativeInvoke<KeyPackageData>("mls_generate_key_package", { account, lastResort }),
  mlsCreateGroup: (account: string, conversationJid: string, groupId: string, extensions: string, directPeer: string | null) =>
    nativeInvoke<GroupData>("mls_create_group", { account, conversationJid, groupId, extensions, directPeer }),
  mlsJoinWelcome: (account: string, conversationJid: string, welcome: string, tree: string | null, directPeer: string | null) =>
    nativeInvoke<GroupData>("mls_join_welcome", { account, conversationJid, welcome, tree, directPeer }),
  mlsExternalCommit: (account: string, conversationJid: string, groupInfo: string, tree: string | null, directPeer: string | null) =>
    nativeInvoke<[GroupData, CommitData]>("mls_external_commit", { account, conversationJid, groupInfo, tree, directPeer }),
  mlsCommitPending: (account: string, conversationJid: string) =>
    nativeInvoke<CommitData>("mls_commit_pending", { account, conversationJid }),
  mlsCommitWithAdds: (account: string, conversationJid: string, keyPackages: string[]) =>
    nativeInvoke<CommitData>("mls_commit_with_adds", { account, conversationJid, keyPackages }),
  mlsAbortPendingCommit: (account: string, conversationJid: string) =>
    nativeInvoke<void>("mls_abort_pending_commit", { account, conversationJid }),
  mlsConfirmCommit: (account: string, conversationJid: string, expectedEpoch: number) =>
    nativeInvoke<GroupData>("mls_confirm_commit", { account, conversationJid, expectedEpoch }),
  mlsPendingTree: (account: string, conversationJid: string) =>
    nativeInvoke<string | null>("mls_pending_tree", { account, conversationJid }),
  mlsHasPendingProposals: (account: string, conversationJid: string) =>
    nativeInvoke<boolean>("mls_has_pending_proposals", { account, conversationJid }),
  mlsProcess: (account: string, conversationJid: string, encoded: string, stanzaId: string, senderDevice: string) =>
    nativeInvoke<ProcessedData>("mls_process_message", { account, conversationJid, encoded, stanzaId, senderDevice }),
  mlsProcessApplication: (account: string, conversationJid: string, encoded: string, stanzaId: string) =>
    nativeInvoke<ProcessedData>("mls_process_application", { account, conversationJid, encoded, stanzaId }),
  mlsEncrypt: (account: string, conversationJid: string, envelopeXml: string, stanzaId: string) =>
    nativeInvoke<string>("mls_encrypt_application", { account, conversationJid, envelopeXml, stanzaId }),
  mlsGroupState: (account: string, conversationJid: string) =>
    nativeInvoke<GroupData>("mls_group_state", { account, conversationJid }),
  mlsCreateMailGroup: (account: string, conversationJid: string, groupId: string) =>
    nativeInvoke<GroupData>("mls_create_mail_group", { account, conversationJid, groupId }),
  mlsExportTopicKey: (account: string, conversationJid: string) =>
    nativeInvoke<string>("mls_export_topic_key", { account, conversationJid }),
  mlsExportPendingTopicKey: (account: string, conversationJid: string) =>
    nativeInvoke<string>("mls_export_pending_topic_key", { account, conversationJid }),
  mlsStoreProposal: (account: string, conversationJid: string, proposal: string) =>
    nativeInvoke<void>("mls_store_proposal", { account, conversationJid, proposal }),
  mlsMailCreateGroupInfo: (account: string, conversationJid: string) =>
    nativeInvoke<string>("mls_mail_create_group_info", { account, conversationJid }),
  mlsCreateMailCertificate: (account: string, mailSignatureKey: string, notBefore: number) =>
    nativeInvoke<string>("mls_create_mail_certificate", { account, mailSignatureKey, notBefore }),
  mlsIdentityPublicKey: (account: string) =>
    nativeInvoke<string>("mls_identity_public_key", { account }),
  mailKeyLoad: (account: string) => nativeInvoke<string | null>("mail_key_load", { account }),
  mailKeySave: (account: string, privateKey: string) =>
    nativeInvoke<void>("mail_key_save", { account, privateKey }),
  recoveryCodeLoad: (account: string) => nativeInvoke<string | null>("recovery_code_load", { account }),
  recoveryCodeSave: (account: string, recoveryCode: string) =>
    nativeInvoke<void>("recovery_code_save", { account, recoveryCode }),
  mailCursorLoad: (account: string) => nativeInvoke<string | null>("mail_cursor_load", { account }),
  mailCursorSave: (account: string, cursor: string) =>
    nativeInvoke<void>("mail_cursor_save", { account, cursor }),
  appDataLoad: (account: string, dataKey: string) =>
    nativeInvoke<string | null>("app_data_load", { account, dataKey }),
  appDataSave: (account: string, dataKey: string, value: string) =>
    nativeInvoke<void>("app_data_save", { account, dataKey, value }),
  appDataDelete: (account: string, dataKey: string) =>
    nativeInvoke<boolean>("app_data_delete", { account, dataKey }),
  appDataList: (account: string, prefix: string) =>
    nativeInvoke<[string, string][]>("app_data_list", { account, prefix }),
  backupEncrypt: (plaintext: string, passphrase: string) =>
    nativeInvoke<string>("backup_encrypt", { plaintext, passphrase }),
  backupDecrypt: (encrypted: string, passphrase: string) =>
    nativeInvoke<string>("backup_decrypt", { encrypted, passphrase }),
};

export async function onNativeLog(listener: (event: LogEvent) => void): Promise<() => void> {
  if (!isTauri()) return () => undefined;
  return listen<LogEvent>("xmpp://log", (event) => listener(event.payload));
}
