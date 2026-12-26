/**
 * OpenMlsProvider - Real MLS implementation via OpenMLS (Rust backend).
 *
 * Implements the MlsProvider interface by calling Tauri commands that
 * wrap OpenMLS 0.10 operations. All group state lives in the Rust backend,
 * keyed by conversation JID. This class is a thin FFI layer.
 *
 * Replaces MockMlsProvider. All cryptography is real RFC 9420 MLS.
 */

import { invoke } from "@tauri-apps/api/core";
import type { MlsProvider } from "./index";

// ─── Base64 helpers ───────────────────────────────────────────────

function bytesToBase64(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes));
}

function base64ToBytes(b64: string): Uint8Array {
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

// ─── Tauri command response types ─────────────────────────────────

interface CreateGroupResult {
  group_info: string;
}

interface CommitResult {
  commit: string;
  welcome: string | null;
}

interface KeyPackageResult {
  key_package: string;
}

interface EncryptResult {
  ciphertext: string;
}

interface DecryptResult {
  plaintext: string;
}

interface ProcessMessageResult {
  kind: string;
  plaintext: string | null;
  new_epoch: number | null;
}

interface MlsMemberInfo {
  account: string;
  device_id: string;
  leaf_index: number;
  identity_key: string;
}

// ─── OpenMLS Provider ─────────────────────────────────────────────

export class OpenMlsProvider implements MlsProvider {
  private initialized = false;

  async initialize(bareJid: string): Promise<void> {
    await invoke<string>("mls_init_identity", { bareJid });
    this.initialized = true;
  }

  private ensureInit(): void {
    if (!this.initialized) {
      throw new Error("OpenMlsProvider not initialized - call initialize() first");
    }
  }

  async createGroup(conversationJid: string): Promise<{ groupInfo: Uint8Array }> {
    this.ensureInit();
    const result = await invoke<CreateGroupResult>("mls_create_group", {
      conversationJid,
    });
    return { groupInfo: base64ToBytes(result.group_info) };
  }

  async processWelcome(
    conversationJid: string,
    welcome: Uint8Array,
    ratchetTree?: Uint8Array
  ): Promise<void> {
    this.ensureInit();
    await invoke("mls_process_welcome", {
      conversationJid,
      welcomeB64: bytesToBase64(welcome),
      ratchetTreeB64: ratchetTree ? bytesToBase64(ratchetTree) : null,
    });
  }

  async commitPending(
    conversationJid: string
  ): Promise<{ commit: Uint8Array; welcome?: Uint8Array }> {
    this.ensureInit();
    const result = await invoke<CommitResult>("mls_commit_to_pending_proposals", {
      conversationJid,
    });
    return {
      commit: base64ToBytes(result.commit),
      welcome: result.welcome ? base64ToBytes(result.welcome) : undefined,
    };
  }

  async processCommit(
    conversationJid: string,
    commit: Uint8Array
  ): Promise<{ accepted: boolean; newEpoch?: number }> {
    this.ensureInit();
    try {
      const result = await invoke<ProcessMessageResult>("mls_process_message", {
        conversationJid,
        messageB64: bytesToBase64(commit),
      });
      return {
        accepted: result.kind === "commit",
        newEpoch: result.new_epoch ?? undefined,
      };
    } catch {
      return { accepted: false };
    }
  }

  async joinByExternalCommit(
    conversationJid: string,
    groupInfo: Uint8Array,
    tree?: Uint8Array
  ): Promise<{ commit: Uint8Array }> {
    this.ensureInit();
    const result = await invoke<CommitResult>("mls_join_by_external_commit", {
      conversationJid,
      groupInfoB64: bytesToBase64(groupInfo),
      treeB64: tree ? bytesToBase64(tree) : null,
    });
    return { commit: base64ToBytes(result.commit) };
  }

  async encryptMessage(
    conversationJid: string,
    plaintext: Uint8Array,
    aad: Uint8Array
  ): Promise<Uint8Array> {
    this.ensureInit();
    const result = await invoke<EncryptResult>("mls_encrypt_message", {
      conversationJid,
      plaintextB64: bytesToBase64(plaintext),
      aadB64: bytesToBase64(aad),
    });
    return base64ToBytes(result.ciphertext);
  }

  async decryptMessage(
    conversationJid: string,
    ciphertext: Uint8Array,
    aad: Uint8Array
  ): Promise<Uint8Array> {
    this.ensureInit();
    const result = await invoke<DecryptResult>("mls_decrypt_message", {
      conversationJid,
      ciphertextB64: bytesToBase64(ciphertext),
      aadB64: bytesToBase64(aad),
    });
    return base64ToBytes(result.plaintext);
  }

  async generateKeyPackage(lastResort?: boolean): Promise<Uint8Array> {
    this.ensureInit();
    const result = await invoke<KeyPackageResult>("mls_generate_key_package", {
      lastResort: lastResort ?? false,
    });
    return base64ToBytes(result.key_package);
  }

  async getMembers(
    conversationJid: string
  ): Promise<{ account: string; deviceId: string; leafIndex: number }[]> {
    this.ensureInit();
    const members = await invoke<MlsMemberInfo[]>("mls_get_members", {
      conversationJid,
    });
    return members.map((m) => ({
      account: m.account,
      deviceId: m.device_id,
      leafIndex: m.leaf_index,
    }));
  }

  async getEpoch(conversationJid: string): Promise<number> {
    this.ensureInit();
    return invoke<number>("mls_get_epoch", { conversationJid });
  }

  async hasGroup(conversationJid: string): Promise<boolean> {
    this.ensureInit();
    return invoke<boolean>("mls_has_group", { conversationJid });
  }

  async removeGroup(conversationJid: string): Promise<void> {
    this.ensureInit();
    return invoke("mls_remove_group", { conversationJid });
  }

  async getPendingProposalCount(conversationJid: string): Promise<number> {
    this.ensureInit();
    return invoke<number>("mls_get_pending_proposal_count", {
      conversationJid,
    });
  }
}
