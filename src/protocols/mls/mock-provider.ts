/**
 * Mock MLS Provider - placeholder for testing without a Rust backend.
 *
 * Implements the MlsProvider interface with XOR "encryption".
 * Useful for UI development when the Tauri backend is unavailable.
 *
 * DO NOT use for real encryption - this provides NO security.
 */

import type { MlsProvider } from "./index";

export class MockMlsProvider implements MlsProvider {
  private groups: Map<string, { epoch: number; members: string[] }> = new Map();
  private initialized = false;

  private getKey(): Uint8Array {
    return new TextEncoder().encode("MOCK-MLS-KEY-DO-NOT-USE");
  }

  private xor(data: Uint8Array): Uint8Array {
    const key = this.getKey();
    const result = new Uint8Array(data.length);
    for (let i = 0; i < data.length; i++) {
      result[i] = data[i] ^ key[i % key.length];
    }
    return result;
  }

  async initialize(bareJid: string): Promise<void> {
    this.initialized = true;
  }

  async createGroup(conversationJid: string): Promise<{ groupInfo: Uint8Array }> {
    this.groups.set(conversationJid, { epoch: 0, members: [] });
    return {
      groupInfo: this.xor(new TextEncoder().encode(`group-info:${conversationJid}`)),
    };
  }

  async processWelcome(
    conversationJid: string,
    welcome: Uint8Array,
    ratchetTree?: Uint8Array
  ): Promise<void> {
    this.groups.set(conversationJid, { epoch: 0, members: [] });
  }

  async commitPending(
    conversationJid: string
  ): Promise<{ commit: Uint8Array; welcome?: Uint8Array }> {
    const group = this.groups.get(conversationJid);
    if (group) group.epoch++;
    return {
      commit: this.xor(new TextEncoder().encode(`commit:${conversationJid}`)),
    };
  }

  async processCommit(
    conversationJid: string,
    commit: Uint8Array
  ): Promise<{ accepted: boolean; newEpoch?: number }> {
    const group = this.groups.get(conversationJid);
    if (group) {
      group.epoch++;
      return { accepted: true, newEpoch: group.epoch };
    }
    return { accepted: false };
  }

  async joinByExternalCommit(
    conversationJid: string,
    groupInfo: Uint8Array,
    tree?: Uint8Array
  ): Promise<{ commit: Uint8Array }> {
    this.groups.set(conversationJid, { epoch: 1, members: [] });
    return {
      commit: this.xor(new TextEncoder().encode(`ext-commit:${conversationJid}`)),
    };
  }

  async encryptMessage(
    conversationJid: string,
    plaintext: Uint8Array,
    aad: Uint8Array
  ): Promise<Uint8Array> {
    const combined = new Uint8Array(plaintext.length + aad.length);
    combined.set(plaintext);
    combined.set(aad, plaintext.length);
    return this.xor(combined);
  }

  async decryptMessage(
    conversationJid: string,
    ciphertext: Uint8Array,
    aad: Uint8Array
  ): Promise<Uint8Array> {
    const decrypted = this.xor(ciphertext);
    return decrypted.slice(0, decrypted.length - aad.length);
  }

  async generateKeyPackage(lastResort?: boolean): Promise<Uint8Array> {
    return this.xor(
      new TextEncoder().encode(`kp:${lastResort ? "last-resort" : "normal"}:${Date.now()}`)
    );
  }

  async getMembers(
    conversationJid: string
  ): Promise<{ account: string; deviceId: string; leafIndex: number }[]> {
    const group = this.groups.get(conversationJid);
    return (group?.members ?? []).map((account, i) => ({
      account,
      deviceId: `mock-device-${i}`,
      leafIndex: i,
    }));
  }

  async getEpoch(conversationJid: string): Promise<number> {
    return this.groups.get(conversationJid)?.epoch ?? 0;
  }

  async hasGroup(conversationJid: string): Promise<boolean> {
    return this.groups.has(conversationJid);
  }

  async removeGroup(conversationJid: string): Promise<void> {
    this.groups.delete(conversationJid);
  }

  async getPendingProposalCount(conversationJid: string): Promise<number> {
    return 0;
  }
}
