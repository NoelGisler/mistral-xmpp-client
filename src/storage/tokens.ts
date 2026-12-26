/**
 * Token persistence layer.
 * Preserves XEP-0198 stream management state, SASL2 auth tokens,
 * and MLS key material across app restarts.
 * Backed by Rust-side encrypted storage via Tauri commands.
 */

import { invoke } from "@tauri-apps/api/core";

export interface SessionToken {
  sm_id?: string | null;
  sm_last_handled?: number | null;
  sm_last_sent?: number | null;
  auth_token?: string | null;
  bound_resource?: string | null;
  bare_jid?: string | null;
  mls_identity_seed?: string | null;
  mls_device_id?: string | null;
  mls_signature_seed?: string | null;
  extensions: Record<string, string>;
}

const EMPTY_TOKEN: SessionToken = { extensions: {} };

export class TokenStore {
  private cache: Map<string, SessionToken> = new Map();

  async get(key: string): Promise<SessionToken> {
    if (this.cache.has(key)) return this.cache.get(key)!;
    const token = await invoke<SessionToken | null>("token_get", { key });
    const result = token ?? { ...EMPTY_TOKEN };
    this.cache.set(key, result);
    return result;
  }

  async set(key: string, token: SessionToken): Promise<void> {
    this.cache.set(key, token);
    await invoke("token_set", { key, token });
  }

  async update(key: string, patch: Partial<SessionToken>): Promise<void> {
    const current = await this.get(key);
    const updated: SessionToken = {
      ...current,
      ...Object.fromEntries(
        Object.entries(patch).filter(([, v]) => v !== undefined && v !== null)
      ),
      extensions: { ...current.extensions, ...(patch.extensions ?? {}) },
    };
    this.cache.set(key, updated);
    await invoke("token_update", { key, patch });
  }

  async delete(key: string): Promise<void> {
    this.cache.delete(key);
    await invoke("token_delete", { key });
  }

  /**
   * Save XEP-0198 stream management state for resumption.
   */
  async saveStreamState(
    key: string,
    smId: string,
    lastHandled: number,
    lastSent: number
  ): Promise<void> {
    await this.update(key, {
      sm_id: smId,
      sm_last_handled: lastHandled,
      sm_last_sent: lastSent,
    });
  }

  /**
   * Save MLS key material (identity seed, device ID, signature seed).
   */
  async saveMlsKeys(
    key: string,
    identitySeed: string,
    deviceId: string,
    signatureSeed: string
  ): Promise<void> {
    await this.update(key, {
      mls_identity_seed: identitySeed,
      mls_device_id: deviceId,
      mls_signature_seed: signatureSeed,
    });
  }
}

export const tokenStore = new TokenStore();
