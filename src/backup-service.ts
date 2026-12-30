import { Element } from "@xmpp/xml";
import { native } from "./tauri.js";
import { generateRandomBytes } from "./protocols/mail-crypto.js";
import { decodeBase64, encodeBase64 } from "./protocols/binary.js";
import {
  BACKUP_LIBRARY,
  backupCodeId,
  buildBackupCommit,
  buildBackupDownload,
  buildBackupListRequest,
  buildBackupPart,
  buildBackupStateRequest,
  buildBackupUpload,
  buildCreateBackup,
  buildDeleteBackup,
  buildRemoveBackupPart,
  buildReplaceBackupCode,
  normalizeBackupCode,
  generateBackupCode,
  openBackupPiece,
  parseBackupCommit,
  parseBackupList,
  parseBackupState,
  parseBackupTransfer,
  sealBackupPiece,
  sealEarlierBackupCodes,
  type BackupFileRef,
  type BackupList,
  type BackupPart,
  type BackupState,
} from "./protocols/backup.js";

export interface BackupServiceHooks {
  account(): string;
  iq(type: "get" | "set", child: Element): Promise<Element>;
  upload(url: string, data: Uint8Array): Promise<void>;
  download(url: string): Promise<Uint8Array>;
}

export class BackupService {
  constructor(private readonly hooks: BackupServiceHooks) {}

  async state(): Promise<BackupState> {
    return parseBackupState(await this.hooks.iq("get", buildBackupStateRequest()));
  }

  async create(parts: BackupPart[]): Promise<{ state: BackupState; code: string }> {
    const code = generateBackupCode();
    const id = await backupCodeId(code);
    const response = await this.hooks.iq("set", buildCreateBackup(id, parts));
    const state = parseBackupState(response);
    await this.saveCode(code);
    return { state, code };
  }

  async delete(id: string): Promise<void> {
    await this.hooks.iq("set", buildDeleteBackup(id));
    await this.clearCodes();
  }

  async setPart(part: BackupPart): Promise<void> {
    await this.hooks.iq("set", buildBackupPart(part));
  }

  async removePart(protocol: string): Promise<void> {
    await this.hooks.iq("set", buildRemoveBackupPart(protocol));
  }

  async list(protocol?: string, since?: number): Promise<BackupList> {
    return parseBackupList(await this.hooks.iq("get", buildBackupListRequest(protocol, since)));
  }

  async commit(input: {
    base: number;
    pieces?: BackupFileRef[];
    files?: BackupFileRef[];
    removed?: string[];
  }): Promise<number> {
    const response = await this.hooks.iq("set", buildBackupCommit(input));
    return parseBackupCommit(response).version;
  }

  async uploadPiece(input: {
    plaintext: Uint8Array;
    code: string;
    protocol: string;
    day: string;
    id?: string;
  }): Promise<BackupFileRef> {
    const id = input.id ?? toHex(generateRandomBytes(16));
    const encrypted = decodeBase64(await sealBackupPiece(input.plaintext, input.code));
    const transfer = parseBackupTransfer(
      await this.hooks.iq("set", buildBackupUpload(id, encrypted.length)),
      "upload",
    );
    await this.hooks.upload(transfer.url, encrypted);
    return {
      id,
      protocol: input.protocol,
      day: input.day,
      size: encrypted.length,
      code: await backupCodeId(input.code),
      library: BACKUP_LIBRARY,
    };
  }

  async downloadPiece(input: {
    ref: BackupFileRef;
    code: string;
    protocol: string;
  }): Promise<Element> {
    if (!input.ref.protocol || input.ref.protocol !== input.protocol) {
      throw new Error("Backup-Piece ohne passendes Protokoll.");
    }
    const transfer = parseBackupTransfer(
      await this.hooks.iq("get", buildBackupDownload(input.ref.id)),
      "download",
    );
    const encrypted = await this.hooks.download(transfer.url);
    if (input.ref.size !== undefined && encrypted.length !== input.ref.size) {
      throw new Error("Backup-Piece hat eine unerwartete Größe.");
    }
    if (input.ref.code && await backupCodeId(input.code) !== input.ref.code) {
      throw new Error("Backup-Code passt nicht zum Piece.");
    }
    return openBackupPiece({
      encrypted: encodeBase64(encrypted),
      code: input.code,
      account: this.hooks.account(),
      id: input.ref.id,
      protocol: input.protocol,
    });
  }

  async replaceCode(input: {
    backup: string;
    previous: string;
    newCode?: string;
    earlierCodes: string[];
  }): Promise<string> {
    const newCode = normalizeBackupCode(input.newCode ?? generateBackupCode());
    const code = await backupCodeId(newCode);
    const earlier = input.earlierCodes.length > 0
      ? await sealEarlierBackupCodes({
        codes: input.earlierCodes,
        newCode,
        account: this.hooks.account(),
      })
      : undefined;
    await this.hooks.iq("set", buildReplaceBackupCode({
      backup: input.backup,
      previous: input.previous,
      code,
      earlier,
    }));
    await this.saveCode(newCode);
    return newCode;
  }

  async loadCode(id: string): Promise<string | null> {
    const stored = await native.appDataLoad(this.hooks.account(), `backup-code:${id}`).catch(() => null);
    if (!stored) return null;
    const code = normalizeBackupCode(stored);
    if (await backupCodeId(code) !== id) {
      await native.appDataDelete(this.hooks.account(), `backup-code:${id}`).catch(() => false);
      return null;
    }
    return code;
  }

  async saveCode(code: string): Promise<void> {
    const normalized = normalizeBackupCode(code);
    const id = await backupCodeId(normalized);
    await native.appDataSave(this.hooks.account(), `backup-code:${id}`, normalized);
  }

  async clearCodes(): Promise<void> {
    const entries = await native.appDataList(this.hooks.account(), "backup-code:").catch(() => []);
    await Promise.all(entries.map(([key]) =>
      native.appDataDelete(this.hooks.account(), key).catch(() => false),
    ));
  }
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
