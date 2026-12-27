import { client } from "@xmpp/client";
import {
  createOutgoingMessage,
  normalizeSendMessageInput,
  parseMessageStanza,
  type ChatMessage,
  type IncomingMessage,
  type SendMessageInput,
} from "./messages.js";
import { buildMessageStanza } from "./stanzas.js";

export type ConnectionStatus = "disconnected" | "connecting" | "connected";

export interface ConnectOptions {
  jid: string;
  password: string;
  service: string;
  resource?: string;
}

export interface ConnectionStatusPayload {
  status: ConnectionStatus;
  jid?: string;
}

type XmppClient = ReturnType<typeof client>;
type StatusListener = (payload: ConnectionStatusPayload) => void;
type MessageListener = (message: IncomingMessage) => void;
type ErrorListener = (message: string) => void;

export class XmppService {
  private xmpp: XmppClient | null = null;
  private ownJid = "";
  private statusListeners = new Set<StatusListener>();
  private messageListeners = new Set<MessageListener>();
  private errorListeners = new Set<ErrorListener>();

  onStatus(listener: StatusListener): () => void {
    this.statusListeners.add(listener);
    return () => this.statusListeners.delete(listener);
  }

  onMessage(listener: MessageListener): () => void {
    this.messageListeners.add(listener);
    return () => this.messageListeners.delete(listener);
  }

  onError(listener: ErrorListener): () => void {
    this.errorListeners.add(listener);
    return () => this.errorListeners.delete(listener);
  }

  async connect(options: ConnectOptions): Promise<string> {
    if (this.xmpp) await this.disconnect();

    const jid = options.jid.trim();
    const atIndex = jid.indexOf("@");
    if (atIndex <= 0 || atIndex === jid.length - 1) {
      throw new Error("Die JID muss die Form name@domain haben.");
    }
    if (!options.password) throw new Error("Ein Passwort ist erforderlich.");

    const service = options.service.trim();
    const serviceUrl = new URL(service);
    if (!["ws:", "wss:"].includes(serviceUrl.protocol)) {
      throw new Error("Der Service muss ws:// oder wss:// verwenden.");
    }

    const username = jid.slice(0, atIndex);
    const domain = jid.slice(atIndex + 1);
    this.emitStatus({ status: "connecting" });

    const xmpp = client({
      service,
      domain,
      username,
      password: options.password,
      resource: options.resource?.trim() || "tauri",
    });
    this.xmpp = xmpp;

    xmpp.on("online", (address: any) => {
      if (this.xmpp !== xmpp) return;
      this.ownJid = address.toString();
      this.emitStatus({ status: "connected", jid: this.ownJid });
    });

    xmpp.on("offline", () => {
      if (this.xmpp !== xmpp) return;
      this.xmpp = null;
      this.ownJid = "";
      this.emitStatus({ status: "disconnected" });
    });

    xmpp.on("error", (error: unknown) => {
      this.emitError(
        error instanceof Error ? error.message : String(error)
      );
    });

    xmpp.on("stanza", (stanza: any) => {
      if (stanza.name !== "message" && !stanza.is?.("message")) return;
      const message = parseMessageStanza(stanza, randomId());
      if (message) {
        for (const listener of this.messageListeners) listener(message);
      }
    });

    try {
      await xmpp.start();
      if (!this.ownJid) {
        this.ownJid = xmpp.jid?.toString() || jid;
        this.emitStatus({ status: "connected", jid: this.ownJid });
      }
      return this.ownJid;
    } catch (error) {
      if (this.xmpp === xmpp) this.xmpp = null;
      this.ownJid = "";
      this.emitStatus({ status: "disconnected" });
      throw error;
    }
  }

  async disconnect(): Promise<void> {
    const xmpp = this.xmpp;
    this.xmpp = null;
    this.ownJid = "";

    try {
      if (xmpp) await xmpp.stop();
    } finally {
      this.emitStatus({ status: "disconnected" });
    }
  }

  async sendMessage(input: SendMessageInput): Promise<ChatMessage> {
    const xmpp = this.xmpp;
    if (!xmpp || !this.ownJid) {
      throw new Error("Es besteht keine XMPP-Verbindung.");
    }

    const normalized = normalizeSendMessageInput(input);
    const id = randomId();
    await xmpp.send(buildMessageStanza(normalized, id));
    return createOutgoingMessage(normalized, this.ownJid, id);
  }

  private emitStatus(payload: ConnectionStatusPayload): void {
    for (const listener of this.statusListeners) listener(payload);
  }

  private emitError(message: string): void {
    for (const listener of this.errorListeners) listener(message);
  }
}

function randomId(): string {
  if (typeof globalThis.crypto?.randomUUID === "function") {
    return globalThis.crypto.randomUUID();
  }
  return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, (character) => {
    const random = (Math.random() * 16) | 0;
    const value = character === "x" ? random : (random & 0x3) | 0x8;
    return value.toString(16);
  });
}
