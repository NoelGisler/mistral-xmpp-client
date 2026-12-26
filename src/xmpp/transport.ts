/**
 * TauriTransport - bridges xmpp.js to the Rust TCP/TLS socket.
 *
 * xmpp.js expects a duplex stream. We implement a virtual stream that:
 * - Sends data via Tauri `invoke("xmpp_send")` -> Rust writes to TLS socket
 * - Receives data via Tauri event "xmpp://data" -> Rust read from TLS socket
 *
 * This lets xmpp.js handle all XMPP protocol logic (SASL2, Bind2, SM, stanzas)
 * while Rust handles the raw Direct TLS transport (XEP-0368).
 */

import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { EventEmitter } from "events";

export interface TauriTransportOptions {
  host: string;
  port: number;
  domain: string;
  caCertPem?: string;
  dangerAcceptInvalidCerts?: boolean;
}

export class TauriTransport extends EventEmitter {
  private connectionId: string | null = null;
  private unlistenData: (() => void) | null = null;
  private unlistenDisconnected: (() => void) | null = null;
  private unlistenError: (() => void) | null = null;
  private buffer: string = "";

  constructor(private opts: TauriTransportOptions) {
    super();
  }

  async connect(): Promise<void> {
    // Register event listeners BEFORE connecting
    this.unlistenData = await listen<{ connection_id: string; data: string }>(
      "xmpp://data",
      (event) => {
        if (event.payload.connection_id === this.connectionId) {
          this.buffer += event.payload.data;
          this.emit("data", event.payload.data);
        }
      }
    );

    this.unlistenDisconnected = await listen<{ connection_id: string }>(
      "xmpp://disconnected",
      (event) => {
        if (event.payload.connection_id === this.connectionId) {
          this.emit("close");
        }
      }
    );

    this.unlistenError = await listen<{ connection_id: string; data: string }>(
      "xmpp://error",
      (event) => {
        if (event.payload.connection_id === this.connectionId) {
          this.emit("error", new Error(event.payload.data));
        }
      }
    );

    this.connectionId = await invoke<string>("xmpp_connect", {
      opts: {
        host: this.opts.host,
        port: this.opts.port,
        domain: this.opts.domain,
        caCertPem: this.opts.caCertPem ?? null,
        dangerAcceptInvalidCerts: this.opts.dangerAcceptInvalidCerts ?? false,
      },
    });

    this.emit("connect");
  }

  async send(data: string): Promise<void> {
    if (!this.connectionId) {
      throw new Error("Transport not connected");
    }
    await invoke("xmpp_send", {
      connectionId: this.connectionId,
      data,
    });
  }

  async close(): Promise<void> {
    if (this.unlistenData) this.unlistenData();
    if (this.unlistenDisconnected) this.unlistenDisconnected();
    if (this.unlistenError) this.unlistenError();

    if (this.connectionId) {
      await invoke("xmpp_disconnect", { connectionId: this.connectionId });
      this.connectionId = null;
    }
    this.emit("close");
  }

  /**
   * xmpp.js stream interface: write data to the socket.
   * Called by xmpp.js when it has XML to send.
   */
  write(data: string | Uint8Array): boolean {
    const str = typeof data === "string" ? data : new TextDecoder().decode(data);
    this.send(str).catch((err) => this.emit("error", err));
    return true;
  }

  /**
   * xmpp.js stream interface: end the stream.
   */
  end(): void {
    this.close().catch(() => {});
  }
}
