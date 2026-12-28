import Connection from "@xmpp/connection";
import { EventEmitter } from "@xmpp/events";
import xml, { Element, Parser } from "@xmpp/xml";
import { native } from "./tauri.js";

const NS_STREAM = "http://etherx.jabber.org/streams";

export interface SocketParameters {
  host: string;
  port: number;
  serverName: string;
  caCertificatePem?: string;
}

export function directTlsSocketParameters(service: string): SocketParameters | undefined {
  try {
    const url = new URL(service);
    if (url.protocol !== "xmpps:" || !url.hostname || url.username || url.password ||
        (url.pathname !== "/" && url.pathname !== "")) {
      return undefined;
    }
    const port = url.port ? Number(url.port) : 5223;
    if (!Number.isInteger(port) || port < 1 || port > 65535) return undefined;
    const hostname = url.hostname;
    const host = hostname.startsWith("[") && hostname.endsWith("]")
      ? hostname.slice(1, -1)
      : hostname;
    return { host, port, serverName: host };
  } catch {
    return undefined;
  }
}

export class TauriDirectTlsSocket extends EventEmitter {
  readonly secure = true;
  private id: number | null = null;
  private running = false;
  private readonly decoder = new TextDecoder();

  connect(parameters: SocketParameters): void {
    void this.open(parameters);
  }

  write(data: string, callback: (error?: Error) => void): void {
    if (this.id === null) {
      callback(new Error("Direct TLS is not connected"));
      return;
    }
    native.directTlsWrite(this.id, data).then(() => callback(), callback);
  }

  end(): void {
    this.running = false;
    const id = this.id;
    this.id = null;
    if (id !== null) {
      void native.directTlsClose(id).catch(() => undefined).finally(() => {
        this.emit("close", false);
      });
    } else {
      queueMicrotask(() => this.emit("close", false));
    }
  }

  private async open(parameters: SocketParameters): Promise<void> {
    try {
      this.id = await native.directTlsConnect(
        parameters.host,
        parameters.port,
        parameters.serverName,
        parameters.caCertificatePem,
      );
      this.running = true;
      this.emit("connect");
      void this.readLoop(this.id);
    } catch (error) {
      this.emit("error", asError(error));
    }
  }

  private async readLoop(id: number): Promise<void> {
    while (this.running && this.id === id) {
      try {
        const result = await native.directTlsRead(id);
        if (!this.running || this.id !== id) return;
        if (result.data) {
          const bytes = Uint8Array.from(atob(result.data), (character) => character.charCodeAt(0));
          this.emit("data", this.decoder.decode(bytes, { stream: true }));
        }
        if (result.closed) {
          this.running = false;
          this.id = null;
          this.emit("close", false);
          return;
        }
      } catch (error) {
        this.running = false;
        this.id = null;
        this.emit("error", asError(error));
        this.emit("close", true);
        return;
      }
    }
  }
}

export class DirectTlsConnection extends Connection {
  socketParameters(service: string): SocketParameters | undefined {
    return directTlsSocketParameters(service);
  }

  headerElement(): Element {
    return xml("stream:stream", {
      version: "1.0",
      xmlns: this.NS,
      "xmlns:stream": NS_STREAM,
    });
  }

  header(element: Element): string {
    return `<?xml version='1.0'?>${element.toString().slice(0, -2)}>`;
  }

  footer(): string {
    return "</stream:stream>";
  }

  async sendMany(elements: Iterable<Element>): Promise<void> {
    const items = Array.from(elements);
    let fragment = "";
    for (const element of items) {
      element.parent = this.root;
      fragment += element.toString();
    }
    await this.write(fragment);
    for (const element of items) this.emit("send", element);
  }
}

Object.assign(DirectTlsConnection.prototype, {
  NS: "jabber:client",
  Socket: TauriDirectTlsSocket,
  Parser,
});

interface DirectTlsClient {
  transports: unknown[];
  socketParameters(service: string): SocketParameters | undefined;
}

export function installDirectTlsTransport(
  client: DirectTlsClient,
  options: { domain: string; caCertificatePem?: string },
): void {
  client.transports.splice(0, client.transports.length, DirectTlsConnection);
  client.socketParameters = (service: string): SocketParameters => {
    const parameters = directTlsSocketParameters(service);
    if (!parameters) throw new Error("Der Direct-TLS-Service wird nicht unterstützt.");
    return {
      ...parameters,
      serverName: options.domain || parameters.serverName,
      caCertificatePem: options.caCertificatePem,
    };
  };
}

function asError(error: unknown): Error {
  return error instanceof Error ? error : new Error(String(error));
}

export const directTlsTransport = DirectTlsConnection;
export const streamNamespace = NS_STREAM;
export const xmlElement = xml;
