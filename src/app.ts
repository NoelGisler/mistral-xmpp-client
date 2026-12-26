/**
 * XMPP Client - Main Application
 *
 * Wires together:
 * - XmppConnection (xmpp.js over Tauri TCP/TLS transport)
 * - MlsProtocol (urn:xmpp:mls:0)
 * - GroupsProtocol (urn:xmpp:groups:0)
 * - TokenStore (stream resumption + key persistence)
 */

import { XmppConnection } from "./xmpp/connection";
import { MlsProtocol } from "./protocols/mls";
import { OpenMlsProvider } from "./protocols/mls/openmls-provider";
import { GroupsProtocol } from "./protocols/groups";
import { tokenStore } from "./storage/tokens";
import { renderApp } from "./ui/app";

export interface AppState {
  connection: XmppConnection | null;
  mls: MlsProtocol | null;
  groups: GroupsProtocol | null;
  jid: string;
  connected: boolean;
}

export class XmppApp {
  state: AppState = {
    connection: null,
    mls: null,
    groups: null,
    jid: "",
    connected: false,
  };

  async connect(
    jid: string,
    password: string,
    host: string,
    port: number,
    domain: string
  ): Promise<void> {
    const connection = new XmppConnection();

    connection.on("onOnline", async (boundJid) => {
      this.state.jid = boundJid;
      this.state.connected = true;

      const bareJid = boundJid.split("/")[0];

      // Initialize protocol modules
      const mlsProvider = new OpenMlsProvider();
      const mls = new MlsProtocol(
        (stanza) => connection.iq(stanza),
        (stanza) => connection.send(stanza),
        mlsProvider,
        bareJid
      );

      const groups = new GroupsProtocol(
        (stanza) => connection.iq(stanza),
        (stanza) => connection.send(stanza),
        bareJid
      );

      this.state.mls = mls;
      this.state.groups = groups;

      // Wire up cross-protocol events
      this.setupProtocolEvents();

      // Initialize MLS (load/create keys, register device)
      await mls.initialize("Desktop");

      // Publish KeyPackages
      await mls.publishKeyPackages(10); // 10 for dev, 100 in production

      // Load group list
      await groups.refreshGroupList();

      renderApp(this);
    });

    connection.on("onOffline", () => {
      this.state.connected = false;
      renderApp(this);
    });

    connection.on("onError", (err) => {
      console.error("XMPP error:", err);
      renderApp(this);
    });

    connection.on("onStanza", async (stanza) => {
      // Route to protocol modules
      if (this.state.groups) {
        const handled = await this.state.groups.processStanza(stanza);
        if (handled) return;
      }
      if (this.state.mls && stanza.is?.("message")) {
        await this.state.mls.processMessage(stanza);
      }
    });

    connection.on("onStreamManagementState", async (smId, lastHandled, lastSent) => {
      // Tokens are persisted automatically via TokenStore
      console.log(`SM state: id=${smId} handled=${lastHandled} sent=${lastSent}`);
    });

    this.state.connection = connection;

    await connection.connect({
      jid,
      password,
      host,
      port,
      domain,
      resource: "desktop",
      dangerAcceptInvalidCerts: true, // dev only
    });
  }

  private setupProtocolEvents(): void {
    if (!this.state.mls || !this.state.groups) return;

    this.state.mls.on("onMessageDecrypted", (msg) => {
      console.log("Decrypted:", msg);
      renderApp(this);
    });

    this.state.mls.on("onNewMember", (conversationJid, account) => {
      console.log(`New member in ${conversationJid}: ${account}`);
      renderApp(this);
    });

    this.state.mls.on("onLinkNumberReady", (deviceId, number) => {
      console.log(`Link number for ${deviceId}: ${number}`);
      renderApp(this);
    });

    this.state.groups.on("onGroupListUpdated", (groups) => {
      console.log("Groups updated:", groups);
      renderApp(this);
    });

    this.state.groups.on("onLogEntry", (groupJid, entry) => {
      console.log(`Log entry in ${groupJid}:`, entry);
      renderApp(this);
    });

    this.state.groups.on("onGroupInvitation", (entry) => {
      console.log("Group invitation:", entry);
      renderApp(this);
    });
  }

  async disconnect(): Promise<void> {
    if (this.state.connection) {
      await this.state.connection.disconnect();
    }
    this.state = {
      connection: null,
      mls: null,
      groups: null,
      jid: "",
      connected: false,
    };
    renderApp(this);
  }

  async sendMessage(to: string, body: string, isGroup: boolean): Promise<void> {
    if (!this.state.mls) return;

    if (isGroup) {
      // Group messages go through MLS + group protocol
      await this.state.mls.sendMessage(to, body, "groupchat");
    } else {
      // 1:1 messages through MLS
      await this.state.mls.sendMessage(to, body, "chat");
    }
  }
}

export const app = new XmppApp();
