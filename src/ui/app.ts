/**
 * Simple UI - vanilla TS DOM rendering.
 * Login form, contact list, chat view, group management.
 */

import type { XmppApp } from "../app";
import type { GroupListEntry } from "../protocols/groups/types";

interface ChatMessage {
  id: string;
  from: string;
  body: string;
  timestamp: Date;
  isOwn: boolean;
}

interface UIState {
  messages: Map<string, ChatMessage[]>;
  activeChat: string | null;
  showGroups: boolean;
}

const uiState: UIState = {
  messages: new Map(),
  activeChat: null,
  showGroups: false,
};

export function renderApp(app: XmppApp): void {
  const root = document.getElementById("root");
  if (!root) return;

  if (!app.state.connected) {
    renderLogin(root, app);
  } else {
    renderMain(root, app);
  }
}

// ─── Login View ───────────────────────────────────────────────────

function renderLogin(root: HTMLElement, app: XmppApp): void {
  root.innerHTML = `
    <div style="display:flex;align-items:center;justify-content:center;height:100%;">
      <div style="background:#16213e;padding:32px;border-radius:12px;width:360px;">
        <h1 style="margin-bottom:24px;font-size:20px;color:#e0e0e0;">XMPP Client</h1>
        <div style="display:flex;flex-direction:column;gap:12px;">
          <input id="login-jid" placeholder="user@example.org" value=""
            style="padding:10px;border-radius:6px;border:1px solid #0f3460;background:#1a1a2e;color:#e0e0e0;font-size:14px;" />
          <input id="login-password" type="password" placeholder="Password"
            style="padding:10px;border-radius:6px;border:1px solid #0f3460;background:#1a1a2e;color:#e0e0e0;font-size:14px;" />
          <div style="display:flex;gap:8px;">
            <input id="login-host" placeholder="Host" value="localhost"
              style="padding:10px;border-radius:6px;border:1px solid #0f3460;background:#1a1a2e;color:#e0e0e0;font-size:14px;flex:2;" />
            <input id="login-port" placeholder="Port" value="5222" type="number"
              style="padding:10px;border-radius:6px;border:1px solid #0f3460;background:#1a1a2e;color:#e0e0e0;font-size:14px;width:80px;" />
          </div>
          <input id="login-domain" placeholder="Domain (e.g. example.org)" value=""
            style="padding:10px;border-radius:6px;border:1px solid #0f3460;background:#1a1a2e;color:#e0e0e0;font-size:14px;" />
          <button id="login-btn"
            style="padding:12px;border-radius:6px;border:none;background:#e94560;color:white;font-size:14px;cursor:pointer;font-weight:600;">
            Connect
          </button>
          <div id="login-error" style="color:#e94560;font-size:12px;min-height:16px;"></div>
        </div>
      </div>
    </div>
  `;

  const btn = document.getElementById("login-btn")!;
  const errDiv = document.getElementById("login-error")!;

  btn.addEventListener("click", async () => {
    const jid = (document.getElementById("login-jid") as HTMLInputElement).value;
    const password = (document.getElementById("login-password") as HTMLInputElement).value;
    const host = (document.getElementById("login-host") as HTMLInputElement).value;
    const port = parseInt((document.getElementById("login-port") as HTMLInputElement).value, 10);
    const domain = (document.getElementById("login-domain") as HTMLInputElement).value;

    if (!jid || !password || !domain) {
      errDiv.textContent = "JID, password and domain are required";
      return;
    }

    btn.textContent = "Connecting...";
    btn.setAttribute("disabled", "true");
    errDiv.textContent = "";

    try {
      await app.connect(jid, password, host, port, domain);
    } catch (err) {
      errDiv.textContent = (err as Error).message;
      btn.textContent = "Connect";
      btn.removeAttribute("disabled");
    }
  });
}

// ─── Main View ────────────────────────────────────────────────────

function renderMain(root: HTMLElement, app: XmppApp): void {
  const groups = app.state.groups?.getGroupList() ?? [];
  const bareJid = app.state.jid.split("/")[0];

  root.innerHTML = `
    <div style="display:flex;height:100%;">
      <!-- Sidebar -->
      <div style="width:260px;background:#16213e;display:flex;flex-direction:column;border-right:1px solid #0f3460;">
        <div style="padding:16px;border-bottom:1px solid #0f3460;">
          <div style="font-size:12px;color:#888;">Logged in as</div>
          <div style="font-size:13px;color:#e0e0e0;word-break:break-all;">${escapeHtml(bareJid)}</div>
          <button id="disconnect-btn" style="margin-top:8px;padding:4px 12px;border-radius:4px;border:1px solid #e94560;background:transparent;color:#e94560;font-size:12px;cursor:pointer;">
            Disconnect
          </button>
        </div>
        <div style="display:flex;border-bottom:1px solid #0f3460;">
          <button id="tab-chats" style="flex:1;padding:10px;border:none;background:${!uiState.showGroups ? "#0f3460" : "transparent"};color:#e0e0e0;cursor:pointer;font-size:13px;">Chats</button>
          <button id="tab-groups" style="flex:1;padding:10px;border:none;background:${uiState.showGroups ? "#0f3460" : "transparent"};color:#e0e0e0;cursor:pointer;font-size:13px;">Groups</button>
        </div>
        <div id="sidebar-list" style="flex:1;overflow-y:auto;">
          ${uiState.showGroups ? renderGroupList(groups) : renderChatList()}
        </div>
        ${uiState.showGroups ? `
          <div style="padding:12px;border-top:1px solid #0f3460;">
            <button id="new-group-btn" style="width:100%;padding:8px;border-radius:6px;border:none;background:#e94560;color:white;cursor:pointer;font-size:13px;">
              + New Group
            </button>
          </div>
        ` : ""}
      </div>

      <!-- Chat area -->
      <div style="flex:1;display:flex;flex-direction:column;">
        <div id="chat-header" style="padding:16px;border-bottom:1px solid #0f3460;background:#16213e;font-size:14px;color:#e0e0e0;">
          ${uiState.activeChat ? escapeHtml(uiState.activeChat) : "Select a conversation"}
        </div>
        <div id="chat-messages" style="flex:1;overflow-y:auto;padding:16px;display:flex;flex-direction:column;gap:8px;">
          ${renderMessages()}
        </div>
        <div style="padding:16px;border-top:1px solid #0f3460;background:#16213e;display:flex;gap:8px;">
          <input id="message-input" placeholder="Type a message..." ${!uiState.activeChat ? "disabled" : ""}
            style="flex:1;padding:10px;border-radius:6px;border:1px solid #0f3460;background:#1a1a2e;color:#e0e0e0;font-size:14px;" />
          <button id="send-btn" ${!uiState.activeChat ? "disabled" : ""}
            style="padding:10px 20px;border-radius:6px;border:none;background:#e94560;color:white;cursor:pointer;font-size:14px;">
            Send
          </button>
        </div>
      </div>
    </div>
  `;

  attachEventListeners(app);
}

function renderChatList(): string {
  const chats = Array.from(uiState.messages.keys());
  if (chats.length === 0) {
    return `<div style="padding:16px;color:#666;font-size:13px;text-align:center;">No conversations yet</div>`;
  }
  return chats
    .map(
      (jid) => `
      <div class="chat-item" data-jid="${escapeHtml(jid)}" data-type="chat"
        style="padding:12px 16px;cursor:pointer;border-bottom:1px solid #0f3460;font-size:13px;
        background:${uiState.activeChat === jid ? "#0f3460" : "transparent"};">
        ${escapeHtml(jid)}
      </div>
    `
    )
    .join("");
}

function renderGroupList(groups: GroupListEntry[]): string {
  if (groups.length === 0) {
    return `<div style="padding:16px;color:#666;font-size:13px;text-align:center;">No groups yet</div>`;
  }
  return groups
    .map((g) => {
      const statusColor =
        g.status === "member" ? "#4caf50" :
        g.status === "invited" ? "#ff9800" : "#666";
      return `
        <div class="chat-item" data-jid="${escapeHtml(g.jid)}" data-type="group"
          style="padding:12px 16px;cursor:pointer;border-bottom:1px solid #0f3460;font-size:13px;
          background:${uiState.activeChat === g.jid ? "#0f3460" : "transparent"};">
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <span>${escapeHtml(g.name ?? g.jid)}</span>
            <span style="width:8px;height:8px;border-radius:50%;background:${statusColor};"></span>
          </div>
          <div style="font-size:11px;color:#666;margin-top:2px;">${escapeHtml(g.jid)}</div>
        </div>
      `;
    })
    .join("");
}

function renderMessages(): string {
  if (!uiState.activeChat) {
    return `<div style="color:#666;font-size:13px;text-align:center;margin-top:40px;">Select a conversation to start chatting</div>`;
  }

  const messages = uiState.messages.get(uiState.activeChat) ?? [];
  if (messages.length === 0) {
    return `<div style="color:#666;font-size:13px;text-align:center;margin-top:40px;">No messages yet</div>`;
  }

  return messages
    .map(
      (m) => `
      <div style="align-self:${m.isOwn ? "flex-end" : "flex-start"};max-width:70%;">
        <div style="background:${m.isOwn ? "#e94560" : "#0f3460"};padding:10px 14px;border-radius:12px;font-size:14px;">
          ${escapeHtml(m.body)}
        </div>
        <div style="font-size:10px;color:#666;margin-top:2px;text-align:${m.isOwn ? "right" : "left"};">
          ${m.isOwn ? "You" : escapeHtml(m.from)} · ${m.timestamp.toLocaleTimeString()}
        </div>
      </div>
    `
    )
    .join("");
}

function attachEventListeners(app: XmppApp): void {
  document.getElementById("disconnect-btn")?.addEventListener("click", () => {
    app.disconnect();
  });

  document.getElementById("tab-chats")?.addEventListener("click", () => {
    uiState.showGroups = false;
    renderApp(app);
  });

  document.getElementById("tab-groups")?.addEventListener("click", () => {
    uiState.showGroups = true;
    renderApp(app);
  });

  document.querySelectorAll(".chat-item").forEach((el) => {
    el.addEventListener("click", () => {
      const jid = el.getAttribute("data-jid")!;
      uiState.activeChat = jid;
      if (!uiState.messages.has(jid)) {
        uiState.messages.set(jid, []);
      }
      renderApp(app);
    });
  });

  const sendBtn = document.getElementById("send-btn");
  const input = document.getElementById("message-input") as HTMLInputElement;

  const send = async () => {
    const body = input.value.trim();
    if (!body || !uiState.activeChat) return;

    const isGroup = uiState.showGroups;
    const chatJid = uiState.activeChat;

    // Optimistic UI
    const msg: ChatMessage = {
      id: Date.now().toString(),
      from: app.state.jid,
      body,
      timestamp: new Date(),
      isOwn: true,
    };
    const msgs = uiState.messages.get(chatJid) ?? [];
    msgs.push(msg);
    uiState.messages.set(chatJid, msgs);

    input.value = "";
    renderApp(app);

    try {
      await app.sendMessage(chatJid, body, isGroup);
    } catch (err) {
      console.error("Send failed:", err);
    }
  };

  sendBtn?.addEventListener("click", send);
  input?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") send();
  });

  document.getElementById("new-group-btn")?.addEventListener("click", () => {
    const name = prompt("Group name:");
    if (!name) return;
    const membersStr = prompt("Member JIDs (comma-separated):");
    const members = membersStr ? membersStr.split(",").map((s) => s.trim()) : [];
    const service = prompt("Group service (e.g. groups.example.org):");
    if (!service) return;

    app.state.groups?.createGroup(service, name, members).then(() => {
      renderApp(app);
    });
  });
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}
