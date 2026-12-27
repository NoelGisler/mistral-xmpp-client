import {
  XmppService,
  type ConnectionStatus,
} from "./xmpp-service.js";
import {
  bareJid,
  createConversationIdentity,
  getConversationIdentity,
  toChatMessage,
  type ChatMessage,
  type ConversationIdentity,
  type ConversationKind,
  type IncomingMessage,
} from "./messages.js";

const xmppService = new XmppService();

interface Conversation extends ConversationIdentity {
  messages: ChatMessage[];
}

interface RendererState {
  status: ConnectionStatus;
  ownJid: string;
  conversations: Map<string, Conversation>;
  activeId: string | null;
  mobilePanel: "list" | "chat";
  composeBody: string;
  newKind: ConversationKind;
  newTarget: string;
  newSubject: string;
  login: {
    jid: string;
    password: string;
    service: string;
  };
  error: string | null;
  busy: boolean;
  sending: boolean;
}

const state: RendererState = {
  status: "disconnected",
  ownJid: "",
  conversations: new Map(),
  activeId: null,
  mobilePanel: "list",
  composeBody: "",
  newKind: "direct",
  newTarget: "",
  newSubject: "",
  login: {
    jid: "",
    password: "",
    service: "xmpps://localhost:5223",
  },
  error: null,
  busy: false,
  sending: false,
};

const kindLabels: Record<ConversationKind, string> = {
  direct: "Nachrichten",
  group: "Gruppen",
  mail: "Mail",
};

function element<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string
): HTMLElementTagNameMap[K] {
  const result = document.createElement(tag);
  if (className) result.className = className;
  if (text !== undefined) result.textContent = text;
  return result;
}

function byId<T extends HTMLElement>(id: string): T {
  const result = document.getElementById(id);
  if (!result) throw new Error(`Element #${id} fehlt.`);
  return result as T;
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function activeConversation(): Conversation | null {
  return state.activeId
    ? state.conversations.get(state.activeId) ?? null
    : null;
}

function render(): void {
  const root = byId<HTMLDivElement>("app");
  root.replaceChildren();
  if (state.status === "connected") {
    renderMain(root);
  } else {
    renderLogin(root);
  }
}

function renderLogin(root: HTMLElement): void {
  root.innerHTML = `
    <main class="login-layout">
      <section class="login-card">
        <p class="eyebrow">Tauri 2</p>
        <h1>XMPP Client</h1>
        <p class="login-intro">Direktnachrichten, Gruppen und Mail-Threads – mit OpenMLS und Direct TLS 1.3.</p>
        <form id="login-form" class="login-form">
          <label>
            <span>JID</span>
            <input id="login-jid" autocomplete="username" placeholder="name@example.org" required />
          </label>
          <label>
            <span>Passwort</span>
            <input id="login-password" type="password" autocomplete="current-password" required />
          </label>
          <label>
            <span>XMPP-Service</span>
            <input id="login-service" placeholder="xmpps://example.org:5223" required />
          </label>
          <button id="login-submit" type="submit">Verbinden</button>
        </form>
        <p id="login-error" class="form-error" role="alert" hidden></p>
        <p class="login-hint">Native Desktop-/Mobile-Laufzeit, z. B. xmpps://localhost:5223. STARTTLS und WebSocket-Fallback sind deaktiviert.</p>
      </section>
    </main>
  `;

  const jidInput = byId<HTMLInputElement>("login-jid");
  const passwordInput = byId<HTMLInputElement>("login-password");
  const serviceInput = byId<HTMLInputElement>("login-service");
  const submitButton = byId<HTMLButtonElement>("login-submit");
  const error = byId<HTMLParagraphElement>("login-error");

  jidInput.value = state.login.jid;
  passwordInput.value = state.login.password;
  serviceInput.value = state.login.service;
  jidInput.disabled = state.busy;
  passwordInput.disabled = state.busy;
  serviceInput.disabled = state.busy;
  submitButton.disabled = state.busy;
  submitButton.textContent = state.busy ? "Verbinde…" : "Verbinden";
  error.hidden = !state.error;
  error.textContent = state.error ?? "";

  jidInput.addEventListener("input", () => {
    state.login.jid = jidInput.value;
  });
  passwordInput.addEventListener("input", () => {
    state.login.password = passwordInput.value;
  });
  serviceInput.addEventListener("input", () => {
    state.login.service = serviceInput.value;
  });

  byId<HTMLFormElement>("login-form").addEventListener("submit", (event) => {
    event.preventDefault();
    void connect();
  });
}

async function connect(): Promise<void> {
  state.error = null;
  state.busy = true;
  render();

  try {
    const jid = await xmppService.connect({ ...state.login });
    state.ownJid = jid;
    state.status = "connected";
    state.login.password = "";
  } catch (error) {
    state.status = "disconnected";
    state.error = errorMessage(error);
  } finally {
    state.busy = false;
    render();
  }
}

function renderMain(root: HTMLElement): void {
  root.innerHTML = `
    <div class="app-shell ${state.mobilePanel === "chat" && activeConversation() ? "mobile-show-chat" : ""}">
      <aside class="sidebar">
        <div class="account-panel">
          <div>
            <span class="account-label">Angemeldet als</span>
            <div id="own-jid" class="own-jid"></div>
          </div>
          <button id="disconnect-button" class="secondary-button" type="button">Trennen</button>
        </div>
        <div id="conversation-sections" class="conversation-sections"></div>
        <form id="new-conversation" class="new-conversation">
          <h2>Unterhaltung öffnen</h2>
          <label>
            <span>Bereich</span>
            <select id="new-kind">
              <option value="direct">Nachricht</option>
              <option value="group">Gruppe</option>
              <option value="mail">Mail</option>
            </select>
          </label>
          <label>
            <span>JID</span>
            <input id="new-target" placeholder="name@example.org" required />
          </label>
          <label id="new-subject-label">
            <span>Subject</span>
            <input id="new-subject" placeholder="Betreff" />
          </label>
          <button class="secondary-button" type="submit">Öffnen</button>
        </form>
      </aside>
      <main class="chat-panel">
        <header class="chat-header">
          <button id="mobile-back-button" class="mobile-back-button secondary-button" type="button" aria-label="Zurück zur Übersicht">←</button>
          <div class="chat-heading">
            <h1 id="chat-title"></h1>
            <p id="chat-kind"></p>
          </div>
        </header>
        <div id="message-list" class="message-list"></div>
        <form id="compose-form" class="compose-form">
          <label id="compose-subject-label" class="compose-subject">
            <span>Subject</span>
            <input id="compose-subject" readonly />
          </label>
          <label class="compose-body">
            <span class="sr-only">Nachricht</span>
            <textarea id="compose-body" rows="3" placeholder="Nachricht schreiben…"></textarea>
          </label>
          <button id="send-button" type="submit">Senden</button>
        </form>
      </main>
    </div>
    <p id="error-banner" class="error-banner" role="alert" hidden></p>
  `;

  byId<HTMLDivElement>("own-jid").textContent = state.ownJid;
  const errorBanner = byId<HTMLParagraphElement>("error-banner");
  errorBanner.hidden = !state.error;
  errorBanner.textContent = state.error ?? "";

  const sections = byId<HTMLDivElement>("conversation-sections");
  renderConversationSection(sections, "direct");
  renderConversationSection(sections, "group");
  renderConversationSection(sections, "mail");

  const newKind = byId<HTMLSelectElement>("new-kind");
  const newTarget = byId<HTMLInputElement>("new-target");
  const newSubject = byId<HTMLInputElement>("new-subject");
  newKind.value = state.newKind;
  newTarget.value = state.newTarget;
  newSubject.value = state.newSubject;
  byId<HTMLLabelElement>("new-subject-label").hidden = state.newKind !== "mail";
  newSubject.required = state.newKind === "mail";

  newKind.addEventListener("change", () => {
    state.newKind = newKind.value as ConversationKind;
    render();
  });
  newTarget.addEventListener("input", () => {
    state.newTarget = newTarget.value;
  });
  newSubject.addEventListener("input", () => {
    state.newSubject = newSubject.value;
  });

  byId<HTMLFormElement>("new-conversation").addEventListener("submit", (event) => {
    event.preventDefault();
    openConversation();
  });

  byId<HTMLButtonElement>("disconnect-button").addEventListener("click", () => {
    void xmppService.disconnect().catch((error: unknown) => {
      state.error = errorMessage(error);
      render();
    });
  });

  byId<HTMLButtonElement>("mobile-back-button").addEventListener("click", () => {
    state.mobilePanel = "list";
    xmppService.setActiveGroup(null);
    render();
  });

  renderActiveConversation();
}

function renderConversationSection(
  container: HTMLElement,
  kind: ConversationKind
): void {
  const conversations = Array.from(state.conversations.values())
    .filter((conversation) => conversation.kind === kind)
    .sort((left, right) => left.title.localeCompare(right.title));

  const section = element("section", `conversation-section ${kind}-section`);
  const heading = element("h2", "section-heading");
  heading.append(
    element("span", "", kindLabels[kind]),
    element("span", "section-count", String(conversations.length))
  );
  section.append(heading);

  if (conversations.length === 0) {
    section.append(element("p", "empty-section", "Keine Einträge"));
  }

  for (const conversation of conversations) {
    const button = element("button", "conversation-item");
    button.type = "button";
    if (conversation.id === state.activeId) {
      button.classList.add("active");
      button.setAttribute("aria-current", "true");
    }

    const lastMessage = conversation.messages.at(-1);
    button.append(
      element("span", "conversation-title", conversation.title),
      element(
        "span",
        "conversation-preview",
        lastMessage?.body || "Noch keine Nachrichten"
      )
    );
    button.addEventListener("click", () => {
      state.activeId = conversation.id;
      xmppService.setActiveGroup(conversation.kind === "group" ? conversation.peerJid : null);
      state.mobilePanel = "chat";
      state.composeBody = "";
      state.error = null;
      render();
    });
    section.append(button);
  }

  container.append(section);
}

function openConversation(): void {
  try {
    const peerJid = bareJid(state.newTarget);
    if (!peerJid) throw new Error("Eine JID ist erforderlich.");

    const identity = createConversationIdentity(
      state.newKind,
      peerJid,
      state.newSubject
    );
    if (!state.conversations.has(identity.id)) {
      state.conversations.set(identity.id, { ...identity, messages: [] });
    }

    state.activeId = identity.id;
    xmppService.setActiveGroup(identity.kind === "group" ? identity.peerJid : null);
    state.mobilePanel = "chat";
    state.composeBody = "";
    state.newTarget = "";
    state.newSubject = "";
    state.error = null;
    render();
  } catch (error) {
    state.error = errorMessage(error);
    render();
  }
}

function renderActiveConversation(): void {
  const conversation = activeConversation();
  const title = byId<HTMLHeadingElement>("chat-title");
  const kind = byId<HTMLParagraphElement>("chat-kind");
  const list = byId<HTMLDivElement>("message-list");
  const composeSubjectLabel = byId<HTMLLabelElement>("compose-subject-label");
  const composeSubject = byId<HTMLInputElement>("compose-subject");
  const composeBody = byId<HTMLTextAreaElement>("compose-body");
  const sendButton = byId<HTMLButtonElement>("send-button");

  title.textContent = conversation?.title ?? "Keine Unterhaltung ausgewählt";
  kind.textContent = conversation
    ? `${kindLabels[conversation.kind]} · MLS 0x0001 / Direct TLS 1.3`
    : "Wähle eine Unterhaltung oder öffne eine neue.";
  composeSubjectLabel.hidden = conversation?.kind !== "mail";
  composeSubject.value = conversation?.kind === "mail" ? conversation.title : "";
  composeBody.value = state.composeBody;
  composeBody.disabled = !conversation || state.sending;
  sendButton.disabled = !conversation || !conversation.peerJid || state.sending;
  sendButton.textContent = state.sending ? "Sende…" : "Senden";

  if (!conversation) {
    list.append(element("p", "empty-chat", "Noch keine Unterhaltung geöffnet."));
  } else if (conversation.messages.length === 0) {
    list.append(element("p", "empty-chat", "Noch keine Nachrichten."));
  } else {
    for (const message of conversation.messages) {
      list.append(renderMessage(message, conversation.kind));
    }
  }

  list.scrollTop = list.scrollHeight;

  composeBody.addEventListener("input", () => {
    state.composeBody = composeBody.value;
  });

  byId<HTMLFormElement>("compose-form").addEventListener("submit", (event) => {
    event.preventDefault();
    void sendActiveMessage();
  });
}

function renderMessage(
  message: ChatMessage,
  kind: ConversationKind
): HTMLElement {
  const article = element(
    "article",
    `message ${message.isOwn ? "own-message" : "other-message"}${message.decryptionError ? " decryption-error" : ""}`
  );
  const metadata = element("div", "message-metadata");
  metadata.append(
    element(
      "span",
      "message-sender",
      message.isOwn ? "Du" : message.from || "Unbekannt"
    ),
    element("time", "message-time", formatTime(message.timestamp))
  );
  article.append(metadata);

  if (kind === "mail" && message.subject) {
    article.append(element("div", "message-subject", message.subject));
  }
  article.append(element("div", "message-body", message.body));
  return article;
}

function formatTime(timestamp: string): string {
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleTimeString("de-DE", {
    hour: "2-digit",
    minute: "2-digit",
  });
}

async function sendActiveMessage(): Promise<void> {
  const conversation = activeConversation();
  if (!conversation || state.sending) return;

  state.sending = true;
  state.error = null;
  render();

  try {
    const sent = await xmppService.sendMessage({
      to: conversation.peerJid,
      body: state.composeBody,
      kind: conversation.kind,
      subject: conversation.kind === "mail" ? conversation.title : undefined,
    });
    state.composeBody = "";
    upsertMessage(sent);
  } catch (error) {
    state.error = errorMessage(error);
  } finally {
    state.sending = false;
    render();
  }
}

function upsertMessage(message: IncomingMessage | ChatMessage): void {
  const chatMessage = "isOwn" in message
    ? message
    : toChatMessage(message, state.ownJid);
  const identity = getConversationIdentity(chatMessage, state.ownJid);
  let conversation = state.conversations.get(identity.id);

  if (!conversation) {
    conversation = { ...identity, messages: [] };
    state.conversations.set(identity.id, conversation);
  } else {
    conversation.peerJid = identity.peerJid || conversation.peerJid;
    if (identity.kind !== "mail" && identity.title !== "Unbekannt") {
      conversation.title = identity.title;
    }
  }

  if (!conversation.messages.some((existing) => existing.id === chatMessage.id)) {
    conversation.messages.push(chatMessage);
  }
  if (!state.activeId) {
    state.activeId = identity.id;
    xmppService.setActiveGroup(identity.kind === "group" ? identity.peerJid : null);
  }
  render();
  if (chatMessage.kind === "group" && chatMessage.seq && state.activeId === identity.id) {
    void xmppService.markDisplayed(identity.peerJid, chatMessage.seq).catch((error: unknown) => {
      state.error = errorMessage(error);
    });
  }
}

xmppService.onStatus((payload) => {
  state.status = payload.status;
  if (payload.jid) state.ownJid = payload.jid;
  if (payload.status === "disconnected") {
    xmppService.setActiveGroup(null);
    state.ownJid = "";
    state.conversations.clear();
    state.activeId = null;
    state.mobilePanel = "list";
    state.composeBody = "";
  }
  render();
});

xmppService.onMessage((message) => upsertMessage(message));

xmppService.onError((message) => {
  state.error = message;
  render();
});

render();
