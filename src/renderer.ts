import { XmppService, type ConnectionStatus } from "./xmpp-service.js";
import type { MailSetupChallenge } from "./mail-service.js";
import {
  bareJid,
  createConversationIdentity,
  createMailDraftIdentity,
  getConversationIdentity,
  toChatMessage,
  type ChatMessage,
  type ConversationIdentity,
  type ConversationKind,
  type IncomingMessage,
} from "./messages.js";
import { channelAddress, type SpaceListEntry } from "./protocols/groups.js";
import { formatRecoveryCode } from "./protocols/recovery.js";
import { getLogText, installErrorHooks, logError, logLine, onLog } from "./logger.js";
import { isTauri, native, onNativeLog } from "./tauri.js";

const xmppService = new XmppService();

interface Conversation extends ConversationIdentity {
  messages: ChatMessage[];
}

interface RendererState {
  status: ConnectionStatus;
  ownJid: string;
  conversations: Map<string, Conversation>;
  spaces: SpaceListEntry[];
  activeId: string | null;
  mobilePanel: "list" | "chat";
  composeBody: string;
  newKind: ConversationKind;
  newTarget: string;
  newSubject: string;
  newRecipients: string;
  mailSetup: MailSetupChallenge | null;
  mailSetupCode: string;
  mailSetupConfirmed: boolean;
  resetPassword: string;
  resetConfirmation: string;
  approvalCodes: Map<string, string>;
  login: {
    jid: string;
    password: string;
    service: string;
    recoveryCode: string;
    mailService: string;
    allowDegraded: boolean;
  };
  error: string | null;
  busy: boolean;
  sending: boolean;
}

const state: RendererState = {
  status: "disconnected",
  ownJid: "",
  conversations: new Map(),
  spaces: [],
  activeId: null,
  mobilePanel: "list",
  composeBody: "",
  newKind: "direct",
  newTarget: "",
  newSubject: "",
  newRecipients: "",
  mailSetup: null,
  mailSetupCode: "",
  mailSetupConfirmed: false,
  resetPassword: "",
  resetConfirmation: "",
  approvalCodes: new Map(),
  login: {
    jid: "",
    password: "",
    service: "",
    recoveryCode: "",
    mailService: "",
    allowDegraded: false,
  },
  error: null,
  busy: false,
  sending: false,
};

const kindLabels: Record<ConversationKind, string> = {
  direct: "Nachrichten",
  group: "Spaces",
  mail: "Mail Topics",
};

function element<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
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

function updateLogPanel(): void {
  const panel = document.getElementById("log-panel");
  if (!panel) return;
  panel.textContent = getLogText();
  panel.scrollTop = panel.scrollHeight;
}

function activeConversation(): Conversation | null {
  return state.activeId ? state.conversations.get(state.activeId) ?? null : null;
}

function render(): void {
  const root = byId<HTMLDivElement>("app");
  root.replaceChildren();
  if (state.status === "connected" || state.status === "degraded") renderMain(root);
  else if (state.status === "linking") renderLinking(root);
  else renderLogin(root);
}

function renderLogin(root: HTMLElement): void {
  root.innerHTML = `
    <main class="login-layout">
      <section class="login-card">
        <p class="eyebrow">Tauri 2</p>
        <h1>XMPP Client</h1>
        <p class="login-intro">MLS-Chats, Spaces und OpenPGP-Mail-Topics über Direct TLS 1.3.</p>
        <form id="login-form" class="login-form">
          <label><span>JID</span><input id="login-jid" autocomplete="username" placeholder="name@example.org" required /></label>
          <label><span>Passwort</span><input id="login-password" type="password" autocomplete="current-password" required /></label>
          <label><span>XMPP-Service (leer = automatisch)</span><input id="login-service" placeholder="SRV-Autodetect oder xmpps://example.org:5223" /></label>
          <label><span>Recovery-Code (nur zur Mail-Wiederherstellung)</span><input id="login-recovery" autocomplete="off" placeholder="32 Base32-Zeichen" /></label>
          <label><span>Mail-Service (optional)</span><input id="login-mail-service" placeholder="mail.example.org" /></label>
          <label class="degraded-option"><input id="login-degraded" type="checkbox" /><span>Bei MLS-/Entschlüsselungsfehlern eingeschränkt anmelden (MLS-Chats nur lesen, kein Klartext-Fallback)</span></label>
          <button id="login-submit" type="submit">Verbinden</button>
        </form>
        <p id="login-error" class="form-error" role="alert" hidden></p>
        <p class="login-hint">Ohne Service-Angabe wird <code>_xmpps-client._tcp.&lt;JID-Domain&gt;</code> per SRV gesucht, sonst die JID-Domain auf Port 5223 verwendet. STARTTLS, WebSocket und Legacy-Login sind deaktiviert.</p>
        ${renderResetForm()}
        <details class="log-panel" open>
          <summary>Verbindungs-Logs</summary>
          <pre id="log-panel"></pre>
        </details>
      </section>
    </main>
  `;
  const jidInput = byId<HTMLInputElement>("login-jid");
  const passwordInput = byId<HTMLInputElement>("login-password");
  const serviceInput = byId<HTMLInputElement>("login-service");
  const recoveryInput = byId<HTMLInputElement>("login-recovery");
  const mailServiceInput = byId<HTMLInputElement>("login-mail-service");
  const degradedInput = byId<HTMLInputElement>("login-degraded");
  const submitButton = byId<HTMLButtonElement>("login-submit");
  const error = byId<HTMLParagraphElement>("login-error");
  jidInput.value = state.login.jid;
  passwordInput.value = state.login.password;
  serviceInput.value = state.login.service;
  recoveryInput.value = state.login.recoveryCode;
  mailServiceInput.value = state.login.mailService;
  degradedInput.checked = state.login.allowDegraded;
  for (const input of [jidInput, passwordInput, serviceInput, recoveryInput, mailServiceInput, degradedInput]) {
    input.disabled = state.busy;
  }
  submitButton.disabled = state.busy;
  submitButton.textContent = state.busy ? "Verbinde…" : "Verbinden";
  error.hidden = !state.error;
  error.textContent = state.error ?? "";
  jidInput.addEventListener("input", () => { state.login.jid = jidInput.value; });
  passwordInput.addEventListener("input", () => { state.login.password = passwordInput.value; });
  serviceInput.addEventListener("input", () => { state.login.service = serviceInput.value; });
  recoveryInput.addEventListener("input", () => { state.login.recoveryCode = recoveryInput.value; });
  mailServiceInput.addEventListener("input", () => { state.login.mailService = mailServiceInput.value; });
  degradedInput.addEventListener("change", () => { state.login.allowDegraded = degradedInput.checked; });
  byId<HTMLFormElement>("login-form").addEventListener("submit", (event) => {
    event.preventDefault();
    void connect();
  });
  installResetForm();
  updateLogPanel();
}

async function connect(reset = false): Promise<void> {
  state.error = null;
  state.busy = true;
  render();
  try {
    const result = await xmppService.connect(reset ? {
      ...state.login,
      password: state.resetPassword,
      resetIdentity: true,
      resetConfirmation: state.resetConfirmation,
    } : { ...state.login });
    state.ownJid = result.jid;
    state.status = result.status;
    state.login.password = "";
    state.login.recoveryCode = "";
    if (result.status !== "linking") {
      state.resetPassword = "";
      state.resetConfirmation = "";
    }
  } catch (error) {
    state.status = "disconnected";
    state.error = errorMessage(error);
  } finally {
    state.busy = false;
    render();
  }
}

function renderResetForm(): string {
  return `
    <details class="reset-panel">
      <summary>Identität verloren? Reset</summary>
      <p>Der Reset entfernt alle bisherigen MLS-Geräte. Kontakte sehen die Identitätsänderung; alte MLS-Zustände werden nicht übernommen.</p>
      <form id="reset-form" class="login-form">
        <label><span>Frisches Passwort</span><input id="reset-password" type="password" autocomplete="current-password" required /></label>
        <label><span>Zur Bestätigung RESET eingeben</span><input id="reset-confirmation" autocomplete="off" placeholder="RESET" required /></label>
        <button id="reset-submit" class="danger-button" type="submit">MLS-Identität zurücksetzen</button>
      </form>
    </details>
  `;
}

function installResetForm(): void {
  const form = document.getElementById("reset-form") as HTMLFormElement | null;
  if (!form) return;
  const password = byId<HTMLInputElement>("reset-password");
  const confirmation = byId<HTMLInputElement>("reset-confirmation");
  const submit = byId<HTMLButtonElement>("reset-submit");
  password.value = state.resetPassword;
  confirmation.value = state.resetConfirmation;
  password.disabled = state.busy;
  confirmation.disabled = state.busy;
  submit.disabled = state.busy;
  password.addEventListener("input", () => { state.resetPassword = password.value; });
  confirmation.addEventListener("input", () => { state.resetConfirmation = confirmation.value; });
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    void connect(true);
  });
}

function renderLinking(root: HTMLElement): void {
  const link = xmppService.deviceLinkState;
  root.innerHTML = `
    <main class="login-layout">
      <section class="login-card">
        <p class="eyebrow">MLS Device Linking</p>
        <h1>Gerät verknüpfen</h1>
        <p>Angemeldet als <strong id="linking-jid"></strong></p>
        <p id="linking-message"></p>
        <p id="linking-code-row" class="linking-code-row">Code auf dem Bestandsgerät eingeben: <code id="linking-code" class="linking-code"></code></p>
        <div class="button-row">
          <button id="linking-complete" type="button">Zertifikat prüfen und Gerät aktivieren</button>
          <button id="linking-degraded" class="secondary-button" type="button">Ohne Entschlüsselung fortfahren</button>
          <button id="linking-retry" class="secondary-button" type="button">Status aktualisieren</button>
          <button id="linking-disconnect" class="secondary-button" type="button">Trennen</button>
        </div>
        <p id="login-error" class="form-error" role="alert" hidden></p>
        ${renderResetForm()}
      </section>
    </main>
  `;
  byId<HTMLElement>("linking-jid").textContent = state.ownJid;
  byId<HTMLElement>("linking-message").textContent = link?.message ?? "Geräteanfrage wird vorbereitet…";
  const codeRow = byId<HTMLParagraphElement>("linking-code-row");
  codeRow.hidden = !link?.code;
  byId<HTMLElement>("linking-code").textContent = link?.code ?? "";
  const complete = byId<HTMLButtonElement>("linking-complete");
  complete.hidden = !link?.certificateReady;
  complete.disabled = state.busy;
  byId<HTMLButtonElement>("linking-degraded").disabled = state.busy;
  byId<HTMLButtonElement>("linking-retry").disabled = state.busy;
  byId<HTMLButtonElement>("linking-disconnect").disabled = state.busy;
  const error = byId<HTMLParagraphElement>("login-error");
  error.hidden = !state.error;
  error.textContent = state.error ?? "";
  complete.addEventListener("click", () => { void completeDeviceLink(); });
  byId<HTMLButtonElement>("linking-degraded").addEventListener("click", () => { void continueDegraded(); });
  byId<HTMLButtonElement>("linking-retry").addEventListener("click", () => { void retryDeviceLink(); });
  byId<HTMLButtonElement>("linking-disconnect").addEventListener("click", () => { void disconnect(); });
  installResetForm();
}

async function retryDeviceLink(): Promise<void> {
  state.error = null;
  state.busy = true;
  render();
  try {
    await xmppService.retryDeviceLink();
  } catch (error) {
    state.error = errorMessage(error);
  } finally {
    state.busy = false;
    render();
  }
}

async function completeDeviceLink(): Promise<void> {
  state.error = null;
  state.busy = true;
  render();
  try {
    const result = await xmppService.completeDeviceLink();
    state.ownJid = result.jid;
    state.status = result.status;
    state.resetPassword = "";
    state.resetConfirmation = "";
  } catch (error) {
    state.error = errorMessage(error);
  } finally {
    state.busy = false;
    render();
  }
}

async function continueDegraded(): Promise<void> {
  state.error = null;
  state.busy = true;
  render();
  try {
    const result = await xmppService.continueDegraded();
    state.ownJid = result.jid;
    state.status = result.status;
    state.resetPassword = "";
    state.resetConfirmation = "";
  } catch (error) {
    state.error = errorMessage(error);
  } finally {
    state.busy = false;
    render();
  }
}

async function disconnect(): Promise<void> {
  state.error = null;
  try {
    await xmppService.disconnect();
  } catch (error) {
    state.error = errorMessage(error);
    render();
  }
}

function renderMain(root: HTMLElement): void {
  root.innerHTML = `
    <div class="app-shell ${state.mobilePanel === "chat" && activeConversation() ? "mobile-show-chat" : ""}">
      <aside class="sidebar">
        <div class="account-panel">
          <div><span class="account-label">Angemeldet als</span><div id="own-jid" class="own-jid"></div></div>
          <button id="disconnect-button" class="secondary-button" type="button">Trennen</button>
        </div>
        <div id="mail-setup"></div>
        <div id="conversation-sections" class="conversation-sections"></div>
        <form id="new-conversation" class="new-conversation">
          <h2>Unterhaltung öffnen</h2>
          <label><span>Bereich</span><select id="new-kind">
            <option value="direct">Nachricht</option>
            <option value="group">Space / Gruppe</option>
            <option value="mail">Mail Topic</option>
          </select></label>
          <label><span id="new-target-label-text">JID</span><input id="new-target" required /></label>
          <label id="new-recipients-label"><span>Empfänger (kommagetrennt)</span><input id="new-recipients" /></label>
          <label id="new-subject-label"><span id="new-subject-label-text">Subject</span><input id="new-subject" /></label>
          <button class="secondary-button" type="submit">Öffnen / Erstellen</button>
        </form>
      </aside>
      <main class="chat-panel">
        <header class="chat-header">
          <button id="mobile-back-button" class="mobile-back-button secondary-button" type="button" aria-label="Zurück zur Übersicht">←</button>
          <div class="chat-heading"><h1 id="chat-title"></h1><p id="chat-kind"></p></div>
        </header>
        ${state.status === "degraded" ? `<p class="degraded-warning" role="alert">Eingeschränkter Login: MLS-Nachrichten können nicht zuverlässig entschlüsselt werden und MLS-Versand ist deaktiviert. Unverschlüsselte Nachrichten werden weiterhin verworfen.</p>` : ""}
        <div id="message-list" class="message-list"></div>
        <form id="compose-form" class="compose-form">
          <label id="compose-subject-label" class="compose-subject"><span>Topic</span><input id="compose-subject" readonly /></label>
          <label class="compose-body"><span class="sr-only">Nachricht</span><textarea id="compose-body" rows="3" placeholder="Nachricht schreiben…"></textarea></label>
          <button id="send-button" type="submit">Senden</button>
        </form>
      </main>
    </div>
    <section id="link-requests" class="link-requests" hidden></section>
    <p id="error-banner" class="error-banner" role="alert" hidden></p>
    <details class="log-panel">
      <summary>Logs</summary>
      <pre id="log-panel"></pre>
    </details>
  `;
  byId<HTMLDivElement>("own-jid").textContent = state.ownJid;
  const errorBanner = byId<HTMLParagraphElement>("error-banner");
  errorBanner.hidden = !state.error;
  errorBanner.textContent = state.error ?? "";
  renderMailSetup(byId<HTMLDivElement>("mail-setup"));
  const sections = byId<HTMLDivElement>("conversation-sections");
  renderConversationSection(sections, "direct");
  renderSpaceSections(sections);
  renderConversationSection(sections, "mail");
  setupNewConversationForm();
  byId<HTMLButtonElement>("disconnect-button").addEventListener("click", () => {
    void disconnect();
  });
  byId<HTMLButtonElement>("mobile-back-button").addEventListener("click", () => {
    state.mobilePanel = "list";
    xmppService.setActiveGroup(null);
    render();
  });
  renderActiveConversation();
  renderLinkRequests();
  updateLogPanel();
}

function renderLinkRequests(): void {
  const container = document.getElementById("link-requests");
  if (!container) return;
  const requests = xmppService.deviceLinkRequests;
  container.hidden = requests.length === 0;
  container.replaceChildren();
  if (requests.length === 0) return;
  container.append(element("h2", "section-heading", "Geräteverknüpfung"));
  for (const request of requests) {
    const article = element("article", "link-request");
    article.append(
      element("h3", "", request.name || request.deviceId),
      element("p", "", request.deviceId),
    );
    if (request.stage === "pending") {
      const button = element("button", "secondary-button", "Verknüpfung starten");
      button.addEventListener("click", () => { void beginDeviceApproval(request.deviceId); });
      article.append(button);
    } else if (request.stage === "confirm-sent") {
      article.append(element("p", "", "Bestätigung gesendet. Warte auf die Nonce des neuen Geräts…"));
    } else {
      article.append(element("p", "", "Gib den sechsstelligen Code ein, der auf dem neuen Gerät angezeigt wird."));
      const form = element("form", "login-form");
      const input = element("input");
      input.type = "text";
      input.inputMode = "numeric";
      input.autocomplete = "off";
      input.maxLength = 7;
      input.placeholder = "827 876";
      input.value = state.approvalCodes.get(request.deviceId) ?? "";
      input.addEventListener("input", () => {
        state.approvalCodes.set(request.deviceId, input.value);
      });
      const button = element("button", "", "Code prüfen und Gerät freischalten");
      button.type = "submit";
      button.disabled = state.busy;
      form.append(input, button);
      form.addEventListener("submit", (event) => {
        event.preventDefault();
        void approveDevice(request.deviceId);
      });
      article.append(form);
    }
    container.append(article);
  }
}

async function beginDeviceApproval(deviceId: string): Promise<void> {
  state.error = null;
  state.busy = true;
  render();
  try {
    await xmppService.beginDeviceApproval(deviceId);
  } catch (error) {
    state.error = errorMessage(error);
  } finally {
    state.busy = false;
    render();
  }
}

async function approveDevice(deviceId: string): Promise<void> {
  state.error = null;
  state.busy = true;
  render();
  try {
    await xmppService.approveDevice(deviceId, state.approvalCodes.get(deviceId) ?? "");
    state.approvalCodes.delete(deviceId);
  } catch (error) {
    state.error = errorMessage(error);
    state.approvalCodes.delete(deviceId);
  } finally {
    state.busy = false;
    render();
  }
}

function renderMailSetup(container: HTMLElement): void {
  if (xmppService.mailReady) return;
  const section = element("section", "mail-setup-panel");
  section.append(element("h2", "section-heading", "Mail Topics einrichten"));
  if (state.mailSetup?.generated && state.mailSetup.code) {
    section.append(
      element("p", "", "Diesen neuen Recovery-Code sicher außerhalb des Geräts aufbewahren:"),
      element("code", "recovery-code", formatRecoveryCode(state.mailSetup.code)),
    );
    const confirmation = element("label", "recovery-confirmation");
    const checkbox = element("input");
    checkbox.type = "checkbox";
    checkbox.checked = state.mailSetupConfirmed;
    checkbox.addEventListener("change", () => {
      state.mailSetupConfirmed = checkbox.checked;
      byId<HTMLButtonElement>("mail-setup-complete").disabled = !checkbox.checked || state.busy;
    });
    confirmation.append(checkbox, element("span", "", "Ich habe den Code sicher aufbewahrt."));
    section.append(confirmation);
  } else {
    section.append(element("p", "", "Recovery-Code eingeben, um vorhandene Mail-Keys wiederherzustellen oder ein Backup zu erneuern."));
    const input = element("input");
    input.id = "mail-setup-code";
    input.value = state.mailSetupCode;
    input.autocomplete = "off";
    input.placeholder = "Recovery-Code";
    input.addEventListener("input", () => { state.mailSetupCode = input.value; });
    section.append(input);
  }
  const button = element("button", "secondary-button", state.mailSetup?.generated ? "Code bestätigt, Mail einrichten" : "Einrichten / Wiederherstellen");
  button.id = "mail-setup-complete";
  button.type = "button";
  button.disabled = state.busy || Boolean(state.mailSetup?.generated && !state.mailSetupConfirmed);
  button.addEventListener("click", () => { void completeMailSetup(); });
  section.append(button);
  container.append(section);
}

async function completeMailSetup(): Promise<void> {
  state.busy = true;
  state.error = null;
  render();
  try {
    let challenge = state.mailSetup;
    if (!challenge || !challenge.generated) {
      challenge = await xmppService.prepareMailSetup(state.mailSetupCode);
      state.mailSetup = challenge;
      if (challenge.requiresCode) throw new Error("Recovery-Code erforderlich.");
      if (challenge.generated) {
        state.mailSetupConfirmed = false;
        return;
      }
    }
    await xmppService.completeMailSetup(challenge, state.mailSetupCode || challenge.code);
    state.mailSetup = null;
    state.mailSetupCode = "";
    state.mailSetupConfirmed = false;
  } catch (error) {
    state.error = errorMessage(error);
  } finally {
    state.busy = false;
    render();
  }
}

function setupNewConversationForm(): void {
  const kind = byId<HTMLSelectElement>("new-kind");
  const target = byId<HTMLInputElement>("new-target");
  const subject = byId<HTMLInputElement>("new-subject");
  const recipients = byId<HTMLInputElement>("new-recipients");
  kind.value = state.newKind;
  target.value = state.newTarget;
  subject.value = state.newSubject;
  recipients.value = state.newRecipients;
  byId<HTMLSpanElement>("new-target-label-text").textContent = state.newKind === "group"
    ? "Volle Channel-JID oder Group-Service für neuen Space"
    : state.newKind === "mail" ? "Mail-Service (optional)" : "JID";
  byId<HTMLSpanElement>("new-subject-label-text").textContent = state.newKind === "group" ? "Space-Name" : "Subject";
  byId<HTMLLabelElement>("new-subject-label").hidden = state.newKind === "direct";
  byId<HTMLLabelElement>("new-recipients-label").hidden = state.newKind === "direct";
  subject.required = state.newKind === "mail";
  recipients.required = state.newKind === "mail";
  target.required = state.newKind !== "mail";
  target.placeholder = state.newKind === "group"
    ? "space@groups.example/channel oder groups.example"
    : state.newKind === "mail" ? "mail.example.org (oder Discovery)" : "name@example.org";
  kind.addEventListener("change", () => {
    state.newKind = kind.value as ConversationKind;
    render();
  });
  target.addEventListener("input", () => { state.newTarget = target.value; });
  subject.addEventListener("input", () => { state.newSubject = subject.value; });
  recipients.addEventListener("input", () => { state.newRecipients = recipients.value; });
  byId<HTMLFormElement>("new-conversation").addEventListener("submit", (event) => {
    event.preventDefault();
    void openConversation();
  });
}

function renderConversationSection(container: HTMLElement, kind: Exclude<ConversationKind, "group">): void {
  const conversations = Array.from(state.conversations.values())
    .filter((conversation) => conversation.kind === kind)
    .sort((left, right) => left.title.localeCompare(right.title));
  const section = element("section", `conversation-section ${kind}-section`);
  const heading = element("h2", "section-heading");
  heading.append(element("span", "", kindLabels[kind]), element("span", "section-count", String(conversations.length)));
  section.append(heading);
  if (conversations.length === 0) section.append(element("p", "empty-section", "Keine Einträge"));
  for (const conversation of conversations) section.append(conversationButton(conversation));
  container.append(section);
}

function renderSpaceSections(container: HTMLElement): void {
  const section = element("section", "conversation-section group-section");
  const conversations = Array.from(state.conversations.values()).filter((conversation) => conversation.kind === "group");
  const heading = element("h2", "section-heading");
  heading.append(element("span", "", kindLabels.group), element("span", "section-count", String(conversations.length)));
  section.append(heading);
  const spaces = new Map<string, Conversation[]>();
  for (const conversation of conversations) {
    const key = conversation.spaceJid ?? "unknown";
    spaces.set(key, [...spaces.get(key) ?? [], conversation]);
  }
  if (spaces.size === 0) section.append(element("p", "empty-section", "Keine Spaces"));
  for (const [spaceJid, channels] of spaces) {
    const space = element("div", "space-group");
    const sample = channels[0];
    const spaceName = state.spaces.find((entry) => entry.jid === spaceJid)?.name ?? sample.spaceJid ?? spaceJid;
    space.append(element("h3", "space-title", spaceName));
    channels.sort((left, right) =>
      (left.position ?? 0) - (right.position ?? 0) ||
      (left.category ?? "").localeCompare(right.category ?? "") ||
      (left.channelId ?? "").localeCompare(right.channelId ?? ""),
    );
    let category = "";
    for (const conversation of channels) {
      if ((conversation.category ?? "") !== category) {
        category = conversation.category ?? "";
        if (category) space.append(element("h4", "channel-category", category));
      }
      space.append(conversationButton(conversation));
    }
    section.append(space);
  }
  container.append(section);
}

function conversationButton(conversation: Conversation): HTMLButtonElement {
  const button = element("button", "conversation-item");
  button.type = "button";
  if (conversation.id === state.activeId) {
    button.classList.add("active");
    button.setAttribute("aria-current", "true");
  }
  const lastMessage = conversation.messages.at(-1);
  button.append(
    element("span", "conversation-title", conversation.title),
    element("span", "conversation-preview", lastMessage?.body || "Noch keine Nachrichten"),
  );
  button.addEventListener("click", () => {
    state.activeId = conversation.id;
    xmppService.setActiveGroup(conversation.kind === "group" ? conversation.peerJid : null);
    state.mobilePanel = "chat";
    state.composeBody = "";
    state.error = null;
    render();
  });
  return button;
}

async function openConversation(): Promise<void> {
  state.error = null;
  state.busy = true;
  render();
  try {
    let identity: ConversationIdentity;
    if (state.newKind === "mail") {
      identity = createMailDraftIdentity(state.newSubject, splitRecipients(state.newRecipients), state.newTarget);
      state.conversations.set(identity.id, { ...identity, messages: [] });
    } else if (state.newKind === "group" && !state.newTarget.includes("@")) {
      const space = await xmppService.createSpace({
        service: state.newTarget,
        name: state.newSubject || "Gruppe",
        members: splitRecipients(state.newRecipients),
      });
      const channel = space.channels.find((candidate) => !candidate.private);
      if (!channel) throw new Error("Der neue Space hat keinen offenen Channel.");
      identity = createConversationIdentity("group", channelAddress(space.jid, channel.id), space.name ?? space.jid, {
        spaceJid: space.jid,
        channelId: channel.id,
        category: channel.category,
        position: channel.position,
      });
      if (!state.conversations.has(identity.id)) state.conversations.set(identity.id, { ...identity, messages: [] });
    } else {
      identity = createConversationIdentity(state.newKind, state.newTarget, state.newSubject || undefined);
      if (!state.conversations.has(identity.id)) state.conversations.set(identity.id, { ...identity, messages: [] });
    }
    state.activeId = identity.id;
    xmppService.setActiveGroup(identity.kind === "group" ? identity.peerJid : null);
    state.mobilePanel = "chat";
    state.composeBody = "";
    state.newTarget = "";
    state.newSubject = "";
    state.newRecipients = "";
  } catch (error) {
    state.error = errorMessage(error);
  } finally {
    state.busy = false;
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
  const recipients = conversation?.kind === "mail" && conversation.recipients?.length
    ? ` · An: ${conversation.recipients.join(", ")}`
    : "";
  kind.textContent = conversation
    ? `${conversation.kind === "mail" ? "Mail Topics 0.0.9 · OpenPGP RFC 9580" : "MLS 0.0.11 · Ciphersuite 0x0001 · Direct TLS 1.3"}${recipients}`
    : "Wähle eine Unterhaltung oder öffne eine neue.";
  composeSubjectLabel.hidden = conversation?.kind !== "mail";
  composeSubject.value = conversation?.kind === "mail" ? conversation.title : "";
  const mlsUnavailable = state.status === "degraded" && conversation !== null && conversation.kind !== "mail";
  composeBody.value = state.composeBody;
  composeBody.disabled = !conversation || state.sending || mlsUnavailable;
  composeBody.placeholder = mlsUnavailable ? "MLS ist im eingeschränkten Login nicht verfügbar." : "Nachricht schreiben…";
  sendButton.disabled = !conversation || state.sending || mlsUnavailable ||
    (conversation.kind !== "mail" && !conversation.peerJid) ||
    (conversation.kind === "mail" && !conversation.peerJid && !conversation.recipients?.length);
  sendButton.textContent = state.sending ? "Sende…" : "Senden";
  if (!conversation) list.append(element("p", "empty-chat", "Noch keine Unterhaltung geöffnet."));
  else if (conversation.messages.length === 0) list.append(element("p", "empty-chat", "Noch keine Nachrichten."));
  else for (const message of conversation.messages) list.append(renderMessage(message, conversation.kind));
  list.scrollTop = list.scrollHeight;
  composeBody.addEventListener("input", () => { state.composeBody = composeBody.value; });
  byId<HTMLFormElement>("compose-form").addEventListener("submit", (event) => {
    event.preventDefault();
    void sendActiveMessage();
  });
}

function renderMessage(message: ChatMessage, kind: ConversationKind): HTMLElement {
  const article = element("article", `message ${message.isOwn ? "own-message" : "other-message"}${message.decryptionError ? " decryption-error" : ""}`);
  const metadata = element("div", "message-metadata");
  metadata.append(
    element("span", "message-sender", message.isOwn ? "Du" : (message.actor || message.from || "Unbekannt")),
    element("time", "message-time", formatTime(message.timestamp)),
  );
  article.append(metadata);
  if (kind === "mail" && message.subject) article.append(element("div", "message-subject", message.subject));
  if (message.stranger) article.append(element("div", "side-letter-warning", "From strangers – bis zur Annahme werden keine Receipts gesendet."));
  if (message.side) article.append(element("div", "side-letter-warning", `Side Letter ${message.side} – nur an die genannten Mitglieder.`));
  if (message.edited) article.append(element("div", "edited-marker", "Bearbeitet; frühere Versionen bleiben in der History."));
  if (message.gap) article.append(element("div", "gap-warning", "Warnung: Der signierte Verlauf hat hier eine Lücke."));
  article.append(element("div", "message-body", message.body));
  const reactions = Object.entries(message.reactions ?? {});
  if (reactions.length > 0) {
    article.append(element("div", "message-reactions", reactions.map(([jid, emoji]) => `${emoji} ${jid}`).join(" · ")));
  }
  return article;
}

function formatTime(timestamp: string): string {
  const date = new Date(timestamp);
  if (Number.isNaN(date.getTime())) return "";
  return date.toLocaleTimeString("de-DE", { hour: "2-digit", minute: "2-digit" });
}

async function sendActiveMessage(): Promise<void> {
  const conversation = activeConversation();
  if (!conversation || state.sending) return;
  if (state.status === "degraded" && conversation.kind !== "mail") return;
  state.sending = true;
  state.error = null;
  render();
  try {
    const sent = await xmppService.sendMessage({
      to: conversation.peerJid,
      body: state.composeBody,
      kind: conversation.kind,
      subject: conversation.kind === "mail" ? conversation.title : undefined,
      recipients: conversation.recipients,
      mailService: conversation.kind === "mail" ? conversation.mailService ?? xmppService.mailService : undefined,
    });
    state.composeBody = "";
    if (conversation.kind === "mail" && !conversation.peerJid && sent.topicJid) {
      state.conversations.delete(conversation.id);
      state.activeId = null;
    }
    upsertMessage(sent);
  } catch (error) {
    state.error = errorMessage(error);
  } finally {
    state.sending = false;
    render();
  }
}

function upsertMessage(message: IncomingMessage | ChatMessage): void {
  const chatMessage = "isOwn" in message ? message : toChatMessage(message, state.ownJid);
  const identity = getConversationIdentity(chatMessage, state.ownJid);
  let conversation = state.conversations.get(identity.id);
  if (!conversation) {
    conversation = { ...identity, messages: [] };
    state.conversations.set(identity.id, conversation);
  }
  if (chatMessage.reactionTarget) {
    const target = conversation.messages.find((candidate) => candidate.id === chatMessage.reactionTarget);
    if (target) {
      target.reactions = { ...target.reactions, [chatMessage.actor ?? chatMessage.from]: chatMessage.reaction ?? "" };
    }
    render();
    return;
  }
  if (chatMessage.corrects) {
    const target = conversation.messages.find((candidate) => candidate.id === chatMessage.corrects);
    if (target && (target.actor ?? target.from) === (chatMessage.actor ?? chatMessage.from)) {
      target.previousBodies = [...target.previousBodies ?? [], target.body];
      target.body = chatMessage.body;
      target.edited = true;
      render();
      return;
    }
  }
  const existing = conversation.messages.find((candidate) => candidate.id === chatMessage.id);
  if (existing) Object.assign(existing, chatMessage);
  else conversation.messages.push(chatMessage);
  conversation.peerJid = identity.peerJid || conversation.peerJid;
  conversation.recipients = identity.recipients ?? conversation.recipients;
  if (identity.kind === "mail" && chatMessage.subject) conversation.title = chatMessage.subject;
  if (!state.activeId) {
    state.activeId = identity.id;
    xmppService.setActiveGroup(identity.kind === "group" ? identity.peerJid : null);
  }
  if (state.activeId === identity.id && chatMessage.kind === "group" && chatMessage.seq) {
    void xmppService.markDisplayed(identity.peerJid, chatMessage.seq).catch((error: unknown) => {
      state.error = errorMessage(error);
    });
  }
  if (state.activeId === identity.id && chatMessage.kind === "mail" && chatMessage.entryId &&
      !chatMessage.isOwn && !chatMessage.stranger && !chatMessage.gap) {
    void xmppService.markMailRead(identity.peerJid, chatMessage.entryId, chatMessage.side).catch((error: unknown) => {
      state.error = errorMessage(error);
    });
  }
  render();
}

xmppService.onStatus((payload) => {
  state.status = payload.status;
  if (payload.jid) state.ownJid = payload.jid;
  if (payload.status === "disconnected") {
    xmppService.setActiveGroup(null);
    state.ownJid = "";
    state.conversations.clear();
    state.spaces = [];
    state.activeId = null;
    state.mobilePanel = "list";
    state.composeBody = "";
    state.mailSetup = null;
    state.approvalCodes.clear();
    state.resetPassword = "";
    state.resetConfirmation = "";
  }
  render();
});

xmppService.onDeviceLink(() => render());
xmppService.onLinkRequests(() => {
  if (state.status === "connected") render();
});

xmppService.onSpaces((spaces) => {
  state.spaces = spaces;
  const visible = new Set<string>();
  for (const space of spaces) {
    if (space.status !== "member") continue;
    for (const channel of space.channels) {
      const jid = channelAddress(space.jid, channel.id);
      const id = `group:${jid}`;
      visible.add(id);
      const title = space.channels.length === 1
        ? space.name ?? space.jid
        : channel.name ?? "General";
      const existing = state.conversations.get(id);
      if (existing) {
        existing.title = title;
        existing.spaceJid = space.jid;
        existing.channelId = channel.id;
        existing.category = channel.category;
        existing.position = channel.position;
      } else {
        const identity = createConversationIdentity("group", jid, title, {
          spaceJid: space.jid,
          channelId: channel.id,
          category: channel.category,
          position: channel.position,
        });
        state.conversations.set(id, { ...identity, messages: [] });
      }
    }
  }
  for (const [id, conversation] of state.conversations) {
    if (conversation.kind === "group" && !visible.has(id)) state.conversations.delete(id);
  }
  render();
});

xmppService.onMessage((message) => upsertMessage(message));
xmppService.onError((message) => {
  state.error = message;
  render();
});

function splitRecipients(value: string): string[] {
  return Array.from(new Set(value.split(/[\s,;]+/).map(bareJid).filter(Boolean)));
}

installErrorHooks();
onLog(updateLogPanel);
if (isTauri()) {
  void onNativeLog((event) => {
    if (event.target === "frontend") return;
    const level = event.level === "ERROR" ? "ERROR"
      : event.level === "WARN" ? "WARN"
        : event.level === "DEBUG" ? "DEBUG" : "INFO";
    logLine(`[rust ${event.target}] ${event.message}`, level, false);
  }).catch((error: unknown) => logError("Native Log-Listener", error));
  void native.loggingStatus()
    .then((path) => logLine(`Logdatei: ${path}`))
    .catch((error: unknown) => logError("Logging-Status", error));
}
logLine("App gestartet");
render();
