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

type AppTab = "chats" | "spaces" | "mail";
type PairingRole = "new" | "existing";

interface RendererState {
  status: ConnectionStatus;
  ownJid: string;
  conversations: Map<string, Conversation>;
  spaces: SpaceListEntry[];
  activeId: string | null;
  activeTab: AppTab;
  settingsOpen: boolean;
  settingsPairingRole: PairingRole;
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
  activeTab: "chats",
  settingsOpen: false,
  settingsPairingRole: "existing",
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
  },
  error: null,
  busy: false,
  sending: false,
};

const kindLabels: Record<ConversationKind, string> = {
  direct: "Chats",
  group: "Spaces",
  mail: "Mail",
};

const tabKinds: Record<AppTab, ConversationKind> = {
  chats: "direct",
  spaces: "group",
  mail: "mail",
};

const tabLabels: Record<AppTab, string> = {
  chats: "Chats",
  spaces: "Spaces",
  mail: "Mail",
};

function tabForKind(kind: ConversationKind): AppTab {
  return kind === "direct" ? "chats" : kind === "group" ? "spaces" : "mail";
}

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
  const conversation = state.activeId ? state.conversations.get(state.activeId) ?? null : null;
  return conversation?.kind === tabKinds[state.activeTab] ? conversation : null;
}

function render(): void {
  const root = byId<HTMLDivElement>("app");
  root.replaceChildren();
  if (state.status === "connected" || state.status === "degraded") renderMain(root);
  else if (state.status === "linking") renderLinking(root);
  else renderLogin(root);
  if (state.settingsOpen && (state.status === "connected" || state.status === "degraded" || state.status === "linking")) {
    renderSettings(root);
  }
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
  const submitButton = byId<HTMLButtonElement>("login-submit");
  const error = byId<HTMLParagraphElement>("login-error");
  jidInput.value = state.login.jid;
  passwordInput.value = state.login.password;
  serviceInput.value = state.login.service;
  recoveryInput.value = state.login.recoveryCode;
  mailServiceInput.value = state.login.mailService;
  for (const input of [jidInput, passwordInput, serviceInput, recoveryInput, mailServiceInput]) {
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
          <button id="linking-create" type="button">Konto mit diesem Gerät aufsetzen</button>
          <button id="linking-degraded" class="secondary-button" type="button">Ohne Entschlüsselung fortfahren</button>
          <button id="linking-retry" class="secondary-button" type="button">${link?.deviceId ? "Pairing-Status aktualisieren" : "Code anzeigen und pairen"}</button>
          <button id="linking-disconnect" class="secondary-button" type="button">Trennen</button>
          <button id="linking-settings" class="secondary-button" type="button">Einstellungen</button>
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
  const create = byId<HTMLButtonElement>("linking-create");
  create.hidden = !link?.canCreateIdentity;
  create.disabled = state.busy;
  byId<HTMLButtonElement>("linking-degraded").disabled = state.busy;
  const retry = byId<HTMLButtonElement>("linking-retry");
  retry.hidden = Boolean(link?.canCreateIdentity);
  retry.disabled = state.busy;
  byId<HTMLButtonElement>("linking-disconnect").disabled = state.busy;
  byId<HTMLButtonElement>("linking-settings").disabled = state.busy;
  const error = byId<HTMLParagraphElement>("login-error");
  error.hidden = !state.error;
  error.textContent = state.error ?? "";
  complete.addEventListener("click", () => { void completeDeviceLink(); });
  create.addEventListener("click", () => { void createIdentity(); });
  byId<HTMLButtonElement>("linking-degraded").addEventListener("click", () => { void continueDegraded(); });
  byId<HTMLButtonElement>("linking-retry").addEventListener("click", () => { void retryDeviceLink(); });
  byId<HTMLButtonElement>("linking-disconnect").addEventListener("click", () => { void disconnect(); });
  byId<HTMLButtonElement>("linking-settings").addEventListener("click", () => {
    state.settingsPairingRole = "new";
    state.settingsOpen = true;
    render();
  });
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

async function requestNewDevicePairing(): Promise<void> {
  state.error = null;
  state.busy = true;
  render();
  try {
    await xmppService.requestNewDevicePairing();
  } catch (error) {
    state.error = errorMessage(error);
  } finally {
    state.busy = false;
    render();
  }
}

async function createIdentity(): Promise<void> {
  state.error = null;
  state.busy = true;
  render();
  try {
    const result = await xmppService.createMlsIdentity();
    state.ownJid = result.jid;
    state.status = result.status;
    state.settingsOpen = false;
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
    state.settingsOpen = false;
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
    state.settingsOpen = false;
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
          <div class="account-actions">
            <button id="settings-button" class="secondary-button" type="button">Einstellungen</button>
            <button id="disconnect-button" class="secondary-button" type="button">Trennen</button>
          </div>
        </div>
        <nav class="app-tabs" role="tablist" aria-label="Bereiche">${tabButtonsHtml()}</nav>
        <div id="mail-setup"></div>
        <div id="conversation-sections" class="conversation-sections" role="tabpanel"></div>
        <form id="new-conversation" class="new-conversation">
          <h2 id="new-conversation-title">Unterhaltung öffnen</h2>
          <label id="new-kind-label" hidden><span>Bereich</span><select id="new-kind">
            <option value="direct">Nachricht</option>
            <option value="group">Space / Gruppe</option>
            <option value="mail">Mail Topic</option>
          </select></label>
          <label><span id="new-target-label-text">JID</span><input id="new-target" required /></label>
          <label id="new-recipients-label"><span>Empfänger (kommagetrennt)</span><input id="new-recipients" /></label>
          <label id="new-subject-label"><span id="new-subject-label-text">Subject</span><input id="new-subject" /></label>
          <button id="new-conversation-submit" class="secondary-button" type="submit">Öffnen / Erstellen</button>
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
    <p id="error-banner" class="error-banner" role="alert" hidden></p>
  `;
  byId<HTMLDivElement>("own-jid").textContent = state.ownJid;
  const errorBanner = byId<HTMLParagraphElement>("error-banner");
  errorBanner.hidden = !state.error;
  errorBanner.textContent = state.error ?? "";
  renderTabNavigation();
  if (state.activeTab === "mail") renderMailSetup(byId<HTMLDivElement>("mail-setup"));
  const sections = byId<HTMLDivElement>("conversation-sections");
  if (state.activeTab === "chats") renderConversationSection(sections, "direct");
  else if (state.activeTab === "spaces") renderSpaceSections(sections);
  else renderConversationSection(sections, "mail");
  setupNewConversationForm();
  byId<HTMLButtonElement>("settings-button").addEventListener("click", () => {
    state.settingsOpen = true;
    render();
  });
  byId<HTMLButtonElement>("disconnect-button").addEventListener("click", () => {
    void disconnect();
  });
  byId<HTMLButtonElement>("mobile-back-button").addEventListener("click", () => {
    state.mobilePanel = "list";
    xmppService.setActiveGroup(null);
    render();
  });
  renderActiveConversation();
}

function tabButtonsHtml(): string {
  return (Object.keys(tabLabels) as AppTab[]).map((tab) => {
    const kind = tabKinds[tab];
    const count = Array.from(state.conversations.values()).filter((conversation) => conversation.kind === kind).length;
    const selected = state.activeTab === tab;
    return `<button id="tab-${tab}" class="app-tab${selected ? " active" : ""}" type="button" role="tab" aria-selected="${selected}" aria-controls="conversation-sections">${tabLabels[tab]}<span class="tab-count">${count}</span></button>`;
  }).join("");
}

function renderTabNavigation(): void {
  for (const tab of Object.keys(tabLabels) as AppTab[]) {
    byId<HTMLButtonElement>(`tab-${tab}`).addEventListener("click", () => switchTab(tab));
  }
}

function switchTab(tab: AppTab): void {
  state.activeTab = tab;
  state.newKind = tabKinds[tab];
  state.newTarget = "";
  state.newSubject = "";
  state.newRecipients = "";
  state.composeBody = "";
  state.mobilePanel = "list";
  state.error = null;
  if (activeConversation() === null) {
    state.activeId = Array.from(state.conversations.values())
      .find((conversation) => conversation.kind === tabKinds[tab])?.id ?? null;
  }
  const active = activeConversation();
  xmppService.setActiveGroup(active?.kind === "group" ? active.peerJid : null);
  render();
}

function renderSettings(root: HTMLElement): void {
  const backdrop = element("div", "settings-backdrop");
  const panel = element("section", "settings-panel");
  panel.setAttribute("role", "dialog");
  panel.setAttribute("aria-modal", "true");
  panel.setAttribute("aria-labelledby", "settings-title");
  const header = element("header", "settings-header");
  const title = element("h2", "", "Einstellungen");
  title.id = "settings-title";
  const close = element("button", "secondary-button", "Schließen");
  close.type = "button";
  header.append(title, close);
  const content = element("div", "settings-content");
  const logs = element("details", "log-panel settings-logs");
  logs.open = true;
  logs.append(
    element("summary", "", "Verbindungs-Logs"),
    element("pre", "", ""),
  );
  logs.querySelector("pre")!.id = "log-panel";
  panel.append(header, content, logs);
  backdrop.append(panel);
  root.append(backdrop);
  const closeSettings = () => {
    state.settingsOpen = false;
    render();
  };
  close.addEventListener("click", closeSettings);
  backdrop.addEventListener("click", (event) => {
    if (event.target === backdrop) closeSettings();
  });
  if (state.error) {
    const error = element("p", "form-error", state.error);
    error.setAttribute("role", "alert");
    content.append(error);
  }
  renderPairingRoleSelector(content);
  if (state.settingsPairingRole === "new") {
    renderNewDeviceSettings(content);
  } else {
    renderExistingDeviceSettings(content);
  }
  updateLogPanel();
}

function renderPairingRoleSelector(container: HTMLElement): void {
  const tabs = element("div", "app-tabs settings-role-tabs");
  tabs.setAttribute("role", "tablist");
  tabs.setAttribute("aria-label", "Pairing-Rolle");
  for (const role of ["new", "existing"] as PairingRole[]) {
    const selected = state.settingsPairingRole === role;
    const button = element("button", `app-tab${selected ? " active" : ""}`, role === "new" ? "Neues Gerät" : "Bestehendes Gerät");
    button.type = "button";
    button.setAttribute("role", "tab");
    button.setAttribute("aria-selected", String(selected));
    button.addEventListener("click", () => {
      state.settingsPairingRole = role;
      render();
    });
    tabs.append(button);
  }
  container.append(tabs);
}

function renderNewDeviceSettings(container: HTMLElement): void {
  const link = xmppService.deviceLinkState;
  const section = element("section", "settings-section");
  if (link?.canCreateIdentity) {
    section.append(
      element("h3", "settings-section-title", "Konto aufsetzen"),
      element("p", "settings-hint", link.message),
    );
    const actions = element("div", "button-row");
    const create = element("button", "", "Konto mit diesem Gerät aufsetzen");
    create.type = "button";
    create.disabled = state.busy;
    create.addEventListener("click", () => { void createIdentity(); });
    actions.append(create);
    section.append(actions);
    container.append(section);
    return;
  }
  section.append(
    element("h3", "settings-section-title", "MLS-Pairing: neues Gerät"),
    element("p", "settings-hint", "Dieses Gerät registriert sich ohne Zertifikat. Nachdem ein bestehendes Gerät bestätigt hat, erscheint hier der sechsstellige Code. Gib ihn auf dem bestehenden Gerät ein."),
    element("p", "settings-hint", "Der rote Knopf löscht falls vorhanden nur die Daten auf diesem Gerät, nicht die Geräte auf dem Server. Zum Pairing brauchst du danach ein anderes bestehendes Gerät."),
    element("p", "settings-status", link?.message ?? "Pairing wird vorbereitet…"),
  );
  if (link?.code) {
    const codeRow = element("p", "linking-code-row", "Code auf dem bestehenden Gerät eingeben: ");
    codeRow.append(element("code", "linking-code", link.code));
    section.append(codeRow);
  }
  const actions = element("div", "button-row");
  const request = element("button", "danger-button", link?.code
    ? "Pairing-Status aktualisieren"
    : link?.deviceId ? "Pairing-Code anfordern" : "Code anzeigen und pairen");
  request.type = "button";
  request.disabled = state.busy;
  request.addEventListener("click", () => { void requestNewDevicePairing(); });
  actions.append(request);
  const degraded = element("button", "secondary-button", "Ohne Entschlüsselung fortfahren");
  degraded.type = "button";
  degraded.disabled = state.busy;
  degraded.addEventListener("click", () => { void continueDegraded(); });
  actions.append(degraded);
  if (link?.certificateReady) {
    const complete = element("button", "", "Zertifikat prüfen und Gerät aktivieren");
    complete.type = "button";
    complete.disabled = state.busy;
    complete.addEventListener("click", () => { void completeDeviceLink(); });
    actions.append(complete);
  }
  section.append(actions);
  container.append(section);
}

function renderExistingDeviceSettings(container: HTMLElement): void {
  const section = element("section", "settings-section");
  section.append(
    element("h3", "settings-section-title", "MLS-Pairing: bestehendes Gerät"),
    element("p", "settings-hint", "Neue Geräte erscheinen nach ihrer Registrierung hier. Der sechsstellige Code wird auf dem neuen Gerät angezeigt und ausschließlich hier eingegeben."),
  );
  const refresh = element("button", "secondary-button", "Pairing-Anfragen aktualisieren");
  refresh.type = "button";
  refresh.disabled = state.busy;
  refresh.addEventListener("click", () => { void refreshPairingRequests(); });
  section.append(refresh);
  const requests = element("div", "link-requests settings-link-requests");
  requests.id = "link-requests";
  section.append(requests);
  container.append(section);
  renderLinkRequests();
}

async function refreshPairingRequests(): Promise<void> {
  state.error = null;
  state.busy = true;
  render();
  try {
    await xmppService.refreshDeviceLinkRequests();
  } catch (error) {
    state.error = errorMessage(error);
  } finally {
    state.busy = false;
    render();
  }
}

function renderLinkRequests(): void {
  const container = document.getElementById("link-requests");
  if (!container) return;
  const requests = xmppService.deviceLinkRequests;
  container.replaceChildren();
  container.append(element("h3", "settings-section-title", "Pairing-Anfragen"));
  if (requests.length === 0) {
    container.append(element("p", "settings-hint", "Keine pending Pairing-Anfragen. Ein neues Gerät muss sich zuerst registrieren."));
    return;
  }
  for (const request of requests) {
    const article = element("article", "link-request");
    article.append(
      element("h3", "", request.name || request.deviceId),
      element("p", "", request.deviceId),
    );
    if (request.stage === "pending") {
      const button = element("button", "secondary-button", "Verknüpfung starten");
      button.disabled = state.busy;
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
  byId<HTMLHeadingElement>("new-conversation-title").textContent = state.newKind === "group"
    ? "Space erstellen oder öffnen"
    : state.newKind === "mail" ? "Mail Topic öffnen" : "Chat öffnen";
  byId<HTMLButtonElement>("new-conversation-submit").textContent = state.newKind === "group" ? "Erstellen / Öffnen" : "Öffnen";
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
    state.activeTab = tabForKind(conversation.kind);
    state.newKind = conversation.kind;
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
    state.activeTab = tabForKind(identity.kind);
    state.newKind = identity.kind;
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
  if (activeConversation() === null && identity.kind === tabKinds[state.activeTab]) {
    state.activeId = identity.id;
    xmppService.setActiveGroup(identity.kind === "group" ? identity.peerJid : null);
  }
  if (activeConversation()?.id === identity.id && chatMessage.kind === "group" && chatMessage.seq) {
    void xmppService.markDisplayed(identity.peerJid, chatMessage.seq).catch((error: unknown) => {
      state.error = errorMessage(error);
    });
  }
  if (activeConversation()?.id === identity.id && chatMessage.kind === "mail" && chatMessage.entryId &&
      !chatMessage.isOwn && !chatMessage.stranger && !chatMessage.gap) {
    void xmppService.markMailRead(identity.peerJid, chatMessage.entryId, chatMessage.side).catch((error: unknown) => {
      state.error = errorMessage(error);
    });
  }
  render();
}

xmppService.onStatus((payload) => {
  state.status = payload.status;
  if (payload.status === "linking") state.settingsPairingRole = "new";
  else if (payload.status === "connected") state.settingsPairingRole = "existing";
  if (payload.jid) state.ownJid = payload.jid;
  if (payload.status === "disconnected") {
    xmppService.setActiveGroup(null);
    state.ownJid = "";
    state.conversations.clear();
    state.spaces = [];
    state.activeId = null;
    state.activeTab = "chats";
    state.newKind = "direct";
    state.settingsOpen = false;
    state.settingsPairingRole = "existing";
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
