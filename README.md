# XMPP Tauri Client

Ein XMPP-Client mit **Tauri 2**, **TypeScript** und **xmpp.js** für Desktop sowie Android und iOS. Die Oberfläche und die gesamte Nachrichtenlogik werden auf allen Plattformen gemeinsam verwendet. Der frühere Tauri-/OpenMLS-Stand wurde durch diese schlankere Cross-Platform-Implementierung ersetzt.

## Funktionen

- Direktnachrichten als XMPP `normal` oder `chat`
- Gruppennachrichten als XMPP `groupchat`
- Mail-Nachrichten als `normal` oder `mail` mit nicht leerem `<subject>`
- Eigener **Mail**-Bereich in der Sidebar
- Zusammenführung aller Mails mit demselben normalisierten Subject in einem Thread, auch über verschiedene Absender hinweg
- Versand von Direkt-, Gruppen- und Mail-Nachrichten
- Responsive Desktop-Ansicht und mobile Listen-/Chat-Navigation mit Touch-Bedienung und Safe-Area-Abständen

`groupchat` bleibt unabhängig von einem vorhandenen Subject immer im Gruppen-Bereich.

## Architektur

- `src/renderer.ts`: gemeinsame responsive UI und Conversation-State
- `src/xmpp-service.ts`: plattformunabhängige XMPP-Verbindung über WebSocket
- `src/messages.ts`: Klassifizierung, Parsing und Subject-Gruppierung
- `src/stanzas.ts`: XML-Erzeugung für ausgehende Nachrichten
- `src-tauri/src/lib.rs`: gemeinsamer Desktop-/Mobile-Einstieg mit `tauri::mobile_entry_point`
- `src-tauri/tauri.conf.json`: Build-, Fenster- und CSP-Konfiguration

Die Web-UI verbindet sich direkt mit einem XMPP-WebSocket-Service. Dadurch ist kein unterschiedliches natives Socket-Plugin für Desktop und Mobile erforderlich. Für produktive Verbindungen sollte `wss://` verwendet werden; `ws://` ist für lokale Server und Emulatoren vorgesehen. Da nur vollständige WebSocket-URLs akzeptiert werden, ersetzt der Vite-Alias `@xmpp/resolve` die nicht benötigte DNS-Autoauflösung durch eine No-op-Funktion.

## Entwicklung

Voraussetzungen: Node.js 22, npm, Rust und die von `tauri info` gemeldeten Desktop-Systembibliotheken (unter Linux insbesondere WebKitGTK und librsvg).

```bash
npm install
npm run tauri dev
```

Beim Login werden die vollständige JID und ein XMPP-WebSocket-Service benötigt, zum Beispiel:

- `ws://localhost:5280/xmpp-websocket` für einen lokalen Server
- `wss://example.org/xmpp` für einen produktiven Server

Die Domain für die XMPP-Session wird aus der eingegebenen JID abgeleitet.

### Android

Voraussetzungen: Android Studio, Android SDK und die von `tauri info` gemeldeten Android-Komponenten.

```bash
npm run android:init
npm run android:dev
```

### iOS

Voraussetzungen: macOS, Xcode und die von `tauri info` gemeldeten iOS-Komponenten.

```bash
npm run ios:init
npm run ios:dev
```

Die mobilen Projekte werden von Tauri unter `src-tauri/gen/` erzeugt. Das Verzeichnis ist bewusst nicht versioniert und kann mit den jeweiligen `init`-Befehlen neu erstellt werden. `vite.config.ts` berücksichtigt den von Tauri gesetzten `TAURI_DEV_HOST`.

### Desktop-Build

```bash
npm run tauri build
```

## Prüfungen

```bash
npm test
npm run build
cargo fmt --manifest-path src-tauri/Cargo.toml --check
```

Die Tests decken Nachrichten-Klassifizierung, Subject-Gruppierung, Parsing, Versandvalidierung und die erzeugten XML-Stanzas ab. Live-Tests gegen einen XMPP-Server sowie native Mobile-Builds sind nicht Bestandteil des automatischen Testlaufs.
