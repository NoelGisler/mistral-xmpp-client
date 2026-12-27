# XMPP Tauri Client

Ein plattformübergreifender XMPP-Client mit **Tauri 2**, **TypeScript**, **OpenMLS 0.10** und nativem **Direct TLS 1.3**. Desktop, Android und iOS verwenden denselben Frontend-Code und denselben Rust-Kern.

> **Status:** Dies ist eine grundlegende Überarbeitung und ein funktionsfähiger Entwicklungsstand, noch keine bestätigte Vollimplementierung des hochgeladenen XMPP-Profils. Ein Live-Server- und Mobile-Interoperability-Test steht noch aus. Die nicht abgeschlossenen Bereiche sind unten ausdrücklich aufgeführt.

## Implementierter Stand

### Transport und Login

- Native TCP-Verbindung mit Direct TLS 1.3 über `rustls`; Standardport **5223**.
- Login-Service ausschließlich in der Form `xmpps://host[:port]`, beispielsweise `xmpps://example.org:5223`.
- Zertifikatsprüfung gegen die WebPKI-Roots; optional kann eine zusätzliche CA als PEM übergeben werden.
- xmpp.js übernimmt SASL2, Bind2, FAST und Stream Management. Legacy SASL, legacy Resource-Binding und STARTTLS werden vor dem Senden abgelehnt. Es ist nur der Direct-TLS-Transport registriert; es gibt keinen WebSocket-Fallback.
- Die native Laufzeit ist erforderlich. Die Weboberfläche ist nicht ein alternativer unverschlüsselter Client.

### MLS und Nachrichten

- OpenMLS mit der verpflichtenden Ciphersuite **0x0001** (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`).
- Ed25519-Account- und Device-Keys, Device-Zertifikate in LeafNode-Extension **0xF5A1**, `xmpp_conversation` in GroupContext-Extension **0xF5A0**.
- Persistenter OpenMLS-SQLite-Store sowie persistente Identitäts-, Konversations-, Deduplizierungs- und External-Join-Metadaten.
- KeyPackages mit 90 Tagen Lifetime; der Service veröffentlicht normalerweise 100 Packages und ein Package mit dem XML-Attribut `last-resort='true'`. Das Attribut ist laut Profil entscheidend; es wird kein eigener Last-Resort-Marker in MLS erzeugt.
- Direkte Chats, Self-Chats und Gruppen verwenden MLS. Handshakes sind `PublicMessage`, Anwendungsnachrichten `PrivateMessage`.
- Group-Erstellung, Welcome-Join, Pending Proposals, Commits und External Commits. Eigene und fremde Commits werden erst nach passendem `<committed/>` und geprüfter neuer Epoche freigegeben. Ein External Join bleibt bis dahin persistent gesperrt.
- Commit-GroupInfo ohne Ratchet Tree; initiale GroupInfo mit Tree und `external_pub`.
- XEP-0420-Envelopes mit Body, optional Subject/Thread, Absender, Empfänger und Zeit. Äußere MLS-Stanzas enthalten kein `<body/>`, `<subject/>` und `<thread/>`.
- StanzaBinding über die Stanza-ID, persistente Duplikaterkennung, aufbewahrter eigener Plaintext für zurückkommende eigene Kopien und kein Plaintext-Fallback bei MLS-Fehlern.
- Bei Direktchats werden höchstens fünf vergangene Epochen und zusätzlich höchstens sieben Tage alte Past-Epoch-Secrets retained.

### Oberfläche und Account-Groups

- Responsive Ansicht mit getrennten Bereichen **Nachrichten**, **Gruppen** und **Mail**.
- Mail-Threads werden über normalisierte Subjects gruppiert. `groupchat` bleibt auch mit Subject eine Gruppe.
- DS-Kontrollstanzas werden vor der Nachrichtenklassifikation verarbeitet und nicht als Mail oder ungelesene Nachricht angezeigt.
- Account-Groups-Liste, konsekutive Sequenzprüfung, Duplikatbehandlung, Gap-Pufferung und MAM-Gap-Anfrage sowie gruppenbezogene Read Positions (`delivered`/`displayed`) sind als Protokollmodule und Service-Pfade angelegt.

## Architektur

- `src/renderer.ts`: responsive UI und Conversation-State.
- `src/xmpp-service.ts`: Direct-TLS-Login, moderne Login-Guards, MLS-Abläufe und Stanza-Routing.
- `src/direct-tls-connection.ts`: xmpp.js-Adapter für den nativen Socket.
- `src/protocols/`: Envelope-, MLS- und Account-Groups-Wire-Formate.
- `src/tauri.ts`: typisierte native Invoke-Brücke.
- `src-tauri/crates/xmpp-core/`: unabhängiger, testbarer Rust-Kern für Transport, Identitäten, persistenten State und OpenMLS.
- `src-tauri/src/lib.rs`: Tauri-Commands und gemeinsamer Desktop-/Mobile-Einstieg.

## Entwicklung und Prüfungen

Voraussetzungen: Node.js 22, npm, Rust und die von `tauri info` gemeldeten Systembibliotheken. Unter Linux werden für den vollständigen Tauri-Build insbesondere WebKitGTK, librsvg und `pkg-config` benötigt.

```bash
npm install
npm test
npm run build
cargo test --manifest-path src-tauri/crates/xmpp-core/Cargo.toml
cargo fmt --manifest-path src-tauri/Cargo.toml --check
npm run tauri dev
```

Der unabhängige Core-Test verwendet echte OpenMLS-Operationen mit mehreren Geräten: KeyPackages, Zertifikate, Group-Erstellung, Welcome, externe Joins, Commits, Epochebestätigung, verschlüsselte Anwendungsnachrichten, falsche Stanza-IDs, Duplikate und SQLite-Neustarts. Die Frontend-Tests prüfen unter anderem Envelope-Roundtrips, fehlende Outer-Inhaltselemente, DS-Routing, Gruppensequenzen, Read Positions, Direct-TLS-URLs und Legacy-Guards.

### Android und iOS

```bash
npm run android:init
npm run android:dev
```

Android benötigt Java, Android Studio und das Android SDK. iOS benötigt macOS und Xcode:

```bash
npm run ios:init
npm run ios:dev
```

Die mobilen Projekte werden unter `src-tauri/gen/` erzeugt. In der aktuellen Linux-Umgebung wurden keine Android- oder iOS-Builds erfolgreich ausgeführt.

## Noch nicht abgeschlossen oder nicht live verifiziert

- Live-Interoperability mit einem Server; der Testserver muss mindestens MLS **0.0.6** und Groups **0.0.3** unterstützen. Die hochgeladenen aktuellen Dokumente beschreiben MLS **0.0.7** und Groups **0.0.4**.
- Vollständige sechsstellige Device-Linking-Strecke, Recovery/Reset, Kontaktverifikation und der komplette KeyPackage-Lebenszyklus (einschließlich Löschen verwendeter privater Keys und rechtzeitigem Last-Resort-Ersatz).
- Vollständiges Archive-Catch-up, externe HTTPS-Blobs und HTTP File Upload (XEP-0363).
- Vollständige Group-Verwaltung und automatischer Abgleich von Account-Membership und MLS-Baum.
- CSI (XEP-0352), Push (XEP-0357), Channel Binding/SCRAM-PLUS (XEP-0440) und die weiteren optionalen Profil-Erweiterungen.
- Vollständige serverseitige und clientseitige Commit-Autorisierungsregeln für jeden Proposal-Fall.
- Native GUI-, Android- und iOS-Builds in dieser Umgebung. Der vollständige Linux-Tauri-Check ist derzeit an fehlendem `pkg-config`/GLib vorbehaltlich der Systemvoraussetzungen blockiert; der unabhängige Rust-Core ist davon nicht betroffen.

Diese Punkte werden nicht durch die vorhandenen Unit-Tests als erfüllt behauptet.
