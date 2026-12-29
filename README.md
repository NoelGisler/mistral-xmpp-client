# XMPP Tauri Client

Ein plattformübergreifender XMPP-Client mit **Tauri 2**, **TypeScript**, **OpenMLS 0.10** und nativem **Direct TLS 1.3**. Desktop, Android und iOS verwenden denselben Frontend-Code und denselben Rust-Kern.

> **Status:** Entwicklungsstand für die derzeitigen ProtoXEP-Entwürfe, keine bestätigte Vollimplementierung. Die Dokumente sind nicht bei der XSF eingereicht und können sich ändern. Live-Server-Interoperability, Android-Release-Builds sowie iOS-Builds stehen noch aus; ein Android-Debug-APK (arm64) wurde erfolgreich erzeugt. Nicht abgeschlossene Bereiche sind unten ausdrücklich aufgeführt.

## Implementierte Protokollgrundlagen

| Erweiterung | Stand im Client |
|---|---|
| MLS End-to-End Encryption | **0.0.12**, `urn:xmpp:mls:0` |
| Account-Based Group Chat | **0.0.9**, `urn:xmpp:groups:1` |
| Mail Topics | **0.0.11**, `urn:xmpp:mail-topics:1` |
| Account Recovery Code | **0.0.3**, `urn:xmpp:recovery-code:0` |

### Transport und Login

- Native TCP-Verbindung mit Direct TLS 1.3 über `rustls`; Standardport **5223**.
- Der Login-Service ist optional: Bei leerer Angabe sucht der native Resolver nach `_xmpps-client._tcp.<JID-Domain>` (SRV, 3 Sekunden Timeout) und nutzt sonst die JID-Domain auf Port **5223**. Manuell ist weiterhin `xmpps://host[:port]` möglich.
- Bei SRV-Umleitung werden nur Host und Port übernommen; Stream-Domain, SNI und Zertifikatsprüfung bleiben an der JID-Domain gebunden. Zertifikate werden gegen die WebPKI-Roots geprüft, optional mit zusätzlicher CA als PEM.
- SASL2, Bind2, FAST und Stream Management über xmpp.js. Legacy SASL, legacy Resource-Binding, STARTTLS und WebSocket-Fallback werden abgelehnt.
- Die native Tauri-Laufzeit ist erforderlich; die Weboberfläche ist kein unverschlüsselter Fallback-Client.

### MLS-Chats und Spaces

- OpenMLS mit verpflichtender Ciphersuite **0x0001** (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`).
- Ed25519-Account- und Device-Keys, Device-Zertifikate in LeafNode-Extension **0xF5A1**, `xmpp_conversation` in GroupContext-Extension **0xF5A0**.
- Persistenter OpenMLS-SQLite-Store für Identitäten, Konversationen, Deduplizierung und External-Join-Metadaten.
- Device-Liste und Erstregistrierung vor dem KeyPackage-Publish; aktive Geräte werden nicht erneut registriert, dormante Geräte mit `replace='true'` reaktiviert. Vorhandene fremde Identitäten werden nicht überschrieben.
- Direkte Chats, Self-Chats und Spaces verwenden MLS. Mail Topics verwenden ebenfalls MLS (eigene MLS-Gruppe pro Topic/Side Thread), aber mit abgeleiteten und behaltenen Topic Keys statt MLS-Privatnachrichten.
- Group-Erstellung, Welcome-Join, Pending Proposals, Commits und External Commits; Commit-Freigabe erst nach passendem `<committed/>` und geprüfter Epoche.
- XEP-0420-Envelopes ohne äußere Body-/Subject-/Thread-Inhalte, StanzaBinding und kein Plaintext-Fallback.
- **Offene Channels:** Nachricht und Envelope verwenden die volle Channel-JID; MLS-Gruppe und Log verwenden die Bare-JID des Space. Alle offenen Channels teilen sich diese Gruppe und Sequenzreihe.
- **Private Channels:** volle Channel-JID für Nachricht, Envelope, MLS-Gruppe, DS und eigenes Log.
- Beim Empfang müssen MLS-Absender, `actor` des Entries, Envelope-`<to/>` und tatsächlicher Channel übereinstimmen. Ein in einen anderen offenen Channel replayter Envelope wird nicht als Nachricht angezeigt.
- Space-/Channel-Listen, Space-Erstellung und State-Abfrage, konsekutive Sequenzen pro Log, Duplikatbehandlung, Gap-Pufferung und MAM-Gap-Anfragen sowie Channel-bezogene Read Positions.
- `log='channel'` wird nur für private Channels akzeptiert; nummerierte Entries werden nur als `groupchat` verarbeitet. Das alte `urn:xmpp:groups:0` ist deaktiviert.

### Geräte verknüpfen oder Identität zurücksetzen

- **Login ohne automatische Identitätsgenerierung:** Der Login erzeugt niemals automatisch eine neue MLS-Identität, wenn bereits eine existiert (lokal oder auf dem Server). Er versucht stets, sich mit der vorhandenen lokalen Identität anzumelden.
- **Lokale Identität vorhanden:** Wird sie vom Server anerkannt (Gerät aktiv oder dormant), läuft der Login normal durch. Andernfalls erscheint eine **Identitätsauswahl** mit zwei Optionen: *Lokale Daten löschen und mit der Server-Identität pairen* oder *Server-Identität überschreiben und dieses Gerät registrieren*.
- **Keine lokale Identität, Server hat eine:** Ebenfalls eine **Identitätsauswahl**: *Mit bestehender Identität pairen* oder *Server-Identität ersetzen* (neue Identität wird dabei über den staged Reset-Flow erstellt).
- **Keine Identität irgendwo:** Erst dann wird eine neue Identität erstellt und registriert.
- **Pairing-Ablauf:** Nach **Verknüpfung starten** zeigt das neue Gerät einen sechsstelligen Code; dieser wird ausschließlich auf dem Bestandsgerät eingegeben. Danach signiert das Bestandsgerät das Zertifikat. Sobald das Zertifikat auf dem neuen Gerät eintrifft, wird die Übernahme **automatisch** abgeschlossen — ohne manuelle Bestätigung.
- **Nonce- und Code-Schutz:** Commitment, Reveal und Codeprüfung laufen nativ in Rust. Nonces sind nur einmal verwendbar, Bestätigungen laufen nach zehn Minuten ab, und ein falscher Code entfernt die pending Registrierung.
- **Eingeschränkter Login:** Bei MLS-Fehlern greift automatisch ein Fallback (keine manuelle Option mehr). Die Hauptansicht öffnet sich mit dauerhafter Warnung; MLS-Versand und Read Positions sind deaktiviert, unverschlüsselte Nachrichten werden weiterhin verworfen und unabhängig funktionierende OpenPGP-Mail bleibt nutzbar.
- QR-Scanning und das optionale Teilen des privaten Identity-Keys über `<identity-secret/>` sind nicht implementiert. Ein nur über numerisches Linking hinzugefügtes Gerät kann daher zunächst keine weiteren Geräte genehmigen.

### Mail Topics und MLS

- **MLS-basierte Verschlüsselung** statt OpenPGP: Jeder Topic und Side Thread ist eine eigene MLS-Gruppe. Der Topic Key wird pro Epoche mit dem MLS-Exporter (`"XMPP Mail Topic Key v1"`) abgeleitet und behalten.
- **Schlüsselhierarchie:** Mail Key (32 Bytes, pro Account, sichert die gespeicherten Topic Keys), Topic Keys (pro Epoche, aus MLS-Exporter), Letter Keys (zufällig, pro Letter), Mail Signature Keys (Ed25519, pro Gerät, durch MailCertificate mit der Identity Key zertifiziert).
- **Kryptografische Primitive:** AES-256-GCM für versiegelte Daten (Letters, Files, Private Data), AES-256 Key Wrap (RFC 3394) für gewrappte Keys, JWS (RFC 7515, kompakt) mit Ed25519 (RFC 9864) für signierte Dokumente (Records, Letters, Content).
- **MailCertificate:** TLS-serialisierte Struktur, mit dem Identity Key signiert über `"XMPP-Mail MailCertificate v1"`, bindet den Mail Signature Key eines Geräts an die Account-Identität.
- **Neue Protokoll Elemente:** `<mail-key/>` (Backup des Mail Keys mit Recovery Code), `<topic-keys/>` (gespeicherte, gewrappte Topic Keys), `<prepare/>`/`<prepared/>` (Vorbereitung eines Letters mit MLS-Proposals), `<post/>` (Letter + Commit in einem Request), `<private/>` (Private Data), `<invitation/>` (KeyPackage-Claims für Mail), `<signing-keys/>` (Service-Signing-Keys), `<limits/>`, `<storage/>`, `<wanted/>`, `<access-lost/>`.
- **Record-Format:** JWS-signiertes XML mit `typ="xmpp-mail-record"`, `kid` = Daumenprint des Service-Signing-Keys. Entry-ID = SHA-256 über den kompletten JWS.
- **Letter-Format:** Content und Letter werden getrennt als JWS signiert (`typ="xmpp-mail-content"` bzw. `"xmpp-mail-letter"`), der Letter wird mit AES-256-GCM versiegelt, der Letter Key mit dem Topic Key gewrappt.
- Topic-Adressen mit 20 zufälligen Zeichen aus `a`–`z` und `0`–`9`; Side-Thread-IDs mit 16 hexadezimalen Zeichen.
- Detached Service-Signaturen über die exakten Record-Bytes, Entry-ID als SHA-256 des JWS, `previous`-Hash-Chain, Nummern und Zeiten sowie Member-/Owner-Übergänge.
- `<post/>`/`<posted/>`, Mailbox mit opaken Cursorn, `complete`/`gap`, History-Anfragen, entschlüsselte Letters und Entry-Hash-Receipts (`delivered`/`read`).
- Recovery-Codes mit 160 Zufallsbits, Base32-Format, HKDF-Code-ID. Mail-Backups enthalten den Mail Key (ID + 32 Bytes), verschlüsselt mit AES-256-GCM unter dem mit HKDF (`"XMPP Mail Recovery v1"`) aus dem Recovery Code abgeleiteten Key.
- Native Speicherung pro Account für Mail-Key, Mail Signature Key, MailCertificate, Recovery-Code und Mailbox-Cursor in der vorhandenen SQLite-App-Datenbank.

Der veröffentlichte Mail-Topics-Testvektor aus der Spezifikation wird in den Tests geprüft: Bob-Backup und Zertifikat, Alice-/Service-Zertifikate, Record-Signatur, Entry-ID, Letter-Entschlüsselung und Content-Signatur. (Die Tests für das neue MLS-basierte Format werden noch ergänzt.)

### Oberfläche

- Responsive Tabs **Chats**, **Spaces** und **Mail** mit getrennten Unterhaltungslisten und Erstellungsformularen.
- Das **Einstellungsmenü** bündelt Logs und bietet eine ausdrückliche Pairing-Rollenauswahl **Neues Gerät** / **Bestehendes Gerät**. Identitätskonflikte beim Login werden über einen Auswahlbildschirm aufgelöst (pairen oder Server-Identität ersetzen), nicht mehr durch automatisches Löschen lokaler Daten.
- Spaces zeigen ihre Channels mit Namen, Kategorien und Positionen. Eine einzelne Gruppe muss nicht als komplexe Space-Struktur bedient werden.
- Mail-Threads werden über die stabile **Topic-JID** geführt, nicht über normalisierte Subjects. Ein geänderter Betreff erzeugt keinen neuen Thread.
- Mail-Text wird vorerst als Text angezeigt. Rohes HTML wird nicht interpretiert und es werden keine Netzwerkbilder oder anderen Remote-Inhalte geladen.

## Architektur

- `src/renderer.ts`: responsive UI, Space-/Channel- und Topic-State.
- `src/xmpp-service.ts`: Direct-TLS-Login, MLS-Abläufe und Space-/Channel-Routing.
- `src/mail-service.ts`: Mail-Keys, MailCertificates, Topics, Posts, Mailbox, Records und Receipts (MLS-basiert).
- `src/protocols/mail-crypto.ts`: AES-256-GCM, AES-KW, JWS/Ed25519, MailCertificate und HKDF-Operationen.
- `src/protocols/mail-topics.ts`: Letter-, Record-, Post-, Prepare-, Mailbox- und History-Wire-Formate (`urn:xmpp:mail-topics:1`).
- `src/protocols/groups.ts`: Spaces, Channels, Logs, Sequenzen und Read Positions.
- `src/protocols/recovery.ts`: Recovery-Code-Format, HKDF-IDs und XML.
- `src/direct-tls-connection.ts`: xmpp.js-Adapter für den nativen Socket.
- `src/tauri.ts`: typisierte native Invoke-Brücke.
- `src/logger.ts` und `src-tauri/src/logging.rs`: bereinigte Frontend-/Native-Ereignisse, In-App-Puffer und persistente Logdatei.
- `src-tauri/crates/xmpp-core/`: unabhängiger Rust-Kern für Transport, Identitäten, persistenten State, OpenMLS und MLS-Exporter.

## Verbindungs-Logs

Die Login-Ansicht zeigt **Verbindungs-Logs**, die Hauptansicht einen einklappbaren Bereich **Logs**. Dort steht auch der genaue Pfad der Logdatei. Die wichtigsten Verbindungsphasen, Direct-TLS-Ziele und IQ-Metadaten (Typ, Kind und Ziel, keine Stanza-Inhalte) werden erfasst.

- Persistente Datei: **`app_log_dir/xmpp-client.log`**, im Anhang-Modus ohne Rotation. Falls Tauri kein Log-Verzeichnis meldet, wird **`app_data_dir/xmpp-client.log`** verwendet.
- Das In-App-Panel hält die letzten **1.000 Ereignisse**; die Datei bleibt über Neustarts erhalten.
- Passwörter, Recovery-Codes, Tokens, private Schlüssel sowie Nachrichten-/Stanza-Inhalte werden nicht protokolliert. Erkannte Secret-Zuweisungen, Private-Key-Blöcke und XML werden entfernt, Zeilenumbrüche bereinigt und einzelne Meldungen auf 4.000 Zeichen begrenzt.

## Entwicklung und Prüfungen

Voraussetzungen: Node.js 22, npm, Rust und die von `tauri info` gemeldeten Systembibliotheken. Unter Linux werden für den vollständigen Tauri-Build insbesondere WebKitGTK, librsvg und `pkg-config` benötigt.

```bash
npm install
npm test
npm run build
cargo test --locked --manifest-path src-tauri/crates/xmpp-core/Cargo.toml
cargo fmt --manifest-path src-tauri/Cargo.toml --check
npm run tauri dev
```

Aktueller Stand:

- `npm test`: **90 Tests bestanden**, einschließlich Transportauswahl über den echten xmpp.js-Connect-Pfad, SRV-Autodetect, MLS-Geräteregistrierung, Device-Linking, Reset-Abläufen, Mail-Krypto (AES-GCM, AES-KW, JWS/Ed25519, HKDF-Testvektoren), Mail-Protokollflows (Prepare/Post/Wanted/Supply/Topic-Keys), Receipt-Regeln, Space-Routing, Replay-Ablehnung und Logging-Schutzregeln.
- Rust-Core: **24 Tests bestanden** mit echten OpenMLS-Operationen, Zwei-Geräte-Linking, transaktionalem Reset, Mail-State-Persistenz, SRV-Auswahl-/Fallback-Tests und DNS-Resolver-Fallback-Tests.
- `npm run build`: TypeScript und Vite-Produktionsbuild bestanden.

### Android und iOS

Das Android-Studio-Projekt liegt unter **`src-tauri/gen/android/`** und ist eingecheckt; `npm run android:init` ist nur nach Änderungen an den Tauri-Mobile-Templates nötig. Voraussetzungen: Java 17+, Android SDK (Platform `android-37.0`, Build-Tools `36.0.0`) und NDK `29.0.13846066`. Die Rust-Ziele (`aarch64-linux-android`, `armv7-linux-androideabi`, `i686-linux-android`, `x86_64-linux-android`) installiert `tauri android init` automatisch.

```bash
npm run android:dev                                            # Debug auf verbundenem Gerät/Emulator
npm run tauri android build -- --debug --apk --target aarch64  # einzelnes ABI
npm run tauri android build -- --debug --apk                   # alle ABIs
```

Verifiziert unter Linux: Debug-APK für `arm64-v8a` (`org.xmpp.client`, minSdk 24, targetSdk 37) inklusive nativem `libxmpp_client_lib.so`; der Rust-Core inklusive OpenMLS, rusqlite und rustls/aws-lc-rs kompiliert dafür unverändert. Release-Signing und Tests auf einem physischen Gerät stehen noch aus. Das Manifest enthält die `INTERNET`-Berechtigung. Unter Android fehlt `/etc/resolv.conf`: Ist die System-DNS-Konfiguration nicht lesbar, nutzt der SRV-Autodetect öffentliche DNS-Resolver (hickory-Standard) und protokolliert den Fallback als Warnung; die manuelle Service-Angabe bleibt unverändert möglich.

iOS benötigt macOS und Xcode:

```bash
npm run ios:init
npm run ios:dev
```

iOS-Builds wurden noch nicht ausgeführt.

## Noch nicht abgeschlossen oder nicht live verifiziert

- **Keine Live-Interoperability** mit einem Server, der diese neuen ProtoXEP-Versionen implementiert. Unit- und Vektortests ersetzen keinen Server-Test.
- **Calls:** One-on-One Calls 0.0.2 und Group Calls 0.0.4 aus demselben Dokumentordner sind noch nicht implementiert.
- **Mail-Attachments und große Letters:** HTTP File Upload (XEP-0363), externe Data-URLs, sichere PDF-Darstellung und Attachments sind nicht implementiert. Letters über 64 KiB werden ausdrücklich abgelehnt statt falsch übertragen.
- **Mail-Komfort und Administration:** vollständiges GFM-Rendering, Forwarding, Ask-/Inbox-Sortierung, Stranger-Acceptance und rosterabhängige Receipts, Labels, Suche, Leave/Block/Settings, bestätigtes Reopen, Address-Taken-Retry und der vollständige Members-Changed-Workflow fehlen.
- **Mail-History und Keys:** Resealing (§9.7), Supplying (§9.8) und Wanted (§9.9) sind implementiert; externe Commits für den MLS-Beitritt (`join='true'`), vollständige Gap-Wiederherstellung über alle Pages, Private Data (§6.6), Zertifikatsverifikation und Key-Change-Bestätigung in der UI, Key Replacement, Mail/Chat-Key-Linking sowie vollständige Korrektur-History und Side-Letter-Compose fehlen.
- **Offline-Mail:** ein persistenter Outbox-Versand und eine vollständige lokale, durchsuchbare Letter-Datenbank sind nicht implementiert.
- **Spaces-Verwaltung:** Einladungen annehmen/ablehnen, Join-Links, Leave, Member-/Rollen-/Channel-Verwaltung, vollständige inkrementelle State-Changes und der automatische Abgleich privater Audiences mit MLS-Bäumen fehlen.
- **Recovery und Devices:** numerisches Device-Linking und Identitäts-Reset sind implementiert; MLS-Recovery-Backup, QR-Scanning, `<identity-secret/>`-Sharing und der vollständige KeyPackage-Lebenszyklus sind nicht abgeschlossen. Die SQLite-App-Datenbank ersetzt kein Betriebssystem-Secure-Storage/Stronghold; der Schutz ruhender Schlüssel hängt daher auch vom Betriebssystem und App-Sandboxing ab.
- **Archive und weitere Profile:** vollständiges MAM-Catch-up, CSI, Push und Channel Binding/SCRAM-PLUS sind nicht abgeschlossen.
- **Native Builds:** `cargo check --locked --manifest-path src-tauri/Cargo.toml` ist in dieser Umgebung durch fehlendes `pkg-config`/GLib blockiert; WebKitGTK und librsvg fehlen ebenfalls. Der unabhängige Rust-Core ist davon nicht betroffen.
- Die Kombination der ProtoXEP-Kryptobausteine ist gemäß den Dokumenten selbst noch kryptografisch zu prüfen. Dieser Client beansprucht keine bestätigte vollständige Compliance.
