# XMPP Tauri Client

Ein plattformübergreifender XMPP-Client mit **Tauri 2**, **TypeScript**, **OpenMLS 0.10** und nativem **Direct TLS 1.3**. Desktop, Android und iOS verwenden denselben Frontend-Code und denselben Rust-Kern.

> **Status:** Entwicklungsstand für die derzeitigen ProtoXEP-Entwürfe, keine bestätigte Vollimplementierung. Die Dokumente sind nicht bei der XSF eingereicht und können sich ändern. Live-Server-Interoperability, Android-Release-Builds sowie iOS-Builds stehen noch aus; ein Android-Debug-APK (arm64) wurde erfolgreich erzeugt. Nicht abgeschlossene Bereiche sind unten ausdrücklich aufgeführt.

## Implementierte Protokollgrundlagen

| Erweiterung | Stand im Client |
|---|---|
| MLS End-to-End Encryption | **0.0.35**, `urn:xmpp:mls:0` |
| Account-Based Group Chat | **0.0.28**, `urn:xmpp:groups:1` |
| Mail Topics | **0.0.29**, `urn:xmpp:mail-topics:1` |
| Encrypted Backup | **0.0.1**, `urn:xmpp:backup:0` |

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
- ausgehende Envelopes verwenden die neuen Padding-Stufen; `<identity-kept/>`, `<single-device/>`, `<not-urgent/>` und `<backup-message/>` sind als MLS-Control-Formen vorhanden. Das alte MLS-`<recovery/>`-Control-Element ist entfernt.

### Account Groups

- Space- und Channel-Details sowie Info und Bilder werden verschlüsselt übertragen; die Associated Data bindet Space, Channel beziehungsweise Bild-ID.
- Info verwendet die kleinen Padding-Stufen. Bilder sind auf 22.500 Bytes begrenzt und werden auf genau 32.768 Bytes gepaddet.
- Space-Erstellung und State verwenden verschlüsselte Details und explizite Typen. Info-Keys werden ausgetauscht und sieben Tage für ausstehende Anfragen behalten.
- Read Reports und Stored Confirmations verwenden das aktuelle `urn:xmpp:groups:1`-Wire-Format. Die zeitliche Verteilung der Reports ist bisher einfacher als die zufällige Verzögerung aus dem Entwurf.

### Geräte verknüpfen oder Identität zurücksetzen

- **Login ohne automatische Identitätsgenerierung:** Der Login erzeugt niemals automatisch eine neue MLS-Identität, wenn bereits eine existiert (lokal oder auf dem Server). Er versucht stets, sich mit der vorhandenen lokalen Identität anzumelden.
- **Lokale Identität vorhanden:** Wird sie vom Server anerkannt (Gerät aktiv oder dormant), läuft der Login normal durch. Andernfalls erscheint eine **Identitätsauswahl** mit zwei Optionen: *Lokale Daten löschen und mit der Server-Identität pairen* oder *Server-Identität überschreiben und dieses Gerät registrieren*.
- **Keine lokale Identität, Server hat eine:** Ebenfalls eine **Identitätsauswahl**: *Mit bestehender Identität pairen* oder *Server-Identität ersetzen* (neue Identität wird dabei über den staged Reset-Flow erstellt).
- **Keine Identität irgendwo:** Erst dann wird eine neue Identität erstellt und registriert.
- **Pairing-Ablauf:** Nach **Verknüpfung starten** zeigt das neue Gerät einen sechsstelligen Code; dieser wird ausschließlich auf dem Bestandsgerät eingegeben. Danach signiert das Bestandsgerät das Zertifikat. Sobald das Zertifikat auf dem neuen Gerät eintrifft, wird die Übernahme **automatisch** abgeschlossen — ohne manuelle Bestätigung.
- **Nonce- und Code-Schutz:** Commitment, Reveal und Codeprüfung laufen nativ in Rust. Nonces sind nur einmal verwendbar, Bestätigungen laufen nach zehn Minuten ab, und ein falscher Code entfernt die pending Registrierung.
- **Eingeschränkter Login:** Bei MLS-Fehlern greift automatisch ein Fallback (keine manuelle Option mehr). Die Hauptansicht öffnet sich mit dauerhafter Warnung; MLS-Versand und Read Positions sind deaktiviert, unverschlüsselte Nachrichten werden weiterhin verworfen; Mail Topics ist im eingeschränkten Modus ebenfalls eingeschränkt.
- QR-Scanning und das optionale Teilen des privaten Identity-Keys über `<identity-secret/>` sind nicht implementiert. Ein nur über numerisches Linking hinzugefügtes Gerät kann daher zunächst keine weiteren Geräte genehmigen.

### Mail Topics und MLS

- **Account-Setup ohne Mail Key und Recovery Code:** `<account/>` meldet `enabled` und `lost`. Der frühere serverseitige Mail Key, seine Recovery-Code-Wiederherstellung und das alte Private-Data-Backup werden nicht mehr verwendet.
- **Schlüsselhierarchie:** Topic Keys (32 Bytes pro Topic/Side Thread und Epoche, aus dem MLS-Exporter), Letter Keys (zufällig pro Letter) und Mail Signature Keys (Ed25519 pro Gerät, durch ein MailCertificate mit der Account-Identität zertifiziert). Topic Keys werden ausschließlich lokal behalten.
- **Kryptografische Primitive:** AES-256-GCM für versiegelte Daten, AES-256 Key Wrap (RFC 3394) für Letter Keys, JWS (RFC 7515, kompakt) mit Ed25519 für Records, Letters und Content. Receipts leiten ihren Key mit HKDF-SHA-256 und `"XMPP Mail Receipts v1"` aus dem Topic Key ab.
- **Letters:** Content und Letter werden getrennt signiert (`typ="xmpp-mail-content"` beziehungsweise `"xmpp-mail-letter"`). Der Letter wird mit AES-256-GCM versiegelt und der Letter Key mit dem Topic Key gewrappt. Padding verwendet 2.048/4.096/8.192/16.384 Bytes und danach Vielfache von 16.384 Bytes.
- **Protokollfluss:** `<prepare/>`/`<prepared/>`, `<post/>`/`<posted/>`, History, `<wanted/>`, `<supply/>`, Reseal-Side-Letters, Service-Signing-Keys und `<access-lost/>` sind vorhanden. `<origin successor='true'/>` und das optionale Attachment-`length` sind im Wire-Format ergänzt.
- **Mailbox:** Anfragen nennen die Device-ID. Entries und Topic Keys werden vor der Cursor-Bestätigung in der SQLite-App-Datenbank gespeichert; die Bestätigung erfolgt mit `max='0'`. `<hold/>` und `<release/>` steuern Delivery Reports für Stranger-Topics.
- **Receipts:** Delivery wird vom Server des Members gemeldet, nicht mehr vom Client. Read Receipts sind verschlüsselte `<position/>`-Elemente mit Version, Group-ID und Epoche; `<obtained/>` bestätigt lokal vorhandene, zuvor als undelivered gemeldete Entries. Beim Öffnen eines Threads werden Positions angefragt.
- **Lokaler State:** Mail Signature Key und MailCertificate liegen unter `mail-state`, rohe Topic Keys unter `mail-topic-key:` und Entries unter `mail-entry:`. Beim Start werden sie wieder geladen. Aus dem alten State wird nur der Mail Signature Key migriert; der überholte Mail Key wird ignoriert.
- **Noch deferred:** Encrypted Device Sync und Mail Archive sind die neuen Quellen für ältere Letters und die Verteilung zwischen Geräten. Solange sie fehlen, bleibt `<wanted/>` der Fallback an andere Members; ein neuer Device-Stand allein stellt keine alte Mail-History wieder her.

Die veröffentlichten Vektoren für den Receipt-Key, die Associated Data und Bobs versiegelten Receipt werden in den Tests geprüft. Weitere Tests decken Account-Setup, Device-Topic-Keys, Mailbox-Bestätigung, Positions und `<obtained/>` ab.

### Encrypted Backup

- **Encrypted Backup 0.0.1:** Backup-Codes haben 160 Zufallsbits und 32 Base32-Zeichen. Die Code-ID verwendet HKDF-SHA-256 mit `"XMPP Backup Code ID v1"`.
- **age:** Pieces und File Copies verwenden age v1 im Binärformat mit scrypt. Das Rust-Backend verschlüsselt mit Work Factor 10 und akzeptiert beim Entschlüsseln höchstens 14. Pieces erhalten Space-Padding, File Copies Zero-Padding nach der Formel aus dem Entwurf.
- **Service-Grundlagen:** State, Create/Delete, Parts, List, Upload/Download, Commit und Code-Replacement sind implementiert. Frühere Codes werden mit AES-256-GCM und account-gebundener Associated Data versiegelt. Codes liegen in den generischen App-Daten und werden beim Löschen des Backups oder Logout entfernt.
- **Vektor:** Der Rust-Core entschlüsselt das veröffentlichte age-Teststück und prüft dessen Länge und SHA-256.
- **Aktuelle Grenze:** Es gibt noch keine Backup-Einstellungen-Oberfläche und keine automatische Erstellung, Wiederherstellung oder Neuverschlüsselung von Chat-/Mail-Inhalten. Die Service-Schicht ist damit eine Grundlage, noch kein abgeschlossener Backup-Flow. Letters, Topic Keys und Mail Signature Keys dürfen ohnehin nicht in das Backup; Mail-Einstellungen und Archive hängen von den deferred Device-Sync-/Archive-Erweiterungen ab.

### Oberfläche

- Responsive Tabs **Chats**, **Spaces** und **Mail** mit getrennten Unterhaltungslisten und Erstellungsformularen.
- Das **Einstellungsmenü** bündelt Logs und bietet eine ausdrückliche Pairing-Rollenauswahl **Neues Gerät** / **Bestehendes Gerät**. Identitätskonflikte beim Login werden über einen Auswahlbildschirm aufgelöst (pairen oder Server-Identität ersetzen), nicht mehr durch automatisches Löschen lokaler Daten.
- Spaces zeigen ihre Channels mit Namen, Kategorien und Positionen. Eine einzelne Gruppe muss nicht als komplexe Space-Struktur bedient werden.
- Mail-Threads werden über die stabile **Topic-JID** geführt, nicht über normalisierte Subjects. Ein geänderter Betreff erzeugt keinen neuen Thread.
- Mail-Text wird vorerst als Text angezeigt. Rohes HTML wird nicht interpretiert und es werden keine Netzwerkbilder oder anderen Remote-Inhalte geladen.

## Architektur

- `src/renderer.ts`: responsive UI, Space-/Channel- und Topic-State.
- `src/xmpp-service.ts`: Direct-TLS-Login, MLS-Abläufe und Space-/Channel-Routing.
- `src/mail-service.ts`: MailCertificates, lokale Topic Keys und Entries, Topics, Posts, Mailbox, Records und verschlüsselte Receipts.
- `src/backup-service.ts` und `src/protocols/backup.ts`: Encrypted-Backup-Service, Wire-Formate, Codes, Pieces und File Copies.
- `src/protocols/mail-crypto.ts`: AES-256-GCM, AES-KW, JWS/Ed25519, MailCertificate und HKDF-Operationen.
- `src/protocols/mail-topics.ts`: Letter-, Record-, Post-, Prepare-, Mailbox- und History-Wire-Formate (`urn:xmpp:mail-topics:1`).
- `src/protocols/groups.ts` und `src/protocols/groups-crypto.ts`: Spaces, Channels, Logs, Sequenzen, Read Positions sowie verschlüsselte Info und Bilder.
- `src/protocols/padding.ts`: gemeinsame Padding-Stufen für MLS, Mail, Groups und Backup.
- `src/direct-tls-connection.ts`: xmpp.js-Adapter für den nativen Socket.
- `src/tauri.ts`: typisierte native Invoke-Brücke.
- `src/logger.ts` und `src-tauri/src/logging.rs`: bereinigte Frontend-/Native-Ereignisse, In-App-Puffer und persistente Logdatei.
- `src-tauri/crates/xmpp-core/`: unabhängiger Rust-Kern für Transport, Identitäten, persistenten State, OpenMLS und MLS-Exporter.

## Verbindungs-Logs

Die Login-Ansicht zeigt **Verbindungs-Logs**, die Hauptansicht einen einklappbaren Bereich **Logs**. Dort steht auch der genaue Pfad der Logdatei. Die wichtigsten Verbindungsphasen, Direct-TLS-Ziele und IQ-Metadaten (Typ, Kind und Ziel, keine Stanza-Inhalte) werden erfasst.

- Persistente Datei: **`app_log_dir/xmpp-client.log`**, im Anhang-Modus ohne Rotation. Falls Tauri kein Log-Verzeichnis meldet, wird **`app_data_dir/xmpp-client.log`** verwendet.
- Das In-App-Panel hält die letzten **1.000 Ereignisse**; die Datei bleibt über Neustarts erhalten.
- Passwörter, Backup-Codes, Tokens, private Schlüssel sowie Nachrichten-/Stanza-Inhalte werden nicht protokolliert. Erkannte Secret-Zuweisungen, Private-Key-Blöcke und XML werden entfernt, Zeilenumbrüche bereinigt und einzelne Meldungen auf 4.000 Zeichen begrenzt.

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

- `npm test`: **120 Tests bestanden**, einschließlich Transportauswahl über den echten xmpp.js-Connect-Pfad, SRV-Autodetect, MLS-Geräteregistrierung, Device-Linking, Reset-Abläufen, Mail-Krypto (AES-GCM, AES-KW, JWS/Ed25519, HKDF-Testvektoren), Mail-Protokollflows (Prepare/Post/Wanted/Supply/Topic-Keys), Receipt-Regeln, Space-Routing, Replay-Ablehnung und Logging-Schutzregeln.
- Rust-Core: **27 Tests bestanden** mit echten OpenMLS-Operationen, Zwei-Geräte-Linking, transaktionalem Reset, Mail-State- und generische App-Data-Persistenz, age-Backup-Vektoren, SRV-Auswahl-/Fallback-Tests und DNS-Resolver-Fallback-Tests.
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
- **Calls:** One-on-One Calls 0.0.5 und Group Calls 0.0.7 aus demselben Dokumentordner sind noch nicht implementiert.
- **Mail-Attachments und große Letters:** HTTP File Upload (XEP-0363), externe Data-URLs, sichere PDF-Darstellung und Attachments sind nicht implementiert. Letters über 64 KiB werden ausdrücklich abgelehnt statt falsch übertragen.
- **Mail-Komfort und Administration:** vollständiges GFM-Rendering, Forwarding, Ask-/Inbox-Sortierung, Labels, Suche, Leave/Block/Settings, bestätigtes Reopen, Address-Taken-Retry und der vollständige Members-Changed-Workflow fehlen. Contact Permissions 0.0.5 sind nicht integriert.
- **Mail-History und Keys:** Resealing, Supplying und Wanted sind implementiert; Encrypted Device Sync 0.0.8 und Mail Archive 0.0.3, externe Commits für den MLS-Beitritt (`join='true'`), vollständige Gap-Wiederherstellung über alle Pages, synchronisierte Known Signing Keys, Zertifikats- und Key-Change-Bestätigung in der UI sowie vollständige Korrektur-History und Side-Letter-Compose fehlen.
- **Offline-Mail:** rohe Entries und Topic Keys werden lokal persistiert. Ein persistenter Outbox-Versand, Attachments und eine vollständige durchsuchbare Letter-Datenbank sind nicht implementiert.
- **Spaces-Verwaltung:** Einladungen annehmen/ablehnen, Join-Links, Leave, Member-/Rollen-/Channel-Verwaltung, vollständige inkrementelle State-Changes und der automatische Abgleich privater Audiences mit MLS-Bäumen fehlen.
- **Encrypted Backup:** Die age-/Service-Grundlagen und Vektortests sind vorhanden; Backup-UI, automatische Chat-Einträge, Restore, Piece-Verwaltung über mehrere Versionen und das Neuverschlüsseln nach einem Code-Wechsel fehlen noch. Die SQLite-App-Datenbank ersetzt kein Betriebssystem-Secure-Storage/Stronghold; der Schutz ruhender Schlüssel und Codes hängt daher auch vom Betriebssystem und App-Sandboxing ab.
- **Devices:** numerisches Device-Linking und Identitäts-Reset sind implementiert; QR-Scanning, `<identity-secret/>`-Sharing, Backup-Code-Sharing und der vollständige KeyPackage-Lebenszyklus sind nicht abgeschlossen. Der private Identity Key wird nicht ins Encrypted Backup aufgenommen.
- **Weitere Erweiterungen:** Profiles 0.0.5, Notification Sync 0.0.3, vollständiges MAM-Catch-up, CSI, Push und Channel Binding/SCRAM-PLUS sind nicht abgeschlossen.
- **Native Builds:** `cargo check --locked --manifest-path src-tauri/Cargo.toml` ist in dieser Umgebung durch fehlendes `pkg-config`/GLib blockiert; WebKitGTK und librsvg fehlen ebenfalls. Der unabhängige Rust-Core ist davon nicht betroffen.
- Die Kombination der ProtoXEP-Kryptobausteine ist gemäß den Dokumenten selbst noch kryptografisch zu prüfen. Dieser Client beansprucht keine bestätigte vollständige Compliance.
