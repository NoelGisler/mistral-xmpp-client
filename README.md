# XMPP Tauri Client

Ein plattformübergreifender XMPP-Client mit **Tauri 2**, **TypeScript**, **OpenMLS 0.10**, **OpenPGP.js 6.3.0** und nativem **Direct TLS 1.3**. Desktop, Android und iOS verwenden denselben Frontend-Code und denselben Rust-Kern.

> **Status:** Entwicklungsstand für die derzeitigen ProtoXEP-Entwürfe, keine bestätigte Vollimplementierung. Die Dokumente sind nicht bei der XSF eingereicht und können sich ändern. Live-Server-Interoperability sowie Android-/iOS-Builds stehen noch aus. Nicht abgeschlossene Bereiche sind unten ausdrücklich aufgeführt.

## Implementierte Protokollgrundlagen

| Erweiterung | Stand im Client |
|---|---|
| MLS End-to-End Encryption | **0.0.11**, `urn:xmpp:mls:0` |
| Account-Based Group Chat | **0.0.9**, `urn:xmpp:groups:1` |
| Mail Topics | **0.0.9**, `urn:xmpp:mail-topics:0` |
| Account Recovery Code | **0.0.1**, `urn:xmpp:recovery-code:0` |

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
- Direkte Chats, Self-Chats und Spaces verwenden weiterhin MLS. Mail Topics verwenden dagegen ausschließlich OpenPGP und keinen MLS-Envelope.
- Group-Erstellung, Welcome-Join, Pending Proposals, Commits und External Commits; Commit-Freigabe erst nach passendem `<committed/>` und geprüfter Epoche.
- XEP-0420-Envelopes ohne äußere Body-/Subject-/Thread-Inhalte, StanzaBinding und kein Plaintext-Fallback.
- **Offene Channels:** Nachricht und Envelope verwenden die volle Channel-JID; MLS-Gruppe und Log verwenden die Bare-JID des Space. Alle offenen Channels teilen sich diese Gruppe und Sequenzreihe.
- **Private Channels:** volle Channel-JID für Nachricht, Envelope, MLS-Gruppe, DS und eigenes Log.
- Beim Empfang müssen MLS-Absender, `actor` des Entries, Envelope-`<to/>` und tatsächlicher Channel übereinstimmen. Ein in einen anderen offenen Channel replayter Envelope wird nicht als Nachricht angezeigt.
- Space-/Channel-Listen, Space-Erstellung und State-Abfrage, konsekutive Sequenzen pro Log, Duplikatbehandlung, Gap-Pufferung und MAM-Gap-Anfragen sowie Channel-bezogene Read Positions.
- `log='channel'` wird nur für private Channels akzeptiert; nummerierte Entries werden nur als `groupchat` verarbeitet. Das alte `urn:xmpp:groups:0` ist deaktiviert.

### Geräte verknüpfen oder Identität zurücksetzen

- **Neues Gerät ohne lokale Identität:** Wenn der Server bereits MLS registriert hat, fragt der Login zuerst, ob der Code angezeigt und dieses Gerät gepairt werden soll. Erst nach Bestätigung registriert der Client ein pending Gerät. Auf einem bestehenden Gerät erscheint die Anfrage unter **Geräteverknüpfung**. Nach **Verknüpfung starten** zeigt das neue Gerät einen sechsstelligen Code; dieser wird ausschließlich auf dem Bestandsgerät eingegeben. Erst danach signiert das Bestandsgerät das Zertifikat. Das neue Gerät übernimmt das Zertifikat erst nach ausdrücklicher Bestätigung.
- **Nonce- und Code-Schutz:** Commitment, Reveal und Codeprüfung laufen nativ in Rust. Nonces sind nur einmal verwendbar, Bestätigungen laufen nach zehn Minuten ab, und ein falscher Code entfernt die pending Registrierung.
- **Reset bei Verlust:** Der Bereich **Identität verloren? Reset** steht im Login und im Linking-Screen. Er erfordert ein frisches Passwort und die Eingabe von `RESET`. Die neue Identität wird zunächst nur staged gespeichert und ersetzt die lokale Identität erst nach aktivem `<registered/>` auf `<reset-identity/>`. Ein Abbruch lässt die alte Identität unverändert.
- **Eingeschränkter Login:** Der Fallback ist immer aktiv und benötigt keinen Login-Haken. MLS-Fehler öffnen die Hauptansicht mit dauerhafter Warnung; MLS-Versand und Read Positions sind deaktiviert, unverschlüsselte Nachrichten werden weiterhin verworfen und unabhängig funktionierende OpenPGP-Mail bleibt nutzbar.
- QR-Scanning und das optionale Teilen des privaten Identity-Keys über `<identity-secret/>` sind nicht implementiert. Ein nur über numerisches Linking hinzugefügtes Gerät kann daher zunächst keine weiteren Geräte genehmigen.

### Mail Topics und OpenPGP

- **OpenPGP.js 6.3.0** als kryptografische Bibliothek; keine eigene Krypto-Implementierung und kein GnuPG.
- Version-6-Keys mit primärem Ed25519-Schlüssel, genau einem X25519-Encryption-Subkey, genau einer `xmpp:`-User-ID und ohne Ablaufdatum. Andere Key- oder Packet-Profile werden abgelehnt.
- SEIPD **v2** mit **AES-256 und OCB**, PKESK/SKESK **v6**, Signaturen **v6** mit SHA-256 oder SHA-512. Komprimierte Packets werden nicht erzeugt oder akzeptiert.
- Getrennte Data- und Recipient-Key-Packets einschließlich Autor, SHA-256-`key-hash` über den 32-Byte-Session-Key sowie Padding nach der Signatur auf ein Vielfaches von **2048 Bytes**.
- Signierter `<content/>` und signierter/verschlüsselter äußerer `<letter/>`; Signatur-, Absender-, Topic-, Empfänger- und Änderungsprüfung.
- Topic-Adressen mit 20 zufälligen Zeichen aus `a`–`z` und `0`–`9`; Side-Thread-IDs mit 16 hexadezimalen Zeichen.
- Detached Service-Signaturen über die exakten Record-Bytes, Entry-ID als SHA-256 des Records, `previous`-Hash-Chain, Nummern und Zeiten sowie Member-/Owner-Übergänge für die implementierten Änderungen.
- `<post/>`/`<posted/>` (mit `side`-Attribut für Side Threads), Mailbox mit opaken Cursorn, `complete`/`gap`, History-Anfragen, entschlüsselte Letters und Entry-Hash-Receipts (`delivered`/`read`, keine numerischen Gruppenpositionen). Receipts werden nur für geöffnete, lückenlose und nicht als Stranger eingestufte Topics gesendet.
- Mehrere `<add/>`-Änderungen in einem Letter/Record (XEP 0.0.9), `history='all'` und `history='none'`.
- **Reseal** (§9.7): Übergabe von Key Packets für frühere Letters an neue Mitglieder (`resealKeys`), inklusive neuer PKESK-Packets für bestehende Session Keys (`resealSessionKey`).
- **Supply** (§9.8): Nachliefern fehlender Letters an den Topic-Server (`supplyEntries`) sowie Auswertung von `<history-missing/>`-Fehlern.
- Reactions werden am Ziel-Letter angezeigt und nicht als eigene ungelesene Letters gezählt. Korrekturen werden als bearbeitet markiert; Side Letters erhalten eine eigene, dauerhaft gekennzeichnete Ansicht.
- Recovery-Codes mit 160 Zufallsbits, Base32-Format, HKDF-Code-ID und Bestätigung neu erzeugter Codes vor der Registrierung. Mail-Backups enthalten binäre Transferable Secret Keys und werden mit dem Code als OpenPGP-Passwort verschlüsselt.
- Native Speicherung pro Account für Mail-Key, Recovery-Code und Mailbox-Cursor in der vorhandenen SQLite-App-Datenbank.

Der veröffentlichte Mail-Topics-Testvektor wird in den Tests vollständig geprüft: Bob-Backup und Zertifikat, Alice-/Service-Zertifikate, detached Record-Signatur, Entry-ID, Letter-Entschlüsselung und Content-Signatur.

### Oberfläche

- Responsive Tabs **Chats**, **Spaces** und **Mail** mit getrennten Unterhaltungslisten und Erstellungsformularen.
- Das **Einstellungsmenü** bündelt Logs und bietet eine ausdrückliche Pairing-Rollenauswahl **Neues Gerät** / **Bestehendes Gerät**. Beim Login wird bei einer fremden Server-Identität ohne passende lokale Identität direkt das Pairing angeboten. Verwaiste lokale Identitätsreste ohne bisherige Login-Daten werden automatisch gelöscht; vorhandene Conversations, Mail-Daten und andere Nutzdaten verhindern dies. Das Löschen einer vorhandenen lokalen Identität erfordert **RESET** und löscht ausschließlich lokale Daten; dabei wird kein Server-Gerät entfernt.
- Spaces zeigen ihre Channels mit Namen, Kategorien und Positionen. Eine einzelne Gruppe muss nicht als komplexe Space-Struktur bedient werden.
- Mail-Threads werden über die stabile **Topic-JID** geführt, nicht über normalisierte Subjects. Ein geänderter Betreff erzeugt keinen neuen Thread.
- Mail-Text wird vorerst als Text angezeigt. Rohes HTML wird nicht interpretiert und es werden keine Netzwerkbilder oder anderen Remote-Inhalte geladen.

## Architektur

- `src/renderer.ts`: responsive UI, Space-/Channel- und Topic-State.
- `src/xmpp-service.ts`: Direct-TLS-Login, MLS-Abläufe und Space-/Channel-Routing.
- `src/mail-service.ts`: Mail-Keys, Certificates, Topics, Posts, Mailbox, Records und Receipts.
- `src/protocols/openpgp.ts`: profilgebundene OpenPGP.js-Operationen.
- `src/protocols/mail-topics.ts`: Letter-, Record-, Post-, Mailbox- und History-Wire-Formate.
- `src/protocols/groups.ts`: Spaces, Channels, Logs, Sequenzen und Read Positions.
- `src/protocols/recovery.ts`: Recovery-Code-Format, HKDF-IDs und XML.
- `src/direct-tls-connection.ts`: xmpp.js-Adapter für den nativen Socket.
- `src/tauri.ts`: typisierte native Invoke-Brücke.
- `src/logger.ts` und `src-tauri/src/logging.rs`: bereinigte Frontend-/Native-Ereignisse, In-App-Puffer und persistente Logdatei.
- `src-tauri/crates/xmpp-core/`: unabhängiger Rust-Kern für Transport, Identitäten, persistenten State und OpenMLS.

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

- `npm test`: **78 Tests bestanden**, einschließlich Transportauswahl über den echten xmpp.js-Connect-Pfad, SRV-Autodetect, MLS-Geräteregistrierung, Device-Linking, Reset-Abläufen, OpenPGP-Roundtrips, veröffentlichter Mail-Vektoren, Receipt-Regeln, Space-Routing, Replay-Ablehnung und Logging-Schutzregeln.
- Rust-Core: **22 Tests bestanden** mit echten OpenMLS-Operationen, Zwei-Geräte-Linking, transaktionalem Reset, Mail-State-Persistenz und SRV-Auswahl-/Fallback-Tests.
- Logging-Modul: **2 Tests bestanden** für bereinigte Einträge und appendierendes Dateilogging.
- `npm run build`: TypeScript und Vite-Produktionsbuild bestanden.

### Android und iOS

```bash
npm run android:init
npm run android:dev
npm run ios:init
npm run ios:dev
```

Android benötigt Java, Android Studio und das Android SDK. iOS benötigt macOS und Xcode. In der aktuellen Linux-Umgebung wurden keine erfolgreichen Android- oder iOS-Builds ausgeführt.

## Noch nicht abgeschlossen oder nicht live verifiziert

- **Keine Live-Interoperability** mit einem Server, der diese neuen ProtoXEP-Versionen implementiert. Unit- und Vektortests ersetzen keinen Server-Test.
- **Calls:** One-on-One Calls 0.0.2 und Group Calls 0.0.4 aus demselben Dokumentordner sind noch nicht implementiert.
- **Mail-Attachments und große Letters:** HTTP File Upload (XEP-0363), externe Data-URLs, sichere PDF-Darstellung und Attachments sind nicht implementiert. Letters über 64 KiB werden ausdrücklich abgelehnt statt falsch übertragen.
- **Mail-Komfort und Administration:** vollständiges GFM-Rendering, Forwarding, Ask-/Inbox-Sortierung, Stranger-Acceptance und rosterabhängige Receipts, Labels, Suche, Leave/Block/Settings, bestätigtes Reopen, Address-Taken-Retry und der vollständige Members-Changed-Workflow fehlen.
- **Mail-History und Keys:** Resealing/Supplying, vollständige Gap-Wiederherstellung über alle Pages, Private Data, Zertifikatsverifikation und Key-Change-Bestätigung in der UI, Key Replacement, Mail/Chat-Key-Linking sowie vollständige Korrektur-History und Side-Letter-Compose fehlen. Mehrere gleichzeitige Add-Änderungen werden abgelehnt.
- **Offline-Mail:** ein persistenter Outbox-Versand und eine vollständige lokale, durchsuchbare Letter-Datenbank sind nicht implementiert.
- **Spaces-Verwaltung:** Einladungen annehmen/ablehnen, Join-Links, Leave, Member-/Rollen-/Channel-Verwaltung, vollständige inkrementelle State-Changes und der automatische Abgleich privater Audiences mit MLS-Bäumen fehlen.
- **Recovery und Devices:** numerisches Device-Linking und Identitäts-Reset sind implementiert; MLS-Recovery-Backup, QR-Scanning, `<identity-secret/>`-Sharing und der vollständige KeyPackage-Lebenszyklus sind nicht abgeschlossen. Die SQLite-App-Datenbank ersetzt kein Betriebssystem-Secure-Storage/Stronghold; der Schutz ruhender Schlüssel hängt daher auch vom Betriebssystem und App-Sandboxing ab.
- **Archive und weitere Profile:** vollständiges MAM-Catch-up, CSI, Push und Channel Binding/SCRAM-PLUS sind nicht abgeschlossen.
- **Native Builds:** `cargo check --locked --manifest-path src-tauri/Cargo.toml` ist in dieser Umgebung durch fehlendes `pkg-config`/GLib blockiert; WebKitGTK und librsvg fehlen ebenfalls. Der unabhängige Rust-Core ist davon nicht betroffen.
- Die Kombination der ProtoXEP-Kryptobausteine ist gemäß den Dokumenten selbst noch kryptografisch zu prüfen. Dieser Client beansprucht keine bestätigte vollständige Compliance.
