# XMPP Client

A simple XMPP client built with **Tauri** (Rust backend) and **xmpp.js** (frontend), implementing two custom ProtoXEPs:

- **MLS End-to-End Encryption** (`urn:xmpp:mls:0` v0.0.7) — RFC 9420-based E2E encryption for 1:1 and group chats
- **Account-Based Group Chat** (`urn:xmpp:groups:0` v0.0.4) — Signal/WhatsApp-style groups where members are accounts

## Architecture

```
┌─────────────────────────────────────────────┐
│              Frontend (Webview)              │
│  ┌───────────┐  ┌──────────┐  ┌──────────┐  │
│  │    UI     │  │   MLS    │  │  Groups  │  │
│  │  (app.ts) │  │ Protocol │  │ Protocol │  │
│  └─────┬─────┘  └────┬─────┘  └────┬─────┘  │
│        │              │              │       │
│  ┌─────┴──────────────┴──────────────┴─────┐ │
│  │         xmpp.js (connection.ts)          │ │
│  │   SASL2 · Bind2 · Stream Management      │ │
│  └──────────────────┬──────────────────────┘ │
│  ┌──────────────────┴──────────────────────┐ │
│  │       TauriTransport (transport.ts)      │ │
│  └──────────────────┬──────────────────────┘ │
└─────────────────────┼────────────────────────┘
                      │ Tauri IPC (invoke/event)
┌─────────────────────┼────────────────────────┐
│              Rust Backend                    │
│  ┌──────────────────┴──────────────────────┐ │
│  │       TCP + TLS 1.3 (Direct TLS)         │ │
│  │         XEP-0368 · no STARTTLS           │ │
│  └──────────────────────────────────────────┘ │
│  ┌──────────────────────────────────────────┐ │
│  │       OpenMLS 0.10 (RFC 9420)            │ │
│  │   Group state · KeyPackages · Encrypt    │ │
│  │   Ciphersuite 0x0001 (Ed25519)           │ │
│  └──────────────────────────────────────────┘ │
│  ┌──────────────────────────────────────────┐ │
│  │       TokenStore (encrypted at rest)     │ │
│  │   SM state · auth tokens · MLS keys      │ │
│  └──────────────────────────────────────────┘ │
└──────────────────────────────────────────────┘
```

### Why this split?

- **Rust backend** handles raw TCP/TLS sockets (browsers can't do Direct TLS) and encrypted token storage
- **xmpp.js in frontend** handles all XMPP protocol logic (SASL2, Bind2, SM, stanza parsing)
- **Protocol modules** (`src/protocols/mls/`, `src/protocols/groups/`) are self-contained so they can be upgraded independently when the drafts change

## Project Structure

```
xmpp-client/
├── src-tauri/                  # Rust backend
│   ├── src/
│   │   ├── connection.rs       # TCP/TLS socket manager (Direct TLS)
│   │   ├── storage.rs          # Token persistence (SM state, MLS keys)
│   │   ├── mls.rs              # OpenMLS 0.10 wrapper (RFC 9420 crypto)
│   │   └── lib.rs              # Tauri commands
│   └── tauri.conf.json
├── src/
│   ├── protocols/
│   │   ├── mls/                # MLS ProtoXEP module (urn:xmpp:mls:0)
│   │   │   ├── types.ts        #   Type definitions
│   │   │   ├── crypto.ts       #   Ed25519, certificates, link numbers
│   │   │   ├── stanzas.ts      #   XML stanza builders
│   │   │   ├── index.ts        #   Protocol handler
│   │   │   ├── openmls-provider.ts  #   OpenMLS FFI provider (production)
│   │   │   └── mock-provider.ts     #   Mock provider (UI testing only)
│   │   └── groups/             # Groups ProtoXEP module (urn:xmpp:groups:0)
│   │       ├── types.ts        #   Type definitions
│   │       ├── stanzas.ts      #   XML stanza builders
│   │       └── index.ts        #   Protocol handler
│   ├── xmpp/
│   │   ├── transport.ts        # Tauri ↔ xmpp.js bridge
│   │   └── connection.ts       # xmpp.js wrapper
│   ├── storage/
│   │   └── tokens.ts           # Token persistence (frontend)
│   ├── ui/
│   │   └── app.ts              # UI rendering
│   ├── app.ts                  # Main application wiring
│   └── main.ts                 # Entry point
├── package.json
└── vite.config.ts
```

## Token Preservation

The client preserves state across restarts via `TokenStore`:

| Token | Purpose |
|---|---|
| `sm_id` | XEP-0198 stream management ID for session resumption |
| `sm_last_handled` | Last handled stanza count (inbound) |
| `sm_last_sent` | Last sent stanza count (outbound) |
| `auth_token` | SASL2/FAST re-authentication token |
| `bound_resource` | XEP-0386 Bind2 resource |
| `mls_identity_seed` | MLS Ed25519 identity key (32-byte seed, hex) |
| `mls_device_id` | MLS device ID (16 bytes, hex) |
| `mls_signature_seed` | MLS device signature key seed (hex) |
| `extensions` | Arbitrary key-value for future protocol versions |

## Development

```bash
# Install dependencies
npm install

# Run in dev mode (starts Vite + Tauri)
npm run tauri dev

# Build for production
npm run tauri build
```

## Upgrading the Protocols

Both protocol modules are designed to be replaced independently:

1. **MLS module** (`src/protocols/mls/`): When the draft changes, update `types.ts`, `stanzas.ts`, and `index.ts`. The crypto lives in `src-tauri/src/mls.rs` (OpenMLS 0.10). The `MlsProvider` interface abstracts the FFI layer — `OpenMlsProvider` calls Tauri commands, `MockMlsProvider` is for UI testing.

2. **Groups module** (`src/protocols/groups/`): Same pattern — types, stanzas, and handler are self-contained.

3. **Token extensions**: The `extensions` field in `SessionToken` allows storing new protocol state without schema changes.

## What's Implemented

### MLS (`urn:xmpp:mls:0`)
- [x] Ed25519 identity key generation/restoration
- [x] Device key generation (16-byte device ID + signature key)
- [x] Device certificate creation and verification (Section 7.1)
- [x] First device registration (Section 7.2)
- [x] Pending device registration (Section 7.3)
- [x] Link commitment computation (Section 7.3.1)
- [x] 6-digit link number computation (Section 7.3.1)
- [x] Link proof HMAC for QR scanning (Section 7.3.2)
- [x] KeyPackage publishing (Section 8) — **via OpenMLS 0.10**
- [x] MLS group creation (Section 9) — **via OpenMLS 0.10**
- [x] Commit pending proposals (Section 9) — **via OpenMLS 0.10**
- [x] Welcome-based group join (Section 9.4) — **via OpenMLS 0.10**
- [ ] External commit join (Section 9.8) — TODO: OpenMLS 0.10 multi-stage builder API
- [x] Catch-up on missed commits (Section 9.9)
- [x] Message encryption/decryption with XEP-0420 envelope (Section 10) — **via OpenMLS 0.10**
- [x] Stanza binding as authenticated data (Section 10.1) — via `set_aad()`
- [x] Own-message recognition by stanza ID (Section 10.2)
- [x] **Real MLS crypto via OpenMLS 0.10** (Rust backend, ciphersuite 0x0001 = X25519 + AES-128-GCM + SHA-256 + Ed25519)

### Groups (`urn:xmpp:groups:0`)
- [x] Group list request and parsing (Section 8.1)
- [x] Group creation (Section 8.2)
- [x] Accept/decline invitations (Section 8.3)
- [x] Join by link with preview (Section 8.4)
- [x] Leave group (Section 8.5)
- [x] Group state request and parsing (Section 9.1)
- [x] Member management (add, remove, ban, change role)
- [x] Policy management
- [x] Log entry fetching with first-seq/last-seq (Section 10)
- [x] Log entry dedup by seq (handoff note #6)
- [x] Gap detection and catch-up
- [x] Read positions report and fetch (Section 12)
- [x] Group join link parsing/building
- [x] Incoming stanza routing (group list changes, removals, log entries)

### Core XMPP
- [x] Direct TLS transport (XEP-0368) via Rust
- [x] xmpp.js integration with custom transport
- [x] Token persistence layer
- [ ] SASL2 / Bind2 (handled by xmpp.js, needs server support)
- [ ] Stream Management resumption (state persisted, resume logic needed)

## Security Notes

- **MLS cryptography is real** — powered by OpenMLS 0.10 in the Rust backend (RFC 9420 compliant)
- Ciphersuite 0x0001: X25519 KEM + AES-128-GCM + SHA-256 + Ed25519 signatures
- `dangerAcceptInvalidCerts: true` is set for development. Remove in production.
- MLS private keys are stored in the token store. In production, use OS keychain integration.
- External commit join (Section 9.8) is not yet implemented — joining works via Welcome messages
- `MockMlsProvider` is still available for UI testing without the Rust backend
