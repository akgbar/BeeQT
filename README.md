# BeeQT

Private, end-to-end encrypted messaging for companies, on the Internet Computer (ICP).
*Busy as a bee, quiet as a Q.*

- **Chat**: 1:1 and group messages, encrypted on the device. The canister only ever stores ciphertext.
- **Files and images**: sent straight from one browser to the other (WebRTC). They never touch the server.
- **Voice and video calls**: also browser to browser. The call setup is encrypted end to end, so the server can't sit in the middle.
- **Admin page**: add people by email (one-time invite link), make admins, deactivate or remove people, issue a new device link, set the workspace name and how long messages are kept.
- **No passwords, no Internet Identity login**: the invite link binds the person's email to a key created in their browser.
- **One canister per company**: each customer's data is fully separate.

## How it works

| Piece | Where it lives |
|---|---|
| Device identity (ECDSA P-256, signs every canister call) | the browser's IndexedDB, non-extractable |
| Encryption key (ECDH P-256) | the browser's IndexedDB, non-extractable |
| Pairwise key between two people | derived in the browser (ECDH → HKDF → AES-256-GCM) |
| Group key | random AES-256, sent to each member encrypted with the pairwise key; replaced whenever membership changes |
| Messages | canister, as ciphertext only, deleted after the retention period (default 30 days) |
| Files, voice, video | never stored; WebRTC DTLS/SRTP directly between browsers |
| WebRTC offer/answer | passes through the canister encrypted with the pairwise key, kept for 2 minutes |

Each 1:1 chat shows a 🔒 safety number. If it matches on both phones, nobody swapped keys.

## Layout

```
backend/main.mo          Motoko canister: members, invites, ciphertext, groups, signals, admin
frontend/src/crypto.ts   browser encryption
frontend/src/keystore.ts device keys in IndexedDB
frontend/src/rtc.ts      WebRTC files + calls
frontend/src/backend.ts  canister client (Candid interface)
frontend/src/App.tsx     chat UI, calls, groups
frontend/src/Admin.tsx   admin page
frontend/public/.ic-assets.json5  security headers (camera/mic allowed for calls)
```

## Deploy a company (mainnet)

```bash
cd frontend && npm install && cd ..
dfx deploy backend --network ic
npm run build --prefix frontend
dfx deploy frontend --network ic

# invite the company's first admin (run as a controller)
dfx canister call backend bootstrap '("boss@company.com", "Company Name")' --network ic
# -> (variant { ok = "<token>" })
# send them: https://<frontend-canister-id>.icp0.io/#invite=<token>
```

After that, the admin invites everyone else from the ⚙︎ Admin page.

## Local test

```bash
dfx start --background --clean
dfx deploy backend && npm run build --prefix frontend && dfx deploy frontend
dfx canister call backend bootstrap '("you@company.com", "Test Co")'
# open http://<frontend-id>.localhost:4943/#invite=<token>
```

## Firewalls (TURN)

Calls and files connect directly. If both people are behind strict corporate firewalls, a relay (TURN) server is needed. The relay only passes along data that is already encrypted. To configure one, set it at build time:

```bash
VITE_ICE_SERVERS='[{"urls":"stun:stun.cloudflare.com:3478"},{"urls":"turn:turn.example.com:3478","username":"u","credential":"p"}]' npm run build --prefix frontend
```

## Known limits (v1)

- Each device has its own keys. On a new phone or laptop, the admin sends a "New device link". Old history isn't readable on the new device.
- Files and calls are 1:1. Group calls and group file sharing are on the roadmap.
- Receiving a file needs the other person online.
- Received files live in the browser tab until saved.

## Roadmap

- [ ] Group calls
- [ ] Copy keys to a new device with a QR code
- [ ] Email sending straight from the canister (HTTPS outcalls)
- [ ] Push notifications
- [ ] Post-quantum key exchange (ML-KEM hybrid)
- [ ] Native iOS app
- [ ] Open-source license (to be decided)

Contact: contact@bafulaka.com
