# Costco Apple Wallet Pass Server

Self-hosted, zero-dependency Node.js + Docker server that turns Costco's rotating 5-minute Digital Membership QR code into a **live-updating Apple Wallet pass** for **iPhone and Apple Watch**, complete with your **member headshot** and **hands-free arrival auto-refresh**.

## In Apple Wallet

![Demo of the iPhone membership pass and Apple Watch card](readme-overview.png)

The iPhone pass shows when the QR code last refreshed and when it expires. The Watch preview shows the card before you open it. [iPhone pass](readme-iphone.png) · [Watch card](readme-watch.png) · [Pass details and manual refresh](readme-details.png)

**Demo only:** These screenshots use a fictional member, a synthetic portrait and a demo QR code. This is an independent project, not an official Costco pass.

Tested at the warehouse entrance, self-checkout and gas pumps. Staffed checkout hasn't been tested.

## Why This Exists

Existing workarounds (static physical-card barcode copies, third-party Wallet apps, or iOS 27's built-in "Create a Pass") hit three walls with Costco:
1. **Static QR screenshots expire in 5 minutes** because Costco's Digital Membership Card rotates a SHA-256 time-bucketed token every 5 minutes.
2. **Static 1D physical-card barcodes** are widely rejected as screenshots at entrance scanners, struggle on optical gas-pump readers, and do not scan reliably off an Apple Watch screen.
3. **No member headshot** on the front of the pass for cashier/self-checkout visual checks.

This server solves all three using Apple's official PassKit Web Service and HTTP/2 APNs pushes, with **zero third-party npm packages** (pure Node.js built-ins: `node:sqlite`, `node:http2`, `node:crypto`, `node:zlib` + OpenSSL).

---

## Let an AI Agent Set This Up For You (Easiest)

This repo ships with a complete autonomous setup playbook ([`AGENT_SETUP.md`](./AGENT_SETUP.md)) and an agent skill wrapper ([`SKILL.md`](./SKILL.md)).

Hand this repository to **Claude Code, Codex, Gemini CLI, Grok, Aside, or any coding/browser agent** and paste:

> Clone this repo and set up the Costco Apple Wallet Pass server for me by following `AGENT_SETUP.md`. Ask me the Step 0 questions first, then handle the certificates, Docker + HTTPS deployment, headshot sizing, and member enrollment, and walk me through the final iPhone Shortcuts step.

---

## How It Works

1. Each member gets an isolated `generic` Apple Wallet pass (automatically mirrored to Apple Watch) backed by their own Costco membership number, `device_id`, and optional `@1x`/`@2x`/`@3x` headshot thumbnail.
2. Pulling into Costco (via an iOS **Arrive** Personal Automation) or tapping a **Costco Card** Shortcut (Lock Screen, Apple Watch complication, Action Button, or *"Hey Siri, Costco card"*) sends one authenticated `POST /api/refresh` request.
3. The server computes the current 5-minute Costco QR code and fires a silent background push over HTTP/2 **APNs** (`api.push.apple.com`).
4. In default **burst mode** (30 minutes, configurable up to 180), the server automatically sends fresh pushes 2 seconds after each `:00/:05/:10` rollover, then stops so iOS never throttles background Wallet updates.
5. **Pull-to-refresh fallback:** Even if you forget to run the Shortcut or Low Power Mode delays a push, flipping the pass over (`...` -> **Pass Details**) and pulling down immediately downloads the current 5-minute QR code.
6. **Zero-brand default assets:** Built-in crisp three-stripe icon/logo generated in memory (`src/png.js`), with optional local overrides in `./assets/` (gitignored) for your own headshot or custom logo.

## Requirements

- **Node.js >= 22.13** (zero npm dependencies) and **OpenSSL** (both included in the provided `Dockerfile`)
- **Paid Apple Developer account** ($99/yr) for a Pass Type ID signing certificate (local tests and preview work without one)
- **Public HTTPS endpoint:** Free always-on **Tailscale Funnel** on a home Mac/PC/NAS/Pi (recommended; iPhones do not need Tailscale installed), or any VPS / Railway / Fly.io / Render host

---

## Quick Local Test (No Apple Certs Needed)

Run the full automated test suite (QR math, ZIP & CMS signature verification, all 5 PassKit endpoints, burst scheduler, APNs 410 pruning, rate limiting):

```bash
npm test
```

Start the isolated local demo server (generates dev-only test certs, seeds a demo member, runs APNs in dry-run mode, and serves a preview UI at `http://127.0.0.1:8787/preview`):

```bash
npm run dev:demo
```

---

## Manual Setup Overview

*(For the full step-by-step commands, OpenSSL CSR flow, Android emulator path, and troubleshooting, see [`AGENT_SETUP.md`](./AGENT_SETUP.md).)*

### 1. Capture & Verify Your `device_id`
Choose whichever path fits you:
- **Path A (Keep BOTH the official Costco app AND Apple Wallet active on iPhone):** Temporarily route your iPhone's Wi-Fi HTTP proxy through `mitmproxy`/Proxyman on your local network with the bundled addon (`mitmdump -s scripts/capture-device-id.py`), use the Costco app for about a minute (open the Digital Membership card, tap a few tabs; no sign-out needed) to capture your `device_id`, then turn the proxy off and delete the profile immediately.
- **Path B (Zero profiles or certs on iPhone; ideal for parents/family):** Activate the member's digital card once on a controlled device (such as an Android emulator where `ANDROID_ID` is readable directly) and use that `device_id`. Their physical plastic card and Apple Wallet pass both work normally without touching their iPhone (just do not tap "Transfer to this device" inside the official Costco iOS app).

Verify your `device_id` reproduces a live 30-digit Costco QR scan before creating certificates:

```bash
npm run verify-qr -- <LIVE_30_DIGIT_QR> --device-id "<YOUR_DEVICE_ID>"

# Or test every candidate captured by scripts/capture-device-id.py at once,
# using the time the QR was shown (e.g. the timestamp of a photo of it):
npm run verify-qr -- <LIVE_30_DIGIT_QR> --candidates device-id-candidates.txt --time <QR_TIME_ISO>
```

### 2. Create Apple Wallet Certificates
1. Generate a key + CSR (`openssl genrsa -out certs/pass-key.pem 2048` and `openssl req -new -key certs/pass-key.pem -out certs/pass.csr -subj "/CN=Costco Wallet Pass"`).
2. In [Apple Developer Portal](https://developer.apple.com/account/resources/identifiers/list/passTypeId), create a **Pass Type ID** (e.g. `pass.com.yourdomain.costco`), upload the CSR, and download `pass.cer`.
3. Download Apple's **WWDR G4** certificate (`AppleWWDRCAG4.cer`) from [Apple PKI](https://www.apple.com/certificateauthority/).
4. Convert both `.cer` files to PEM in `./certs/`:

```bash
openssl x509 -inform DER -in pass.cer -out certs/pass-cert.pem
openssl x509 -inform DER -in AppleWWDRCAG4.cer -out certs/wwdr.pem
chmod 600 certs/pass-key.pem
```

### 3. Configure `.env` & Deploy with Docker + HTTPS
Copy `.env.example` to `.env`, fill in `WEB_SERVICE_URL`, `PASS_TYPE_IDENTIFIER`, `TEAM_IDENTIFIER`, `DATA_ENCRYPTION_KEY` (`openssl rand -hex 32`), and optional `DEFAULT_LOCATIONS_JSON` (up to 10 Costco warehouse GPS coordinates so the pass auto-surfaces on your Lock Screen on arrival).

Start the container (binds strictly to `127.0.0.1:8787`):

```bash
mkdir -p data certs assets
# On Linux: sudo chown -R 1000:1000 data certs
docker compose up -d --build
```

Expose publicly with free HTTPS via **Tailscale Funnel** (or put Caddy/Nginx/Fly/Railway in front):

```bash
tailscale funnel --bg --https=10000 http://127.0.0.1:8787
```

### 4. Enroll Members & Install in Apple Wallet
Optional headshot: export square PNGs (`90x90`, `180x180`, `270x270`) as `./assets/member.png`, `member@2x.png`, `member@3x.png` (auto-orient EXIF first!).

```bash
docker compose exec -e COSTCO_DEVICE_ID="<YOUR_VERIFIED_DEVICE_ID>" costco-wallet-pass \
  npm run members -- add \
  --serial costco-member-01 \
  --name "Alex Smith" \
  --member-number 111812345678 \
  --tier EXECUTIVE \
  --verify-qr "<LIVE_30_DIGIT_QR>" \
  --photo /app/assets/member.png
```

Open the printed single-use Safari link (`#token=...`) on iPhone and tap **Add to Apple Wallet** (auto-syncs to Apple Watch).

Useful member CLI commands:
```bash
# Check registered devices (1 for iPhone, 2 for iPhone + Watch)
docker compose exec costco-wallet-pass npm run members -- list

# Check Apple Wallet diagnostic error logs (empty = healthy)
docker compose exec costco-wallet-pass npm run members -- logs

# Swap a headshot later (no reinstall needed; next push updates iPhone & Watch)
docker compose exec costco-wallet-pass npm run members -- update-photo --serial costco-member-01 --photo /app/assets/member.png

# Mint 1 single-use backup Safari install link for your password manager (keeps active pass & Shortcut untouched)
docker compose exec costco-wallet-pass npm run members -- rotate --serial costco-member-01 --install-only

# Update device_id if you reinstall the Costco app or get a new phone
docker compose exec -e COSTCO_DEVICE_ID="<NEW_ID>" costco-wallet-pass npm run members -- update-device --serial costco-member-01
```

### 5. Set Up the iPhone Shortcut & "Arrive at Costco" Automation

#### Fastest Way: Natural-Language Prompt in Apple Shortcuts (Siri / Apple Intelligence)
In the iOS **Shortcuts** app (on Apple Intelligence-enabled iPhones), you can paste a prompt directly to build both the Shortcut and the location automation:

> Make a shortcut named "Costco Card" that sends a POST request to `https://YOUR_SERVER/api/refresh` with headers `Authorization: Bearer <YOUR_REFRESH_TOKEN>` and `Content-Type: application/json` and JSON body `{"mode":"burst"}`, then shows a notification with the `validUntil` field from the response. Also run it automatically when I arrive at `YOUR LOCAL COSTCO ADDRESS`.

**Important:** When filling in your `Authorization` header, **replace `<YOUR_REFRESH_TOKEN>` with your real bearer token AND delete the `<` and `>` angle brackets** (so it reads `Bearer 9f2a...`, NOT `Bearer <9f2a...>`). Keeping `<` and `>` causes a `401 Unauthorized` error.

#### Manual 3-Action Setup (Every iPhone)
1. **Get Contents of URL:** `POST` to `https://YOUR_SERVER/api/refresh`, Headers `Authorization: Bearer YOUR_TOKEN` and `Content-Type: application/json`, JSON body `mode` = `burst`.
2. **Get Dictionary Value:** Key `validUntil` from `Contents of URL`.
3. **Show Notification:** Title `Costco Card Ready`, Body `QR active until [Dictionary Value]`.
4. **Hands-Free Arrival:** Shortcuts -> **Automation** -> **+** -> **Arrive** -> select your Costco warehouse (0.25-0.5 mi radius) -> **Run Immediately** -> select **Costco Card**.

---

## Real-World Tips

- **Gas pump NFC clash:** Costco gas pumps put the contactless payment pad right next to the optical QR scanner. Scan from your **Apple Watch** (completely avoids Apple Pay waking up) or angle your iPhone slightly away from the tap pad.
- **Pull-to-refresh fallback:** If you forget to trigger the Shortcut or Low Power Mode delays a background push, tap `...` -> **Pass Details** and pull down to force an immediate refresh.
- **Adding family members:** Everything except `device_id` is already done once your server is running. Adding another family member takes ~5 minutes with `npm run members -- add`. Each member needs a Shortcut with their own refresh token; an agent with access to your Mac can build it in the Shortcuts app and send them a signed `.shortcut` file (see `AGENT_SETUP.md` Step 6, Option C).

## Disclaimer

This project is an independent open-source tool for personal use with your own valid Costco membership. It is not affiliated with, endorsed by, or sponsored by Costco Wholesale Corporation or Apple Inc. Do not use it to share memberships.

## License

MIT
