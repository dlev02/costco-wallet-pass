# Autonomous AI Agent Setup Guide (`costco-wallet-pass`)

This guide is written so any coding, terminal, or browser AI agent (Claude Code, Codex, Gemini CLI, Grok, Aside, etc.) can deploy this entire Costco Apple Wallet Pass system end-to-end for a user, handling the heavy lifting automatically and pausing only for steps that require the user's own iPhone, password, or Apple Developer sign-in.

## Security & Operating Rules for the Agent

- **Never commit secrets or personal data to git.** Keep `.env`, `certs/`, `data/`, and personal `assets/*.png` strictly local (all are gitignored).
- **Never print secrets into public logs or share raw tokens unnecessarily.** Store generated bearer tokens, encryption keys, and backup install links directly in the user's password manager/vault or `.env` whenever possible.
- **Treat proxy captures as secrets.** Any `mitmproxy`/Proxyman capture from Path A contains the user's Costco session tokens. Do not save flows to disk; if you did, delete them (and any `.har`/`.flow` exports) as soon as the `device_id` is verified.
- **Verify live before moving on.** Always verify the QR math (`npm run verify-qr`), verify HTTPS (`/health`), verify device registration (`manage-members.js list`), and verify zero Apple Wallet error logs (`manage-members.js logs`).

---

## Step 0: Collect Everything Up Front (Ask Once)

Before starting, ask the user for any missing items from this short list in one message:

1. **Paid Apple Developer account ($99/yr):** Confirm they have one (required by Apple to issue real PassKit certificates for iPhone/Apple Watch).
2. **Where to host the always-on server:**
   - **Recommended (free, zero cloud hosting):** An always-on Mac, Windows PC, Linux box, NAS, or Raspberry Pi using **Tailscale Funnel** for public HTTPS (iPhones and family members do NOT need Tailscale installed).
   - **Alternative:** A VPS behind Caddy/Nginx, or Railway / Fly.io / Render.
3. **Member details:** Full name (as shown on card), 12-digit Costco membership number, and tier (`GOLD STAR` or `EXECUTIVE`).
4. **How they want to obtain their Costco `device_id`:**
   - **Path A (Keep BOTH the official Costco app AND Apple Wallet active on their iPhone):** Requires a 60-second temporary Wi-Fi proxy capture (`mitmproxy` or Proxyman) on their iPhone while on the same Wi-Fi, then immediately removing the proxy and CA profile.
   - **Path B (Zero profiles or certs on their iPhone; Apple Wallet becomes their primary digital card):** The agent spins up an Android emulator (or uses a spare phone) to read `ANDROID_ID` and activate the digital membership card there once. Their physical plastic card and Apple Wallet pass both work normally, and nothing is ever installed on their iPhone. (Tradeoff: the Digital Card tab inside the official Costco iOS app will say it is registered on another device, so they should not tap "Transfer to this device" inside the Costco app.)
   - *Recommendation:* Use **Path A** if the user actively wants the Costco app's digital card as a backup on their iPhone; use **Path B** if they want Apple Wallet as their main card or are setting up family members / parents without touching their iPhones.
5. **Headshot photo (optional, strongly recommended for checkout):** Ask the user to drop a portrait photo (or tell the agent which photo source they want to pull from). Explain you can auto-orient, crop to a clean square, optionally clean up the background/lighting, and resize to crisp `@1x`/`@2x`/`@3x` PNGs.
6. **Adding a family member to an existing server?** Only items 3 to 5 apply. Ask once for: their name exactly as on the card, membership number, tier, a headshot (AirDrop to the Mac is easiest), and confirm that (a) their iPhone is with the user on the same Wi-Fi as the capture host and (b) a second phone is available to photograph the Costco QR (iOS blocks screenshots of it). Never ask for their Costco password; the capture does not need it.
7. **Local Costco warehouse(s) (optional):** City/store name(s) if they want GPS coordinates added to `DEFAULT_LOCATIONS_JSON` so the pass automatically pops up on their iPhone Lock Screen when pulling into Costco.

---

## Step 1: Capture & Verify `device_id` First (Before Certificates)

Costco's 30-digit live QR code uses:
`96000` + 13-digit zero-padded member number + `0001` + 8-digit token derived from `SHA-256(deviceId + "SCOTTJOHN" + floor(Date.now() / 300000))`.

Confirm the `device_id` matches a live QR before setting up certificates.

### Path A: Keep Official Costco App Active (iPhone 60-Second Wi-Fi Capture)

1. Run `mitmdump` with the bundled addon on a Mac/PC on the same Wi-Fi as the user's iPhone. It records only UUID-shaped values (never `Authorization`/`Cookie`) to `device-id-candidates.txt`, plus a host log for troubleshooting:
   ```bash
   pip install mitmproxy   # or: brew install mitmproxy (a venv works fine)
   mitmdump --listen-port 8080 -q -s scripts/capture-device-id.py
   ```
   Find the host's LAN IP with `ipconfig getifaddr en0` (macOS) or `ipconfig` (Windows).
2. Guide the user through 4 quick taps on iPhone:
   - **Settings -> Wi-Fi -> (i) -> Configure Proxy -> Manual** -> enter host LAN IP and port `8080`.
   - Open Safari -> go to `http://mitm.it` -> download the iOS profile.
   - **Settings -> General -> VPN & Device Management** -> install the `mitmproxy` profile.
   - **Settings -> General -> About -> Certificate Trust Settings** -> toggle full trust ON for `mitmproxy`.
3. Have the user fully close and reopen the **Costco** app, open the **Card** (Digital Membership) tab, **tap through a few other tabs, and leave the app open for about a minute**.
   - The card itself is drawn from a local cache, so opening it alone may send nothing useful. The request that carries the ID fires as the app refreshes its session in the background, which happened within about a minute of normal use. Signing out is **not** required; try it only if a few minutes of use still captures nothing (signing out does not change the iOS `device_id`).
   - If `capture-hosts.txt` shows `TLSFAIL` for Costco hosts, the user skipped the **Certificate Trust Settings** toggle. `TLSFAIL` for Apple/iCloud hosts is normal (they pin certificates) and harmless.
4. Capture the `device_id` UUID (an uppercase UUID like `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX` on iOS).
   - **Do not filter by `costco.com` hosts only.** As of December 2026 the ID was not in any Costco API header. It appeared as `device.id` in the JSON response from the sign-in provider (`cloud.noknok.com/.../nnl/auth`), which is called during sign-in.
   - `scripts/capture-device-id.py` already scans every non-Apple host, so you do not need to know where it appears. Expect a few hundred candidates; step 5 tests them all at once.
5. Capture one live 30-digit QR string from the Costco app. iOS blocks screenshots of the card, so have the user **photograph the screen with another phone** and AirDrop the photo (or show it to a webcam), decode it (for example with the browser `BarcodeDetector` API), and run:
   ```bash
   npm run verify-qr -- <LIVE_30_DIGIT_QR> --candidates device-id-candidates.txt --time <PHOTO_TIME_ISO>
   # or, for a single known ID:
   npm run verify-qr -- <LIVE_30_DIGIT_QR> --device-id "<CAPTURED_DEVICE_ID>"
   ```
   Use the photo's capture time for `--time` (the token rotates every 5 minutes; the default tolerance is +/-2 windows). Exactly one match is a reliable result. Check the decoded member number matches the member before trusting it.
   - iPhone photos arrive as HEIC. On macOS, `sips` and Quick Look thumbnails can render some HEIC files as solid black from agent sandboxes; decoding with the `heic-convert` npm package avoids that.
6. Confirm it prints **`MATCHED!`**.
7. **Immediately clean up the user's iPhone:** Turn Wi-Fi HTTP Proxy back to **Off**, and delete the `mitmproxy` profile under **Settings -> General -> VPN & Device Management** (this also removes its certificate trust).
8. **Clean up the capture host:** Stop `mitmdump`, delete `device-id-candidates.txt` and `capture-hosts.txt`, and delete the mitmproxy CA directory (`~/.mitmproxy`, or the `--set confdir=` you used). Deleting the CA key means a forgotten profile on the iPhone can no longer be used to intercept anything.

### Path B: Zero Profiles on User's iPhone (Android Emulator / Spare Device)

Use this path when the user wants Apple Wallet as their primary digital card (or for family members/parents whose iPhones you don't want to touch with proxy profiles).

1. Boot a local Android emulator (Android Studio AVD / `sdkmanager` + `emulator`, Waydroid on Linux, or a spare Android device) with Google Play or the Costco APK installed.
2. Read the emulator's `ANDROID_ID` (no proxy needed):
   ```bash
   adb shell settings get secure android_id
   ```
   *(Note: Android 8+ scopes `ANDROID_ID` per app signing key, so verify against a live QR from the Costco app running inside the emulator. If the app-scoped `ANDROID_ID` differs from `settings get secure android_id`, inspect the Costco app's SharedPreferences/network request inside the rooted emulator or logcat to grab the exact value sent to Costco.)*
3. Have the user sign into their Costco account inside the emulator (or log in with their approval) and tap **Card -> Activate / Transfer Digital Membership Card**.
4. Read the live 30-digit QR code displayed in the emulator and verify:
   ```bash
   npm run verify-qr -- <LIVE_30_DIGIT_QR> --device-id "<CAPTURED_DEVICE_ID>"
   ```
5. Confirm **`MATCHED!`**, then shut down the emulator.
6. Remind the user: their physical plastic card and Apple Wallet pass will both work normally; just do not tap "Transfer to this device" inside the official Costco app on their iPhone.

---

## Step 2: Create Apple Developer Pass Type ID & Signing Certificates

1. Generate a private key and Certificate Signing Request (CSR) locally using OpenSSL (works on macOS, Linux, and Windows without needing Keychain Access):
   ```bash
   mkdir -p certs
   openssl genrsa -out certs/pass-key.pem 2048
   openssl req -new -key certs/pass-key.pem -out certs/pass.csr -subj "/CN=Costco Wallet Pass"
   chmod 600 certs/pass-key.pem
   ```
2. In the **Apple Developer Portal** (`https://developer.apple.com/account/resources/identifiers/list/passTypeId`):
   - Create a new **Pass Type ID** (e.g. `pass.com.<userdomain>.costco`).
   - Click the Pass Type ID -> **Create Certificate** -> upload `certs/pass.csr` -> download `pass.cer`.
   - Note the 10-character **Team ID** from Membership Details.
3. Download Apple's **WWDR G4** intermediate certificate (`https://www.apple.com/certificateauthority/AppleWWDRCAG4.cer`).
4. Convert both `.cer` files to PEM and delete the CSR:
   ```bash
   openssl x509 -inform DER -in pass.cer -out certs/pass-cert.pem
   openssl x509 -inform DER -in AppleWWDRCAG4.cer -out certs/wwdr.pem
   rm -f certs/pass.csr pass.cer AppleWWDRCAG4.cer
   ```
5. Verify the chain is valid:
   ```bash
   openssl verify -CAfile certs/wwdr.pem -untrusted certs/wwdr.pem certs/pass-cert.pem || openssl x509 -in certs/pass-cert.pem -noout -subject -issuer -dates
   ```
   *(Ensure `certs/pass-cert.pem` matches `certs/pass-key.pem` and is signed by Apple Worldwide Developer Relations Certification Authority G4.)*

---

## Step 3: Prepare `.env`, Optional Locations, and Headshot Assets

1. Copy `.env.example` to `.env` and fill in:
   - `NODE_ENV=production`
   - `WEB_SERVICE_URL=https://<your-public-https-host>` (no trailing slash)
   - `PASS_TYPE_IDENTIFIER=pass.com.<userdomain>.costco`
   - `TEAM_IDENTIFIER=<10-CHAR-TEAM-ID>`
   - `DATA_ENCRYPTION_KEY=<64-hex-char key from: openssl rand -hex 32>`
   - `TRUST_PROXY=true` (when running behind Tailscale Funnel, Caddy, Nginx, Fly, or Railway)
   - Optional `DEFAULT_LOCATIONS_JSON`: up to 10 Costco warehouse GPS coordinates so the pass auto-surfaces on the iPhone Lock Screen on arrival. The example below is Costco's corporate headquarters in Issaquah, WA; replace it with the user's own warehouse(s):
     ```env
     DEFAULT_LOCATIONS_JSON=[{"latitude":47.5477,"longitude":-122.0545,"relevantText":"Costco Wholesale nearby"}]
     ```
2. **Prepare the member headshot (if provided):**
   - **Critical:** Always apply EXIF orientation first (`ImageOps.exif_transpose` in Python Pillow) so iPhone portrait photos do not render sideways.
   - Center-crop to a clean 1:1 head-and-shoulders square. Optionally clean up lighting or replace busy backgrounds with a neutral light-gray studio backdrop while preserving the user's exact likeness.
   - Export three crisp Lanczos-resized PNGs into `./assets/`:
     - `./assets/member.png` (`90x90`)
     - `./assets/member@2x.png` (`180x180`)
     - `./assets/member@3x.png` (`270x270`)
   - `src/pass-signer.js` automatically bundles `thumbnail.png`, `thumbnail@2x.png`, and `thumbnail@3x.png` when sibling `@2x`/`@3x` files exist.
3. **Default logo vs optional custom logo:**
   - Out of the box, `src/png.js` renders a crisp three-stripe default icon/logo with `logoText: "COSTCO"` on dark navy (`rgb(17, 34, 64)`).
   - If the user wants a custom local logo override, place transparent `logo.png` (`160x48`), `logo@2x.png` (`320x96`), and `logo@3x.png` (`480x144`) in `./assets/`. The signer automatically omits `logoText` whenever a custom `logo.png` is present.

---

## Step 4: Deploy with Docker & Public HTTPS

### Option A: Tailscale Funnel (Recommended for Home PC / Mac / NAS / Pi)

Free, always-on public HTTPS with automatic TLS certificates, no open router ports, and iPhones/family members do **not** need Tailscale installed.

1. Run the test suite first to confirm everything passes:
   ```bash
   npm test
   ```
2. Build and start the container:
   ```bash
   mkdir -p data certs assets
   # On Linux hosts: sudo chown -R 1000:1000 data certs
   docker compose up -d --build
   ```
3. Expose `127.0.0.1:8787` publicly over HTTPS via Tailscale Funnel (pick an unused Funnel port such as `443`, `8443`, or `10000`):
   ```bash
   tailscale funnel --bg --https=10000 http://127.0.0.1:8787
   ```
4. Verify public HTTPS healthcheck:
   ```bash
   curl -fsS https://<machine>.<tailnet>.ts.net:10000/health
   ```
   Expected: `{"ok":true,...}`.

### Option B: Cloud Host (Railway / Fly.io / Render) or VPS + Caddy/Nginx

- Deploy the repository `Dockerfile`, mount persistent storage at `/app/data`, set `TRUST_PROXY=true`, and pass cert files via volume or `PASS_SIGNER_CERT_BASE64` / `PASS_SIGNER_KEY_BASE64` / `PASS_WWDR_CERT_BASE64`.
- Only on platforms that always overwrite a client-IP header, also set `CLIENT_IP_HEADER` (`fly-client-ip` on Fly.io, `cf-connecting-ip` behind Cloudflare). Leave it empty everywhere else (Tailscale Funnel, Caddy, Nginx), where a client could forge that header.
- If you build the image locally, keep it private: it contains any headshot PNGs present in `./assets/`.

---

## Step 5: Enroll Member, Install on iPhone, and Verify Live APNs Push

1. Run member enrollment inside the container (passing `COSTCO_DEVICE_ID` via env var to keep it out of shell history):
   ```bash
   docker compose exec -e COSTCO_DEVICE_ID="<VERIFIED_DEVICE_ID>" costco-wallet-pass \
     npm run members -- add \
     --serial costco-member-01 \
     --name "Alex Smith" \
     --member-number 111812345678 \
     --tier EXECUTIVE \
     --verify-qr "<LIVE_30_DIGIT_QR>" \
     --photo /app/assets/member.png
   ```
2. Save the printed **Shortcut Bearer Token** securely (in the user's password manager/vault) and send the user the **Single-Use Safari Install Link** (`https://<host>/install/costco-member-01#token=...`).
3. Have the user open the link in **iPhone Safari** (not an in-app browser) and tap **Add to Apple Wallet**. It automatically mirrors to a paired Apple Watch.
4. Verify clean registration and zero errors:
   ```bash
   docker compose exec costco-wallet-pass npm run members -- list
   docker compose exec costco-wallet-pass npm run members -- logs 20
   ```
   Confirm `devices=1` (or `devices=2` with Apple Watch) and `No Apple Wallet diagnostic logs received.`
5. Test a live 30-minute APNs burst:
   ```bash
   curl -fsS -X POST https://<host>/api/refresh \
     -H "Authorization: Bearer <REFRESH_TOKEN>" \
     -H "Content-Type: application/json" \
     -d '{"mode":"burst"}'
   ```
   Confirm `{"ok":true,"registeredDevices":...,"burst":{"active":true,...}}`. Within 2-5 seconds, the pass on iPhone and Apple Watch will update, and 2 seconds after the next `:00/:05/:10` clock boundary it will automatically advance `QR VALID UNTIL`.
6. **Optional recommended backup:** Mint ONE single-use backup Safari install link and store it in the user's password manager in case they ever delete the pass or get a new iPhone (rotating `--install-only` does not affect the active pass or Shortcut):
   ```bash
   docker compose exec costco-wallet-pass npm run members -- rotate --serial costco-member-01 --install-only
   ```

---

## Step 6: Set Up iPhone Shortcuts & "Arrive at Costco" Automation

Give the user their exact server URL and bearer token, along with BOTH setup options below:

### Option A: Natural-Language Shortcut Generation (Siri / Apple Intelligence in Shortcuts)

On iOS devices with Apple Intelligence in the **Shortcuts** app, the user can paste a prompt directly to generate the Shortcut and automation automatically:

> Create a shortcut named "Costco Card" that sends a POST request to `https://<YOUR_SERVER>/api/refresh` with headers `Authorization: Bearer <YOUR_REFRESH_TOKEN>` and `Content-Type: application/json`, and JSON body `{"mode":"burst"}`, then shows a notification "Costco Card Ready" with the `validUntil` field from the response. Also create a Personal Automation that runs "Costco Card" immediately when I arrive at `<YOUR LOCAL COSTCO ADDRESS>`.

**CRITICAL CALLOUT TO TELL THE USER:**
When pasting the token into the `Authorization` header, **replace `<YOUR_REFRESH_TOKEN>` with the real token AND remove the `<` and `>` angle brackets** so the value starts with `Bearer ey...` / `Bearer 9f...` (NOT `Bearer <9f...>`). Leaving `<` and `>` in causes a `401 Unauthorized` error.

### Option B: Manual 3-Action Setup (Works on Every iPhone)

1. Open **Shortcuts** -> **+** -> name it **Costco Card**:
   - Action 1: **Get Contents of URL**
     - URL: `https://<YOUR_SERVER>/api/refresh`
     - Method: `POST`
     - Header: `Authorization` = `Bearer <ACTUAL_TOKEN_WITHOUT_ANGLE_BRACKETS>`
     - Header: `Content-Type` = `application/json`
     - Request Body (JSON): key `mode` (Text) = `burst`
   - Action 2: **Get Dictionary Value** -> Key `validUntil` from `Contents of URL`
   - Action 3: **Show Notification** -> Title `Costco Card Ready`, Body `QR active until [Dictionary Value]`
2. **Hands-Free Arrival Automation:** Shortcuts -> **Automation** tab -> **+** -> **Arrive** -> pick your Costco warehouse(s) (0.25-0.5 mi radius) -> select **Run Immediately** -> select **Costco Card**.
3. **Fast 1-Tap Triggers:** Add the Shortcut to an Apple Watch face complication / Smart Stack, iPhone Lock Screen button, Control Center, Action Button, or trigger via *"Hey Siri, Costco card"*.

### Option C: Agent Builds the Shortcut on the User's Mac and Sends It (Easiest for Family Members)

If the agent can control the user's Mac (Shortcuts app), it can hand the user a ready-to-run Shortcut with nothing to edit. **Confirm with the user before sending**, because the file contains that member's refresh token.

1. In **Shortcuts** on the Mac, duplicate an existing working Costco shortcut (or create one with the Option B actions). Rename it (for example `Costco Card (Mom)`).
2. Open it, expand **Get Contents of URL**, show **Headers**, and set `Authorization` to `Bearer <MEMBER_REFRESH_TOKEN>` for **this member** (no angle brackets).
3. Click **Run** once and confirm the output shows a `validUntil` timestamp. A `401` means the token is wrong.
4. **File -> Export... -> For: Anyone** and save a `.shortcut` file. Apple signs it through iCloud so it can be imported on any iPhone. The `shortcuts sign` CLI is an alternative, but it can fail from sandboxed agent shells with `Couldn't communicate with a helper application`; the Shortcuts app export works.
5. Send the file to the member's iPhone. **AirDrop is the most reliable:** it opens straight into **Add Shortcut**. A `.shortcut` sent as an iMessage attachment often does nothing when tapped; tell the recipient to long-press it -> **Share** -> **Shortcuts** (or **Save to Files**, then open it from the Files app). On recent iOS versions, an **Arrive** automation built into the shortcut is shared along with it.
6. **Agent automation notes (macOS Shortcuts app):**
   - Clicks and keys sent while Shortcuts is in the background may not register (the window can sit off-screen). Request foreground control briefly for this step.
   - After opening the editor, confirm the window title is the **duplicate**, not the original, before changing anything. Close any editor of the original first so stray keystrokes cannot land there.
   - Set the header value programmatically and verify it by comparing against the expected string in code, so neither token is printed to logs.
   - Delete the duplicate with **Edit -> Delete** (then confirm); the Delete key may go to another window.
7. **Clean up:** delete the duplicate from the Mac's Shortcuts library (it syncs to the owner's iPhone via iCloud and would refresh the wrong pass there), and delete the exported `.shortcut` file.

---

## Step 7: Adding Family Members & Real-World Tips

### Adding a Family Member (~5 Minutes)
The server is multi-member out of the box. Everything from Steps 2-4 is already done permanently:
1. Capture the family member's `device_id` (**Path B** is easiest for parents so zero profiles/certs touch their iPhone; **Path A** if they also want the Costco app's digital card active).
2. Prepare their optional headshot (`member2.png`, `member2@2x.png`, `member2@3x.png`).
3. Run `npm run members -- add --serial costco-member-02 ...`.
4. Send them their single-use Safari install link, then give them a Shortcut with **their own** bearer token. Option C in Step 6 (agent builds and sends a signed `.shortcut`) is the easiest. If you share an existing member's Shortcut instead, the `Authorization` header must be changed, or it will refresh the other member's pass.

### Day-to-Day Tips to Share with the User
- **Instant fallback if you forget the Shortcut (or Low Power Mode delays a push):** Open the pass in Apple Wallet -> tap **`...`** -> **Pass Details** -> **pull down to refresh**. Apple Wallet fetches the current 5-minute QR immediately.
- **Gas pump NFC clash:** Costco gas pumps place the contactless payment pad right next to the QR scanner. Scanning off **Apple Watch** completely avoids Apple Pay popping up (on iPhone, hold the phone slightly back/angled from the NFC reader).
- **Swapping headshots anytime (no reinstall needed):** Drop updated `@1x`/`@2x`/`@3x` PNGs into `./assets/`, run `manage-members.js update-photo --serial <id> --photo /app/assets/<file>.png`, and trigger `/api/refresh` (`mode: "single"`).
- **Reinstalling the Costco app or upgrading iPhones (Path A only):** iOS rotates `identifierForVendor` on app reinstall/new phone, so capture the new `device_id` and run `docker compose exec -e COSTCO_DEVICE_ID="<NEW_ID>" costco-wallet-pass npm run members -- update-device --serial <id>` (the env var keeps the ID out of shell history).
