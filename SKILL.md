---
name: costco-wallet-pass
description: Deploy and manage the self-hosted Costco Apple Wallet Pass server (Apple PassKit signing, APNs 5-minute rotating QR bursts, Tailscale Funnel HTTPS, device_id capture, headshot thumbnails, and iPhone Shortcuts/Arrive automation).
---

# Costco Apple Wallet Pass Setup Skill

Follow the complete end-to-end autonomous deployment guide in `AGENT_SETUP.md` in this repository.

## Quick Execution Order
1. Ask the user the single compact intake block in `AGENT_SETUP.md` Step 0 (hosting target, Apple Developer access, membership number/tier, Path A vs Path B for `device_id`, and optional headshot photo).
2. Capture and verify `device_id` against a live Costco QR code before touching certificates: run `mitmdump -s scripts/capture-device-id.py`, have the user use the Costco app for about a minute, then `npm run verify-qr -- <QR> --candidates device-id-candidates.txt --time <QR_TIME>`. For a family member on an existing server, ask the Step 0 item 6 checklist in one message.
3. Generate the CSR, guide/create the Apple Pass Type ID certificate (`pass.cer` + WWDR G4), and convert to PEM in `./certs/`.
4. Deploy with Docker + HTTPS (Tailscale Funnel recommended for zero-cost self-hosting) and verify `/health`.
5. Prepare `@1x`/`@2x`/`@3x` headshot PNGs (auto-orient EXIF first), enroll the member (`manage-members.js add`), and send the single-use `#token=...` Safari install link.
6. Verify device registration (`devices >= 1`), zero Apple Wallet diagnostic logs (`manage-members.js logs`), and a live `200 OK` APNs burst push.
7. Give the user the natural-language iOS Shortcuts prompt (and manual fallback) with their exact URL, reminding them to replace `<YOUR_REFRESH_TOKEN>` and remove the `<` and `>` angle brackets, plus optional Arrive-at-Costco automation and 1 single-use backup install link for their password manager. If you can control the user's Mac, prefer building the Shortcut yourself and sending a signed `.shortcut` file (`AGENT_SETUP.md` Step 6, Option C), after confirming with the user.
