# RelayGuard Voice

**Hardened, Zero-Dependency Twilio ConversationRelay Voice AI Incident-Triage Agent**

Built for the **Twilio Voice AI Hackathon** (Track 1: *The Voice AI Agent*).

RelayGuard Voice is a production-hardened Node.js 20+ **Twilio ConversationRelay** server and WCAG 2.1 AAA interactive verification workbench built with **zero third-party runtime dependencies**, **zero external CDNs**, and **zero telemetry**. It solves the four hardest production reliability and security failure modes of phone-based voice AI agents:

1. **Webhook & WebSocket Hijack Prevention (`src/twilio-auth.mjs`):** Constant-time `crypto.timingSafeEqual` verification of `X-Twilio-Signature` (HMAC-SHA1) on both `POST /twiml` and `UPGRADE /ws`, strict Cross-Site WebSocket Hijacking (CSWSH) browser `Origin` rejection, and XML-escaped `<ConversationRelay>` TwiML generation against attribute/tag injection.
2. **Abort-Safe Mid-Sentence Barge-In (`src/turn-coordinator.mjs`):** Handles Twilio ConversationRelay `interrupt` frames immediately with per-turn `AbortController` cancellation, drops unspoken tokens from the wire, and reconciles conversation history strictly to `utteranceUntilInterrupt` so the LLM never hallucinates that the caller heard aborted sentences.
3. **Voice Prompt-Injection Firewall & PII Scrubbing (`src/voice-guard.mjs`):** Linear-time Unicode Tag-Block (`U+E0000..U+E007F`) decoder, bidirectional override control blocker, deterministic voice prompt-injection / IMDS SSRF filter, automatic API-secret/email/SSN/card/phone redaction before logs or human escalation (`end` frame `handoffData`), and OWASP CWE-1236 formula-safe CSV export.
4. **4-Digit DTMF PIN Step-Up & Brute-Force Lockout (`src/turn-coordinator.mjs`):** Gates privileged incident-response voice commands (rotating compromised webhook secrets, paging Sev-1 on-call, pausing outbound webhook queues) behind constant-time 4-digit keypad DTMF verification (`*` clears buffer; 3 invalid attempts lock the session and emit a redacted human handoff).

---

## Quick Start (Zero `npm install` Required)

Requires only **Node.js 20+** (verified on Node.js 24).

```bash
# 1. Run full unit + real ephemeral localhost HTTP & RFC 6455 WebSocket E2E test suite
node --test tests/*.test.mjs

# 2. Launch RelayGuard Voice server + interactive workbench
node server.mjs
```

Open `http://127.0.0.1:3080` in any browser to interact with:
- **Tab 1 — Live Call & Barge-In Simulator:** Replay exact Twilio ConversationRelay wire frames (`setup`, `prompt`, `interrupt`, `dtmf`, `text`, `end`), trigger mid-sentence barge-in cutovers, test the 4-digit DTMF keypad (demo PIN `4829`), and inspect live latency telemetry.
- **Tab 2 — Security & TwiML Lab:** Compute real Web Crypto API HMAC-SHA1 `X-Twilio-Signature` values, fire live TwiML XML attribute injection tests, review all 6 adversarial defense probes, and export an OWASP CWE-1236 safe audit CSV.
- **Tab 3 — Wire Protocol & Architecture:** Full end-to-end SVG pipeline diagram and ConversationRelay JSON contract table.
- **Tab 4 — 60s Free Trial Deploy:** Copy-paste instructions to connect a real `$0` Twilio Free Trial phone number.

---

## Connect a Real `$0` Twilio Free Trial Phone Number (60 Seconds)

Twilio offers a 30-day free trial with voice call minutes and a free US phone number (no credit card required).

1. Start the server with your Twilio Auth Token and public tunnel URL:
   ```bash
   TWILIO_AUTH_TOKEN="your-twilio-auth-token" \
   STEP_UP_PIN="4829" \
   PUBLIC_BASE_URL="https://your-tunnel.trycloudflare.com" \
   node server.mjs
   ```
   *(Optional: set `OPENAI_API_KEY="sk-..."` and `OPENAI_MODEL="gpt-4o-mini"` to stream live OpenAI completions via built-in `fetch()`; when unset, RelayGuard runs its deterministic offline incident-triage engine at `$0` API cost.)*

2. Expose local port `3080` over HTTPS/WSS:
   ```bash
   cloudflared tunnel --url http://127.0.0.1:3080
   ```

3. In **Twilio Console -> Phone Numbers -> Manage -> Active Numbers**, select your Trial number and set:
   - **A call comes in:** `Webhook` -> `HTTP POST` -> `https://<your-tunnel-domain>/twiml`

4. Call your Twilio number from a verified phone:
   - Ask: *"Why are US-East webhooks returning 401?"*
   - Speak over the agent mid-sentence to experience instant `interrupt` cutover.
   - Say *"Rotate webhook secret"* and enter `4829` on your phone keypad to verify DTMF step-up authentication.

---

## Project Layout

```text
relayguard-voice/
|-- server.mjs                    # Hardened HTTP + RFC 6455 WS server (POST /twiml, UPGRADE /ws, GET /health)
|-- src/
|   |-- twilio-auth.mjs           # Constant-time HMAC-SHA1 signature, CSWSH Origin defense, XML-escaped TwiML
|   |-- voice-guard.mjs           # Unicode tag-block decoder, voice injection firewall, PII redactor, safe CSV
|   |-- turn-coordinator.mjs      # ConversationRelay state machine: AbortController barge-in & DTMF PIN step-up
|   |-- ws-server.mjs             # Zero-dep RFC 6455 WebSocket server (64 KiB cap, strict client masking)
|   `-- llm-adapter.mjs           # Bring-Your-Own-LLM SSE streamer (OpenAI fetch) + offline triage engine
|-- public/
|   |-- index.html                # 4-tab WCAG 2.1 AAA interactive workbench
|   |-- styles.css                # Architectural warm-paper palette (>= 7.0:1 contrast across all pairs)
|   |-- app.mjs                   # Interactive call, barge-in, DTMF, HMAC, and CSV controller
|   `-- sim-engine.mjs            # Browser-safe ES module engine + Web Crypto API HMAC-SHA1
|-- tests/
|   |-- twilio-auth.test.mjs      # Official Twilio HMAC-SHA1 vector, CSWSH, and TwiML escaping tests
|   |-- voice-guard.test.mjs      # Tag-block smuggling, bidi, SSRF, PII redaction, and CWE-1236 CSV tests
|   |-- turn-coordinator.test.mjs # Mid-sentence barge-in reconciliation, DTMF step-up, and lockout tests
|   `-- e2e-websocket.test.mjs    # Live localhost HTTP + raw RFC 6455 WebSocket E2E lifecycle tests
|-- SUBMISSION_PACK.md            # Devpost Track 1 submission fields & 90-second demo script
|-- package.json                  # Zero runtime dependencies (Node.js >= 20.0.0, MIT)
`-- LICENSE                       # MIT License
```

---

## Security & Verification Summary

- **Runtime Dependencies:** `0` (`node:http`, `node:crypto`, `node:fs`, `node:path`, `node:events`, built-in `fetch`)
- **Automated Tests:** `16 / 16` passing via `node --test tests/*.test.mjs` (unit + live localhost HTTP/WebSocket E2E)
- **Accessibility:** WCAG 2.1 AAA (`>= 7.0:1` sRGB contrast across all UI and SVG text pairs), keyboard focus rings, responsive desktop + mobile layout (`0px` overflow)
- **License:** MIT (`LICENSE`)
