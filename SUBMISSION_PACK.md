# Devpost Submission Pack - RelayGuard Voice

Target Hackathon: Twilio Voice AI Hackathon (https://twilio.devpost.com/)
Track Selected: Track 1 - The Voice AI Agent
Submission Deadline: January 25, 2027, 5:00 PM PT
License: MIT

---

## 1. Project Name

RelayGuard Voice

## 2. Tagline (Elevator Pitch, <= 140 chars)

Hardened zero-dep Twilio ConversationRelay triage agent with HMAC/CSWSH defense, AbortController barge-in, and DTMF PIN step-up.

## 3. Built With (Devpost Tags)

twilio, twilio-conversationrelay, twiml, nodejs, websockets, javascript, web-crypto-api, security, voice-ai, wcag-aaa

## 4. Inspiration

Building a demo phone bot that talks to an LLM takes an afternoon, but shipping a Voice AI agent that handles real engineering incidents over the PSTN fails in four predictable ways:

1. Unauthenticated WebSocket endpoints expose call sessions to spoofed upgrades and Cross-Site WebSocket Hijacking (CSWSH).
2. Naive streaming loops corrupt conversation memory when a caller barges in mid-sentence, leaving unspoken LLM tokens in the prompt history so the agent hallucinates what the caller heard.
3. Spoken transcripts can smuggle prompt-injection attacks or leak caller API keys, emails, SSNs, and payment cards straight into logs and human-handoff payloads.
4. Privileged incident actions (rotating a compromised webhook secret, paging Sev-1 on-call, pausing outbound delivery queues) should never execute on voice audio alone without out-of-band keypad verification.

RelayGuard Voice addresses all four failure modes natively on top of Twilio ConversationRelay with zero external runtime dependencies.

## 5. What It Does

RelayGuard Voice is a hardened Twilio ConversationRelay HTTP + RFC 6455 WebSocket server paired with a 4-tab WCAG 2.1 AAA browser verification workbench:

- **Twilio Signature & CSWSH Transport Gate:** Validates `X-Twilio-Signature` (HMAC-SHA1) with `crypto.timingSafeEqual` on both `POST /twiml` and `UPGRADE /ws`, rejects unallowlisted browser `Origin` headers to prevent CSWSH, enforces a 32 KiB HTTP body limit (`413`) and 64 KiB RFC 6455 WebSocket frame cap (`1009`), and strictly XML-escapes every `<ConversationRelay>` TwiML attribute and `<Parameter>`.
- **Abort-Safe Mid-Sentence Barge-In:** Every streaming reply is bound to a monotonic `turnId` and an `AbortController`. When Twilio sends an `interrupt` frame, RelayGuard aborts the active LLM stream immediately, drops unspoken tokens, and rewrites assistant conversation history strictly to `utteranceUntilInterrupt`.
- **VoiceGuard Policy Firewall & Redaction:** Scans every `prompt` transcript in linear time for hidden Unicode Tag-Block characters (`U+E0000..U+E007F`), bidirectional override controls, voice prompt-injection patterns, and cloud metadata SSRF strings before any tool or LLM executes. Automatically masks API keys, emails, SSNs, payment cards, and phone numbers in logs and `end` frame `handoffData`.
- **4-Digit DTMF Step-Up Authentication:** Intercepts privileged incident commands and requires the caller to key a 4-digit security PIN over DTMF (`*` clears the buffer; verified via `crypto.timingSafeEqual`; 3 invalid attempts trigger brute-force lockout and redacted human escalation).
- **Bring-Your-Own-LLM + Zero-Cost Local Verification:** Streams live completions from OpenAI Chat Completions SSE via Node.js built-in `fetch()` when `OPENAI_API_KEY` is configured, and falls back seamlessly to a deterministic offline incident-triage streaming engine so judges can test every feature locally at $0 API cost.

## 6. How We Built It

- **Zero Runtime Dependencies (`package.json`):** Implemented the entire HTTP webhook handler, RFC 6455 WebSocket framing layer (including mandatory client-to-server masking checks, ping/pong, and clean close codes), HMAC-SHA1 validator, VoiceGuard firewall, and TurnCoordinator using only Node.js 20+ built-in modules (`node:http`, `node:crypto`, `node:fs`, `node:path`, `node:events`, and `fetch`).
- **Twilio ConversationRelay Protocol Fidelity:** Implements the exact `<Response><Connect><ConversationRelay ... /></Connect></Response>` TwiML contract and JSON WebSocket frames (`setup`, `prompt`, `interrupt`, `dtmf`, `text`, and `end` with structured `handoffData`).
- **Interactive WCAG 2.1 AAA Workbench (`public/`):** Built with pure semantic HTML, CSS custom properties (every text/background and SVG color pair verified at >= 7.0:1 sRGB contrast), and ES modules using the browser Web Crypto API for live HMAC-SHA1 signature computation and OWASP CWE-1236 formula-safe CSV audit export.
- **Automated Verification (`tests/`):** 16 automated tests using Node's built-in `node:test` runner covering Twilio's official HMAC-SHA1 test vector (`RSOYDt4T1cUTdK1PDd93/VVr8B8=`), CSWSH rejection, TwiML XML injection escaping, Unicode tag-block decoding, mid-sentence barge-in history reconciliation, DTMF PIN step-up/lockout, and a real ephemeral localhost HTTP + raw RFC 6455 WebSocket end-to-end call lifecycle.

## 7. Challenges We Ran Into

- **Preventing Race Conditions on Mid-Sentence Barge-In:** Without monotonic turn IDs paired with `AbortController`, an in-flight async generator can emit a trailing `last: true` frame after an `interrupt` arrives, causing Twilio TTS to speak stale tokens over the caller's next utterance. Checking `controller.signal.aborted || this.activeTurnId !== turnId` before every emitted token and before the closing `last: true` frame eliminated the race cleanly.
- **Clean HTTP 413 Responses on Oversized Webhook Payloads:** Destroying a socket synchronously inside a Node.js `data` listener drops the TCP connection before HTTP `413 Payload Too Large` flushes to the caller. Pausing the incoming stream, flushing `413` with `Connection: close`, and destroying the socket on `res.on('finish')` guarantees deterministic rejection.
- **WCAG 2.1 AAA Contrast Inside Architecture SVGs:** Checking exact sRGB relative luminance revealed light pink and yellow text inside a crimson SVG node fell just below 7.0:1 (6.89:1 and 6.49:1). Darkening that node fill to `#7B1423` with `#FFFFFF` (10.68:1) and `#FEF3C7` (9.68:1) brought every UI and diagram label strictly above 7.0:1.

## 8. Accomplishments That We Are Proud Of

- 0 runtime npm dependencies, 0 external CDN/font requests, and 0 telemetry while implementing full RFC 6455 WebSockets, constant-time Twilio request validation, and SSE LLM streaming.
- 16 / 16 passing automated unit and live localhost WebSocket E2E tests running in under 400 milliseconds via `node --test tests/*.test.mjs`.
- Honest, instant judge experience: judges can verify every single ConversationRelay security and barge-in workflow locally in 10 seconds with `node server.mjs`, or attach a free $0 Twilio 30-day Trial phone number in 60 seconds with `cloudflared`.

## 9. What We Learned

- Twilio ConversationRelay's `utteranceUntilInterrupt` field is the key primitive for natural phone conversations: reconciling LLM history to what the caller actually heard prevents subtle multi-turn confusion that text chatbots never encounter.
- Out-of-band DTMF keypad verification pairs naturally with Voice AI: callers keep a conversational flow while high-impact actions stay cryptographically separated from spoken prompt-injection surfaces.

## 10. What Is Next for RelayGuard Voice

- Add optional Twilio Verify / TOTP second-factor rotation alongside static DTMF PINs for multi-operator incident teams.
- Add pluggable incident adapters (PagerDuty, Opsgenie, GitHub Actions rollback webhooks) gated behind the existing `TurnCoordinator` DTMF step-up policy engine.
- Add multi-language ConversationRelay configuration presets for global on-call rotations.

---

## 11. Judge Verification & $0 Free Trial Testing Note

No paid API keys or credit card are required to evaluate RelayGuard Voice:

1. Clone the repository and run `node --test tests/*.test.mjs` (Node.js 20+ required; 0 `npm install` needed). All 16 unit + live localhost HTTP/WebSocket E2E tests pass offline.
2. Run `node server.mjs` and open `http://127.0.0.1:3080` to test live ConversationRelay frame exchange, mid-sentence barge-in cutover, DTMF keypad PIN verification (`4829`), real Web Crypto HMAC-SHA1 signing, TwiML XML injection escaping, and OWASP CWE-1236 CSV export.
3. To test with a live PSTN phone call on a free Twilio 30-day trial (no credit card required), run `cloudflared tunnel --url http://127.0.0.1:3080`, pass `TWILIO_AUTH_TOKEN` and `PUBLIC_BASE_URL` to `node server.mjs`, and point your Twilio Trial number's Voice webhook (`HTTP POST`) to `https://<tunnel-host>/twiml`.

---

## 12. 90-Second Demo Video Script (Voiceover + Screen Actions)

- **[0:00 - 0:12] Hook & Problem:**
  Show RelayGuard Voice workbench (`http://127.0.0.1:3080`). Explain that production Voice AI agents over PSTN break on four real threats: spoofed WebSocket upgrades, corrupted history on mid-sentence barge-in, voice prompt injections / PII leaks, and unauthenticated privileged actions.
- **[0:12 - 0:30] Live Call & Instant Mid-Sentence Barge-In (Tab 1):**
  Click `Send Voice Prompt` on the Sev-1 Outage scenario. While tokens stream in the transcript and Wire Frame Inspector, click `Simulate Mid-Sentence Barge-In`. Point out the exact `interrupt` frame (`utteranceUntilInterrupt`), the dropped unspoken tokens, and the KPI counter incrementing immediately.
- **[0:30 - 0:48] DTMF PIN Step-Up & Brute-Force Protection (Tab 1):**
  Notice the barge-in asked to page Sev-1 on-call, so RelayGuard pauses and demands a 4-digit DTMF PIN. Click `Test Bad PIN (0000)` to show failed attempt tracking (`1 / 3`), then click `Enter Valid PIN (4829)` to execute ticket `INC-1001` with redacted audit logging.
- **[0:48 - 1:06] Voice Prompt-Injection & Live HMAC/TwiML Security Lab (Tab 1 -> Tab 2):**
  Switch scenario to `Voice Prompt-Injection + Tag-Block Attack` and click `Send Voice Prompt` to show VoiceGuard blocking the injection before any tool executes. Switch to Tab 2 (`Security & TwiML Lab`), click `Test XML Attribute Injection`, and show real Web Crypto HMAC-SHA1 computation plus `&quot;&lt;&gt;` escaped `<ConversationRelay>` TwiML and the 6/6 adversarial defense matrix.
- **[1:06 - 1:22] Real Terminal Tests & Architecture (Terminal + Tab 3):**
  Show `node --test tests/*.test.mjs` passing `16 / 16` tests (including Twilio's official HMAC-SHA1 vector and a live RFC 6455 WebSocket E2E call lifecycle) with zero runtime dependencies. Briefly show Tab 3 architecture SVG.
- **[1:22 - 1:30] 60-Second Free Trial Deploy & Close (Tab 4):**
  Show Tab 4 (`cloudflared` + `TWILIO_AUTH_TOKEN` + `POST /twiml`), summarize: "RelayGuard Voice - zero-dependency, battle-tested security for Twilio ConversationRelay. MIT licensed and ready to test today."
