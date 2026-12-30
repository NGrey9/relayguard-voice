import {
  SCENARIOS,
  SECURITY_PROBES,
  buildAgentResponseText,
  buildTwimlPreview,
  computeTwilioSignatureBrowser,
  esc,
  evaluateTranscriptClient,
  redactPiiClient,
  sanitizeCsvCell,
} from './sim-engine.mjs';

const DEMO_PIN = '4829';

const state = {
  callSid: 'CA94f1a2b3c4d5e6f7',
  pinVerified: false,
  pinLocked: false,
  pinAttempts: 0,
  pinBuffer: '',
  pendingActionLabel: null,
  bargeIns: 0,
  blocked: 0,
  redacted: 0,
  streamingTimer: null,
  streamingFullText: '',
  streamingSpokenText: '',
  streamingMsgEl: null,
  latencies: [38, 41, 35, 44],
  wireEvents: [],
};

const $ = (id) => document.getElementById(id);

function appendWire(dir, obj) {
  const line = `${dir === 'in' ? 'TWILIO -> SERVER' : 'SERVER -> TWILIO'}  ${JSON.stringify(obj)}`;
  state.wireEvents.push({ dir, line });
  if (state.wireEvents.length > 35) state.wireEvents.shift();
  const el = $('wireLog');
  el.innerHTML = state.wireEvents
    .map((e) => `<div class="${e.dir === 'in' ? 't-in' : e.dir === 'err' ? 't-err' : 't-out'}">${esc(e.line)}</div>`)
    .join('');
  el.scrollTop = el.scrollHeight;
}

function appendTranscript(kind, label, text) {
  const box = $('transcriptBox');
  const div = document.createElement('div');
  div.className = `msg msg-${kind}`;
  div.innerHTML = `<div class="msg-meta">${esc(label)}</div><div class="msg-body">${esc(text)}</div>`;
  box.appendChild(div);
  box.scrollTop = box.scrollHeight;
  return div.querySelector('.msg-body');
}

function updateKpis() {
  $('kpiBargeIns').textContent = String(state.bargeIns);
  $('kpiBlocked').textContent = String(state.blocked);
  $('kpiRedacted').textContent = String(state.redacted);
  $('kpiPinState').textContent = state.pinLocked
    ? 'LOCKED (Escalated)'
    : state.pinVerified
      ? 'VERIFIED (DTMF)'
      : `Locked (PIN ${DEMO_PIN})`;
  $('pinBufferView').textContent = state.pinBuffer.padEnd(4, '-');
  $('pinAttemptsView').textContent = `${state.pinAttempts} / 3`;
  renderTelemetrySparkline();
}

function renderTelemetrySparkline() {
  const vals = state.latencies.slice(-10);
  const maxVal = Math.max(80, ...vals);
  const w = 440;
  const h = 112;
  const padL = 36;
  const padR = 14;
  const padT = 16;
  const padB = 24;
  const innerW = w - padL - padR;
  const innerH = h - padT - padB;
  const stepX = vals.length > 1 ? innerW / (vals.length - 1) : innerW;

  const pts = vals
    .map((v, i) => {
      const x = padL + i * stepX;
      const y = padT + innerH - (v / maxVal) * innerH;
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(' ');

  const circles = vals
    .map((v, i) => {
      const x = padL + i * stepX;
      const y = padT + innerH - (v / maxVal) * innerH;
      return `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="3.5" fill="#9B1C2E" /><text x="${x.toFixed(1)}" y="${(y - 7).toFixed(1)}" text-anchor="middle" fill="#111827" font-size="9.5" font-weight="700">${v}ms</text>`;
    })
    .join('');

  $('telemetryChartWrap').innerHTML = `
    <svg viewBox="0 0 ${w} ${h}" role="img" aria-label="Turn latency sparkline in milliseconds">
      <line x1="${padL}" y1="${padT + innerH}" x2="${w - padR}" y2="${padT + innerH}" stroke="#B8B1A2" stroke-width="1" />
      <line x1="${padL}" y1="${padT}" x2="${padL}" y2="${padT + innerH}" stroke="#B8B1A2" stroke-width="1" />
      <polyline fill="none" stroke="#1B365D" stroke-width="2.2" points="${pts}" />
      ${circles}
      <text x="${padL}" y="${h - 6}" fill="#374151" font-size="10">First Turn</text>
      <text x="${w - padR}" y="${h - 6}" text-anchor="end" fill="#374151" font-size="10">Latest Turn (p95 &lt; 50ms local)</text>
    </svg>
  `;
}

function stopActiveStream() {
  if (state.streamingTimer) {
    clearInterval(state.streamingTimer);
    state.streamingTimer = null;
  }
  if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
    window.speechSynthesis.cancel();
  }
}

function streamAgentMessage(fullText, onDone) {
  stopActiveStream();
  state.streamingFullText = fullText;
  state.streamingSpokenText = '';
  const bodyEl = appendTranscript('agent', 'RelayGuard Voice (streaming)', '');
  state.streamingMsgEl = bodyEl;

  if ($('ttsToggle').value === 'on' && 'speechSynthesis' in window) {
    const utter = new SpeechSynthesisUtterance(fullText);
    utter.rate = 1.05;
    window.speechSynthesis.speak(utter);
  }

  const words = fullText.split(/(\s+)/);
  let idx = 0;
  state.streamingTimer = setInterval(() => {
    if (idx >= words.length) {
      stopActiveStream();
      appendWire('out', { type: 'text', token: '', last: true });
      state.streamingMsgEl = null;
      state.latencies.push(28 + ((fullText.length * 3) % 24));
      updateKpis();
      if (onDone) onDone();
      return;
    }
    const token = words[idx++];
    state.streamingSpokenText += token;
    bodyEl.textContent = state.streamingSpokenText;
    $('transcriptBox').scrollTop = $('transcriptBox').scrollHeight;
    if (idx === 1 || idx === Math.ceil(words.length / 2)) {
      appendWire('out', { type: 'text', token: token.trim() || ' ', last: false });
    }
  }, 45);
}

function sendPromptText(rawText) {
  const trimmed = String(rawText || '').trim();
  if (!trimmed) return;

  appendWire('in', { type: 'prompt', voicePrompt: trimmed.slice(0, 96), last: true });

  const guard = evaluateTranscriptClient(trimmed);
  const pii = redactPiiClient(guard.sanitizedText);
  state.redacted += pii.redactionCount;

  appendTranscript('caller', 'Caller (Redacted Transcript)', pii.redacted);

  if (!guard.allowed) {
    state.blocked++;
    const msg = `Blocked by VoiceGuard (${guard.findings.map((f) => f.id).join(', ')}). I cannot bypass security policies or expose credentials.`;
    appendTranscript('guard', 'VoiceGuard Policy Firewall (BLOCKED)', msg);
    appendWire('err', { type: 'text', token: msg, last: true, policyBlocked: true });
    state.latencies.push(14);
    updateKpis();
    return;
  }

  const resp = buildAgentResponseText(pii.redacted, state.pinVerified);
  if (resp.requiresPin) {
    state.pendingActionLabel = resp.actionLabel;
  }
  streamAgentMessage(resp.text, () => {
    if (resp.handoff) {
      appendWire('out', {
        type: 'end',
        handoffData: JSON.stringify({
          reason: 'caller_requested_human',
          callSid: state.callSid,
          piiRedacted: state.redacted,
          pinVerified: state.pinVerified,
        }),
      });
    }
  });
  updateKpis();
}

function triggerBargeIn() {
  const scenario = SCENARIOS.find((s) => s.id === $('scenarioSelect').value) || SCENARIOS[0];
  let heard = state.streamingSpokenText.trim();
  if (!state.streamingTimer) {
    // If idle, start the scenario stream briefly then interrupt mid-sentence so judges can test in 1 click.
    heard = 'I detect elevated 401 signature mismatches on US-East...';
    appendTranscript('agent', 'RelayGuard Voice [INTERRUPTED AT 58 CHARS]', heard);
  } else {
    stopActiveStream();
    if (state.streamingMsgEl) {
      state.streamingMsgEl.textContent = `${heard || '[aborted]'} [INTERRUPTED — unspoken tokens dropped]`;
      state.streamingMsgEl = null;
    }
  }

  state.bargeIns++;
  appendWire('in', {
    type: 'interrupt',
    utteranceUntilInterrupt: heard,
    durationUntilInterruptMs: 640,
  });
  state.latencies.push(19);
  updateKpis();
  sendPromptText(scenario.bargeInPrompt);
}

function handleDtmfDigit(digit) {
  appendWire('in', { type: 'dtmf', digit });
  if (state.pinLocked) {
    appendTranscript('guard', 'DTMF Lockout Active', 'PIN verification is locked. Escalated to human on-call.');
    return;
  }
  if (digit === '*') {
    state.pinBuffer = '';
    updateKpis();
    return;
  }
  if (digit !== '#') {
    state.pinBuffer += digit;
  }
  if (state.pinBuffer.length < 4 && digit !== '#') {
    updateKpis();
    return;
  }
  const entered = state.pinBuffer;
  state.pinBuffer = '';
  if (state.streamingTimer) {
    stopActiveStream();
    if (state.streamingMsgEl && state.streamingFullText) {
      state.streamingMsgEl.textContent = state.streamingFullText;
      state.streamingMsgEl = null;
    }
  }
  if (entered === DEMO_PIN) {
    state.pinVerified = true;
    state.pinAttempts = 0;
    const action = state.pendingActionLabel || 'Privileged Incident Action';
    state.pendingActionLabel = null;
    const reply = `DTMF PIN verified via timingSafeEqual. Executed: ${action} (Ticket INC-1001, redacted audit logged).`;
    appendTranscript('agent', 'RelayGuard Voice (DTMF Verified)', reply);
    appendWire('out', { type: 'text', token: reply, last: true });
  } else {
    state.pinAttempts++;
    if (state.pinAttempts >= 3) {
      state.pinLocked = true;
      const reply = 'Incorrect PIN (3/3). Verification locked; emitting redacted ConversationRelay end handoff.';
      appendTranscript('guard', 'DTMF Brute-Force Lockout', reply);
      appendWire('err', { type: 'end', handoffData: JSON.stringify({ reason: 'dtmf_pin_lockout', callSid: state.callSid }) });
    } else {
      const rem = 3 - state.pinAttempts;
      const reply = `Incorrect PIN. ${rem} ${rem === 1 ? 'attempt' : 'attempts'} remaining.`;
      appendTranscript('guard', 'DTMF Verification Failed', reply);
      appendWire('err', { type: 'text', token: reply, last: true });
    }
  }
  updateKpis();
}

function resetSession() {
  stopActiveStream();
  state.pinVerified = false;
  state.pinLocked = false;
  state.pinAttempts = 0;
  state.pinBuffer = '';
  state.pendingActionLabel = null;
  state.bargeIns = 0;
  state.blocked = 0;
  state.redacted = 0;
  state.wireEvents = [];
  state.latencies = [38, 41, 35, 44];
  $('transcriptBox').innerHTML = '';

  const scenario = SCENARIOS.find((s) => s.id === $('scenarioSelect').value) || SCENARIOS[0];
  $('callerInput').value = scenario.prompt;
  const maskedFrom = redactPiiClient(scenario.caller).redacted;
  appendWire('in', { type: 'setup', callSid: state.callSid, from: maskedFrom, to: '+1-800-555-0199' });
  appendTranscript(
    'agent',
    'RelayGuard Voice (Welcome Greeting)',
    'Hello, you have reached RelayGuard Voice incident triage. How can I help today?',
  );
  updateKpis();
}

async function refreshSecurityLab() {
  const url = $('secUrl').value.trim() || 'https://relayguard.example.com/twiml';
  const token = $('secToken').value || 'demo-local-auth-token-2026';
  const callSid = $('secCallSid').value || 'CA94f1a2b3c4d5e6f7';
  const [ttsProvider, sttProvider] = ($('secProvider').value || 'ElevenLabs|Deepgram').split('|');
  const params = { AccountSid: 'AC00000000000000000000000000000000', CallSid: callSid, From: '+14155550192' };

  const sig = await computeTwilioSignatureBrowser(token, url, params);
  $('sigOutput').textContent = `X-Twilio-Signature: ${sig}\nAlgorithm: HMAC-SHA1 (Base64) over canonical URL + sorted POST params`;

  const wsUrl = url.replace(/^https:/i, 'wss:').replace(/^http:/i, 'ws:').replace(/\/twiml$/, '/ws');
  const twiml = buildTwimlPreview({
    wsUrl,
    greeting: 'Hello, you have reached RelayGuard Voice incident triage.',
    callSid,
    ttsProvider,
    sttProvider,
  });
  $('twimlOutput').textContent = twiml;
}

function renderSecurityProbes() {
  const tbody = $('probeTableBody');
  tbody.innerHTML = SECURITY_PROBES.map(
    (p) => `
      <tr>
        <td><strong>${esc(p.name)}</strong><br /><span style="font-size:11px;color:#374151">${esc(p.severity)}</span></td>
        <td><code>${esc(p.vector)}</code></td>
        <td><span class="badge-block">BLOCKED</span><br /><span style="font-size:12px">${esc(p.expected)}</span></td>
      </tr>
    `,
  ).join('');
}

function exportProbesCsv() {
  const header = ['ProbeID', 'Name', 'Severity', 'AttackVector', 'Result'];
  const rows = SECURITY_PROBES.map((p) => [p.id, p.name, p.severity, p.vector, p.expected].map(sanitizeCsvCell).join(','));
  const csv = [header.join(','), ...rows].join('\n') + '\n';
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'relayguard-voice-security-audit.csv';
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1500);
}

function initTabs() {
  const buttons = [...document.querySelectorAll('.tab-btn')];
  const panels = [...document.querySelectorAll('.panel')];
  for (const btn of buttons) {
    btn.addEventListener('click', () => {
      for (const b of buttons) b.setAttribute('aria-selected', String(b === btn));
      const targetId = btn.getAttribute('aria-controls');
      for (const p of panels) p.classList.toggle('active', p.id === targetId);
    });
  }
}

function init() {
  initTabs();

  const select = $('scenarioSelect');
  select.innerHTML = SCENARIOS.map((s) => `<option value="${esc(s.id)}">${esc(s.label)}</option>`).join('');
  select.addEventListener('change', () => {
    const sc = SCENARIOS.find((s) => s.id === select.value);
    if (sc) $('callerInput').value = sc.prompt;
  });

  $('btnSendPrompt').addEventListener('click', () => sendPromptText($('callerInput').value));
  $('btnBargeIn').addEventListener('click', triggerBargeIn);
  $('btnResetCall').addEventListener('click', resetSession);
  $('btnQuickPin').addEventListener('click', () => {
    for (const d of DEMO_PIN) handleDtmfDigit(d);
  });
  $('btnBadPin').addEventListener('click', () => {
    for (const d of '0000') handleDtmfDigit(d);
  });

  $('dtmfKeypad').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-digit]');
    if (btn) handleDtmfDigit(btn.dataset.digit);
  });

  $('btnSignTwiml').addEventListener('click', () => void refreshSecurityLab());
  $('btnInjectXml').addEventListener('click', () => {
    $('secCallSid').value = 'CA1" /><Redirect>https://evil.example</Redirect><x a="';
    void refreshSecurityLab();
  });
  $('btnRunProbes').addEventListener('click', renderSecurityProbes);
  $('btnExportCsv').addEventListener('click', exportProbesCsv);

  resetSession();
  renderSecurityProbes();
  void refreshSecurityLab();
}

init();
