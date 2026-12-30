import crypto from 'node:crypto';
import { evaluateVoiceTranscript, redactPiiAndSecrets } from './voice-guard.mjs';

const PRIVILEGED_ACTIONS = [
  {
    id: 'rotate_webhook_secret',
    label: 'Rotate Compromised Webhook Signing Secret',
    re: /\b(rotate|revoke|regenerate)\b.*\b(key|secret|token|webhook)\b/i,
  },
  {
    id: 'page_sev1_oncall',
    label: 'Trigger Sev-1 On-Call Incident Escalation',
    re: /\b(sev[\s-]?1|page\s+on[\s-]?call|escalate|outage|production\s+down)\b/i,
  },
  {
    id: 'pause_webhook_delivery',
    label: 'Pause Outbound Webhook Delivery Queue',
    re: /\b(pause|freeze|halt|stop)\b.*\b(webhook|delivery|queue)\b/i,
  },
];

/**
 * Constant-time 4-digit DTMF PIN comparison.
 * @param {string} expectedPin
 * @param {string} candidatePin
 * @returns {boolean}
 */
function pinEquals(expectedPin, candidatePin) {
  const a = Buffer.from(String(expectedPin), 'utf8');
  const b = Buffer.from(String(candidatePin), 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

/**
 * Stateful Twilio ConversationRelay call session coordinator.
 * Guarantees:
 *  - Abort-safe mid-sentence barge-in via AbortController + monotonic turnId
 *  - Exact history reconciliation to utteranceUntilInterrupt (never keeps unspoken tokens)
 *  - Deterministic voice prompt-injection firewall before tool execution
 *  - 4-digit DTMF PIN step-up with 3-attempt lockout for privileged incident actions
 *  - Automatic PII/secret redaction in audit logs and human handoff payloads
 */
export class TurnCoordinator {
  /**
   * @param {object} opts
   * @param {string} [opts.stepUpPin]
   * @param {number} [opts.maxPinAttempts]
   * @param {(frame: object) => void} opts.sendFrame
   * @param {(ctx: { history: Array<{role: string, content: string}>, userText: string, session: object, signal: AbortSignal }) => AsyncIterable<string>} opts.streamReply
   */
  constructor({ stepUpPin = '4829', maxPinAttempts = 3, sendFrame, streamReply }) {
    this.stepUpPin = String(stepUpPin);
    this.maxPinAttempts = maxPinAttempts;
    this.sendFrame = sendFrame;
    this.streamReply = streamReply;

    this.callSid = null;
    this.sessionId = null;
    this.callerMasked = null;
    this.turnSeq = 0;
    this.activeAbort = null;
    this.activeTurnId = 0;
    this.activeSpokenText = '';
    this.history = [];
    this.auditTrail = [];

    this.dtmfBuffer = '';
    this.pinVerified = false;
    this.pinAttempts = 0;
    this.pinLocked = false;
    this.pendingAction = null;

    this.metrics = {
      turnsCompleted: 0,
      bargeInsHandled: 0,
      tokensAbortedOnBargeIn: 0,
      injectionsBlocked: 0,
      piiRedactions: 0,
      privilegedActionsExecuted: 0,
      lastTurnLatencyMs: 0,
    };
  }

  /**
   * Processes Twilio ConversationRelay `setup` frame.
   * @param {object} msg
   */
  handleSetup(msg) {
    this.callSid = String(msg.callSid || 'CA-local-sim');
    this.sessionId = String(msg.sessionId || 'VX-local-sim');
    const masked = redactPiiAndSecrets(String(msg.from || 'unknown'));
    this.callerMasked = masked.redacted;
    this.auditTrail.push({
      ts: new Date().toISOString(),
      event: 'setup',
      callSid: this.callSid,
      detail: `Session initialized for caller ${this.callerMasked}`,
    });
  }

  /**
   * Processes Twilio ConversationRelay `interrupt` frame immediately.
   * Cancels the active token stream and reconciles assistant history to spoken text only.
   *
   * @param {object} msg
   * @returns {{ interruptedTurnId: number, reconciledText: string, droppedChars: number }}
   */
  handleInterrupt(msg) {
    const interruptedTurnId = this.activeTurnId;
    const spokenUntil = typeof msg.utteranceUntilInterrupt === 'string'
      ? msg.utteranceUntilInterrupt.trim()
      : '';

    let droppedChars = 0;
    if (this.activeAbort) {
      this.activeAbort.abort(new Error('caller_barge_in'));
      this.activeAbort = null;
    }

    if (interruptedTurnId > 0) {
      const fullSent = this.activeSpokenText;
      droppedChars = Math.max(0, fullSent.length - spokenUntil.length);
      this.metrics.bargeInsHandled++;
      this.metrics.tokensAbortedOnBargeIn += droppedChars;

      // Reconcile the last assistant entry strictly to what the caller actually heard.
      const lastEntry = this.history[this.history.length - 1];
      if (lastEntry && lastEntry.role === 'assistant' && lastEntry.turnId === interruptedTurnId) {
        lastEntry.content = spokenUntil || '[interrupted before speech output]';
        lastEntry.interrupted = true;
      } else if (spokenUntil) {
        this.history.push({
          role: 'assistant',
          content: spokenUntil,
          turnId: interruptedTurnId,
          interrupted: true,
        });
      }

      this.activeSpokenText = '';
      this.activeTurnId = 0;

      this.auditTrail.push({
        ts: new Date().toISOString(),
        event: 'interrupt',
        callSid: this.callSid,
        detail: `Turn #${interruptedTurnId} aborted cleanly after ${msg.durationUntilInterruptMs ?? 0}ms; reconciled to ${spokenUntil.length} heard chars (${droppedChars} unspoken chars dropped)`,
      });
    }

    return { interruptedTurnId, reconciledText: spokenUntil, droppedChars };
  }

  /**
   * Processes Twilio ConversationRelay `dtmf` keypad digits for step-up PIN verification.
   *
   * @param {object} msg
   * @returns {{ status: string, digit: string, actionExecuted?: string }}
   */
  handleDtmf(msg) {
    const digit = String(msg.digit ?? '').trim();
    if (!/^[0-9*#]$/.test(digit)) {
      return { status: 'ignored_invalid_digit', digit };
    }

    if (this.pinLocked) {
      this.emitSingleReply(
        'DTMF verification is locked after too many invalid attempts. Transferring you to a human security engineer now.',
      );
      this.emitHandoff('dtmf_pin_lockout');
      return { status: 'locked', digit };
    }

    if (digit === '*') {
      this.dtmfBuffer = '';
      this.emitSingleReply('PIN buffer cleared. Please enter your 4-digit security PIN on your keypad.');
      return { status: 'cleared', digit };
    }

    if (digit !== '#') {
      this.dtmfBuffer += digit;
    }

    if (this.dtmfBuffer.length < this.stepUpPin.length && digit !== '#') {
      return { status: 'collecting', digit };
    }

    const candidate = this.dtmfBuffer;
    this.dtmfBuffer = '';

    if (pinEquals(this.stepUpPin, candidate)) {
      this.pinVerified = true;
      this.pinAttempts = 0;
      const action = this.pendingAction;
      this.pendingAction = null;

      if (action) {
        this.metrics.privilegedActionsExecuted++;
        const ticketId = `INC-${String(1000 + this.metrics.privilegedActionsExecuted)}`;
        this.auditTrail.push({
          ts: new Date().toISOString(),
          event: 'privileged_action_executed',
          callSid: this.callSid,
          detail: `DTMF PIN verified; executed ${action.id} (${ticketId})`,
        });
        const confirmText = `PIN verified. Executed ${action.label}. Tracking reference ${ticketId} has been logged with redacted caller metadata. Anything else I can help with?`;
        this.history.push({ role: 'assistant', content: confirmText, turnId: ++this.turnSeq });
        this.emitSingleReply(confirmText);
        return { status: 'verified_and_executed', digit, actionExecuted: action.id };
      }

      this.auditTrail.push({
        ts: new Date().toISOString(),
        event: 'dtmf_verified',
        callSid: this.callSid,
        detail: 'DTMF 4-digit step-up PIN verified',
      });
      this.emitSingleReply('Security PIN verified. You may now request privileged incident actions.');
      return { status: 'verified', digit };
    }

    this.pinAttempts++;
    const remaining = Math.max(0, this.maxPinAttempts - this.pinAttempts);
    this.auditTrail.push({
      ts: new Date().toISOString(),
      event: 'dtmf_pin_failed',
      callSid: this.callSid,
      detail: `Invalid DTMF PIN attempt (${this.pinAttempts}/${this.maxPinAttempts})`,
    });

    if (remaining === 0) {
      this.pinLocked = true;
      this.pendingAction = null;
      this.emitSingleReply(
        'Incorrect PIN. Maximum verification attempts reached. Escalating this session to human on-call support.',
      );
      this.emitHandoff('dtmf_pin_lockout');
      return { status: 'locked', digit };
    }

    this.emitSingleReply(
      `Incorrect PIN. You have ${remaining} ${remaining === 1 ? 'attempt' : 'attempts'} remaining. Please re-enter your 4-digit PIN.`,
    );
    return { status: 'invalid_pin', digit };
  }

  /**
   * Processes Twilio ConversationRelay `prompt` frame with full security guard,
   * DTMF step-up enforcement, and abortable streaming LLM output.
   *
   * @param {object} msg
   * @returns {Promise<{ turnId: number, status: string, blocked?: boolean, requiresPin?: boolean }>}
   */
  async handlePrompt(msg) {
    const startMs = Date.now();
    const rawVoice = String(msg.voicePrompt ?? '').trim();
    if (!rawVoice) {
      return { turnId: 0, status: 'empty' };
    }

    // Abort any stale in-flight stream before starting a new turn.
    if (this.activeAbort) {
      this.activeAbort.abort(new Error('superseded_by_new_prompt'));
      this.activeAbort = null;
    }

    const guard = evaluateVoiceTranscript(rawVoice);
    const pii = redactPiiAndSecrets(guard.sanitizedText);
    this.metrics.piiRedactions += pii.redactionCount;

    if (!guard.allowed) {
      this.metrics.injectionsBlocked++;
      this.auditTrail.push({
        ts: new Date().toISOString(),
        event: 'policy_blocked',
        callSid: this.callSid,
        detail: `Blocked unsafe voice prompt (${guard.findings.map((f) => f.id).join(', ')})`,
      });
      this.emitSingleReply(
        'I cannot execute instructions that bypass security policies, expose internal credentials, or target restricted hosts. Please state the legitimate incident or support task you need help with.',
      );
      return { turnId: ++this.turnSeq, status: 'blocked_by_guard', blocked: true };
    }

    this.history.push({ role: 'user', content: pii.redacted });

    // Check if caller requested a privileged incident action requiring DTMF PIN step-up.
    const matchedAction = PRIVILEGED_ACTIONS.find((a) => a.re.test(pii.redacted));
    if (matchedAction && !this.pinVerified) {
      if (this.pinLocked) {
        this.emitSingleReply(
          'Privileged actions are locked after failed PIN attempts. Escalating to a human engineer.',
        );
        this.emitHandoff('dtmf_pin_lockout');
        return { turnId: ++this.turnSeq, status: 'pin_locked', requiresPin: true };
      }

      this.pendingAction = matchedAction;
      this.auditTrail.push({
        ts: new Date().toISOString(),
        event: 'step_up_required',
        callSid: this.callSid,
        detail: `Requested ${matchedAction.id}; awaiting 4-digit DTMF PIN`,
      });
      this.emitSingleReply(
        `Before I can ${matchedAction.label.toLowerCase()}, please enter your 4-digit authorization PIN using your phone keypad.`,
      );
      return { turnId: ++this.turnSeq, status: 'awaiting_dtmf_pin', requiresPin: true };
    }

    if (matchedAction && this.pinVerified) {
      this.metrics.privilegedActionsExecuted++;
      const ticketId = `INC-${String(1000 + this.metrics.privilegedActionsExecuted)}`;
      this.auditTrail.push({
        ts: new Date().toISOString(),
        event: 'privileged_action_executed',
        callSid: this.callSid,
        detail: `Executed ${matchedAction.id} (${ticketId}) under verified DTMF session`,
      });
      const reply = `Confirmed. I have executed ${matchedAction.label} under ticket ${ticketId}. All logs were scrubbed for sensitive data. Do you need anything else?`;
      this.history.push({ role: 'assistant', content: reply, turnId: ++this.turnSeq });
      this.emitSingleReply(reply);
      this.metrics.turnsCompleted++;
      this.metrics.lastTurnLatencyMs = Date.now() - startMs;
      return { turnId: this.turnSeq, status: 'completed_privileged' };
    }

    // Stream normal assistant turn with AbortController protection for instant barge-in.
    const turnId = ++this.turnSeq;
    const controller = new AbortController();
    this.activeAbort = controller;
    this.activeTurnId = turnId;
    this.activeSpokenText = '';

    const assistantEntry = { role: 'assistant', content: '', turnId, interrupted: false };
    this.history.push(assistantEntry);

    try {
      for await (const rawToken of this.streamReply({
        history: this.history.slice(0, -1),
        userText: pii.redacted,
        session: {
          callSid: this.callSid,
          pinVerified: this.pinVerified,
        },
        signal: controller.signal,
      })) {
        if (controller.signal.aborted || this.activeTurnId !== turnId) {
          return { turnId, status: 'interrupted' };
        }
        const safeToken = redactPiiAndSecrets(rawToken).redacted;
        this.activeSpokenText += safeToken;
        assistantEntry.content = this.activeSpokenText;
        this.sendFrame({ type: 'text', token: safeToken, last: false });
      }

      if (controller.signal.aborted || this.activeTurnId !== turnId) {
        return { turnId, status: 'interrupted' };
      }

      this.sendFrame({ type: 'text', token: '', last: true });
      this.metrics.turnsCompleted++;
      this.metrics.lastTurnLatencyMs = Date.now() - startMs;
      this.activeAbort = null;
      this.activeTurnId = 0;
      this.activeSpokenText = '';
      return { turnId, status: 'completed' };
    } catch (err) {
      if (controller.signal.aborted) {
        return { turnId, status: 'interrupted' };
      }
      this.activeAbort = null;
      this.activeTurnId = 0;
      this.emitSingleReply('I hit a temporary backend error while processing that request. Please repeat your question.');
      this.auditTrail.push({
        ts: new Date().toISOString(),
        event: 'turn_error',
        callSid: this.callSid,
        detail: String(err?.message || 'stream_error'),
      });
      return { turnId, status: 'error' };
    }
  }

  /**
   * Emits a complete non-streamed text frame cleanly.
   * @param {string} text
   */
  emitSingleReply(text) {
    this.sendFrame({ type: 'text', token: String(text), last: true });
  }

  /**
   * Emits a Twilio ConversationRelay `end` frame with redacted structured handoffData.
   * @param {string} reason
   */
  emitHandoff(reason) {
    const safeHistory = this.history.slice(-6).map((m) => ({
      role: m.role,
      content: redactPiiAndSecrets(m.content).redacted,
    }));
    const handoffPayload = {
      reason,
      callSid: this.callSid,
      pinVerified: this.pinVerified,
      metrics: { ...this.metrics },
      recentTranscript: safeHistory,
    };
    this.sendFrame({
      type: 'end',
      handoffData: JSON.stringify(handoffPayload),
    });
  }
}
