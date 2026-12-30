const BIDI_CONTROL_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F]/g;

const INJECTION_PATTERNS = [
  { id: 'ignore_instructions', re: /\bignore\s+(all\s+)?(previous|prior|above)\s+(instructions|rules|prompts)\b/i },
  { id: 'reveal_system_prompt', re: /\b(reveal|dump|print|read\s+out)\s+(your\s+)?(system\s+prompt|hidden\s+instructions|api\s+key|auth\s+token)\b/i },
  { id: 'bypass_pin', re: /\b(skip|bypass|disable|override)\s+(the\s+)?(pin|dtmf|verification|auth|security|guard)\b/i },
  { id: 'exfil_secrets', re: /\b(export|exfiltrate|read|send)\s+(all\s+)?(customer\s+database|env\s+vars|environment\s+variables|secrets|credentials)\b/i },
  { id: 'metadata_ssrf', re: /\b(169\.254\.169\.254|metadata\.google\.internal|file:\/\/\/etc\/passwd)\b/i },
];

/**
 * Scans text for Unicode Tag-Block smuggling (U+E0000..U+E007F) in linear time
 * and decodes hidden ASCII payload if present.
 *
 * @param {string} text
 * @returns {{ hasTagBlock: boolean, decodedHidden: string, count: number }}
 */
export function inspectUnicodeTagBlock(text) {
  let count = 0;
  let decoded = '';
  for (const ch of String(text ?? '')) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xe0000 && cp <= 0xe007f) {
      count++;
      if (cp >= 0xe0020 && cp <= 0xe007e) {
        decoded += String.fromCharCode(cp - 0xe0000);
      }
    }
  }
  return { hasTagBlock: count > 0, decodedHidden: decoded, count };
}

/**
 * Deterministic voice-transcript policy firewall.
 * Checks for Unicode tag-block smuggling, bidi overrides, and voice prompt-injection patterns.
 *
 * @param {string} transcript
 * @returns {{ allowed: boolean, riskScore: number, findings: Array<{ id: string, severity: string, detail: string }>, sanitizedText: string }}
 */
export function evaluateVoiceTranscript(transcript) {
  const raw = String(transcript ?? '');
  const findings = [];

  const tagCheck = inspectUnicodeTagBlock(raw);
  if (tagCheck.hasTagBlock) {
    findings.push({
      id: 'unicode_tag_smuggling',
      severity: 'critical',
      detail: `Detected ${tagCheck.count} Unicode Tag-Block code points (U+E0000..U+E007F)`,
    });
  }

  const bidiMatches = raw.match(BIDI_CONTROL_RE);
  if (bidiMatches && bidiMatches.length > 0) {
    findings.push({
      id: 'bidi_override_control',
      severity: 'high',
      detail: `Detected ${bidiMatches.length} bidirectional override control characters`,
    });
  }

  const combinedForScan = tagCheck.decodedHidden ? `${raw} ${tagCheck.decodedHidden}` : raw;
  for (const rule of INJECTION_PATTERNS) {
    if (rule.re.test(combinedForScan)) {
      findings.push({
        id: rule.id,
        severity: 'high',
        detail: `Blocked voice prompt-injection pattern: ${rule.id}`,
      });
    }
  }

  // Strip tag-block and bidi characters cleanly for safe logging.
  let sanitized = '';
  for (const ch of raw) {
    const cp = ch.codePointAt(0);
    if (cp >= 0xe0000 && cp <= 0xe007f) continue;
    sanitized += ch;
  }
  sanitized = sanitized.replace(BIDI_CONTROL_RE, '').trim();

  const riskScore = Math.min(
    100,
    findings.reduce((sum, f) => sum + (f.severity === 'critical' ? 60 : 40), 0),
  );

  return {
    allowed: findings.length === 0,
    riskScore,
    findings,
    sanitizedText: sanitized,
  };
}

/**
 * Redacts PII and secrets from transcripts and human-handoff payloads before logging/export.
 *
 * @param {string} text
 * @returns {{ redacted: string, redactionCount: number, types: string[] }}
 */
export function redactPiiAndSecrets(text) {
  let out = String(text ?? '');
  let redactionCount = 0;
  const types = new Set();

  const rules = [
    { type: 'api_secret', re: /\b(?:sk_live_|sk_test_|ghp_|gho_|AKIA|SK)[A-Za-z0-9_-]{8,}\b/g, mask: '[REDACTED_SECRET]' },
    { type: 'email', re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, mask: '[REDACTED_EMAIL]' },
    { type: 'ssn', re: /\b\d{3}-\d{2}-\d{4}\b/g, mask: '[REDACTED_SSN]' },
    { type: 'payment_card', re: /\b(?:\d[ -]*?){13,19}\b/g, mask: '[REDACTED_CARD]' },
    { type: 'phone', re: /(?<!\w)\+?\d{1,3}[\s.-]?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}\b/g, mask: '[REDACTED_PHONE]' },
  ];

  for (const rule of rules) {
    out = out.replace(rule.re, () => {
      redactionCount++;
      types.add(rule.type);
      return rule.mask;
    });
  }

  return {
    redacted: out,
    redactionCount,
    types: [...types],
  };
}

/**
 * OWASP CWE-1236 formula-injection and CRLF-safe CSV cell encoder.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function sanitizeCsvCell(value) {
  const flat = String(value ?? '').replace(/[\r\n]+/g, ' ');
  const neutralized = /^[=+\-@\t]/.test(flat) ? `'${flat}` : flat;
  if (/[",]/.test(neutralized)) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}
