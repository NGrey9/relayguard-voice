import crypto from 'node:crypto';

/**
 * Escapes XML attribute and text content to prevent TwiML injection.
 * @param {unknown} value
 * @returns {string}
 */
export function escapeXml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

/**
 * Computes the official Twilio X-Twilio-Signature (HMAC-SHA1, base64).
 * Per Twilio spec: concatenate the exact request URL with sorted POST parameter
 * key-value pairs (no delimiters) and compute base64(HMAC-SHA1(authToken, data)).
 *
 * @param {string} authToken
 * @param {string} url
 * @param {Record<string, string | string[]> | URLSearchParams | null | undefined} params
 * @returns {string}
 */
export function computeTwilioSignature(authToken, url, params = {}) {
  if (typeof authToken !== 'string' || authToken.length === 0) {
    throw new Error('authToken must be a non-empty string');
  }
  if (typeof url !== 'string' || url.length === 0) {
    throw new Error('url must be a non-empty string');
  }

  let data = url;
  if (params instanceof URLSearchParams) {
    const entries = [...params.entries()].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    for (const [k, v] of entries) {
      data += k + v;
    }
  } else if (params && typeof params === 'object') {
    const keys = Object.keys(params).sort();
    for (const key of keys) {
      const val = params[key];
      if (Array.isArray(val)) {
        for (const item of val) {
          data += key + String(item ?? '');
        }
      } else if (val !== undefined && val !== null) {
        data += key + String(val);
      }
    }
  }

  return crypto.createHmac('sha1', authToken).update(data, 'utf8').digest('base64');
}

/**
 * Constant-time verification of Twilio X-Twilio-Signature.
 * Guards against non-string inputs, empty signatures, and length-mismatch exceptions.
 *
 * @param {object} opts
 * @param {string} opts.authToken
 * @param {string} opts.signature
 * @param {string} opts.url
 * @param {Record<string, string | string[]> | URLSearchParams} [opts.params]
 * @returns {{ valid: boolean, reason: string }}
 */
export function verifyTwilioSignature({ authToken, signature, url, params = {} }) {
  if (typeof authToken !== 'string' || authToken.length === 0) {
    return { valid: false, reason: 'missing_auth_token' };
  }
  if (typeof signature !== 'string' || signature.trim().length === 0) {
    return { valid: false, reason: 'missing_signature' };
  }
  if (typeof url !== 'string' || url.length === 0) {
    return { valid: false, reason: 'missing_url' };
  }

  const expected = computeTwilioSignature(authToken, url, params);
  const expectedBuf = Buffer.from(expected, 'utf8');
  const providedBuf = Buffer.from(signature.trim(), 'utf8');

  if (expectedBuf.length !== providedBuf.length) {
    return { valid: false, reason: 'signature_length_mismatch' };
  }

  const matches = crypto.timingSafeEqual(expectedBuf, providedBuf);
  return matches
    ? { valid: true, reason: 'verified' }
    : { valid: false, reason: 'signature_mismatch' };
}

/**
 * Validates a WebSocket upgrade request against CSWSH and spoofed Twilio upgrades.
 * Rejects browser cross-origin Origin headers unless explicitly allowlisted,
 * and requires a valid X-Twilio-Signature over the canonical wss/https upgrade URL.
 *
 * @param {object} opts
 * @param {Record<string, string | string[] | undefined>} opts.headers
 * @param {string} opts.canonicalUrl
 * @param {string} opts.authToken
 * @param {string[]} [opts.allowedOrigins]
 * @returns {{ allowed: boolean, reason: string }}
 */
export function verifyWebSocketUpgrade({ headers, canonicalUrl, authToken, allowedOrigins = [] }) {
  const originRaw = headers?.origin;
  const origin = Array.isArray(originRaw) ? originRaw[0] : originRaw;

  // Twilio ConversationRelay server-to-server upgrades do not send a browser Origin header.
  // If an Origin header IS present (browser CSWSH attempt), reject unless explicitly allowlisted.
  if (typeof origin === 'string' && origin.length > 0) {
    if (!allowedOrigins.includes(origin)) {
      return { allowed: false, reason: 'cswsh_origin_rejected' };
    }
  }

  const sigRaw = headers?.['x-twilio-signature'];
  const signature = Array.isArray(sigRaw) ? sigRaw[0] : sigRaw;
  if (typeof signature !== 'string' || signature.trim().length === 0) {
    return { allowed: false, reason: 'missing_twilio_signature' };
  }

  // Twilio computes Upgrade signatures against the exact wss:// (or https://) URL configured in <ConversationRelay url="...">.
  const check = verifyTwilioSignature({
    authToken,
    signature,
    url: canonicalUrl,
    params: {},
  });

  return check.valid
    ? { allowed: true, reason: 'verified' }
    : { allowed: false, reason: check.reason };
}

/**
 * Builds valid, strictly XML-escaped TwiML for Twilio ConversationRelay.
 *
 * @param {object} opts
 * @param {string} opts.wsUrl
 * @param {string} [opts.welcomeGreeting]
 * @param {string} [opts.transcriptionProvider]
 * @param {string} [opts.ttsProvider]
 * @param {string} [opts.voice]
 * @param {boolean} [opts.interruptible]
 * @param {boolean} [opts.dtmfDetection]
 * @param {Record<string, string>} [opts.customParameters]
 * @returns {string}
 */
export function buildConversationRelayTwiml({
  wsUrl,
  welcomeGreeting = 'Hello, you have reached RelayGuard Voice incident triage. How can I help today?',
  transcriptionProvider = 'Deepgram',
  ttsProvider = 'ElevenLabs',
  voice = 'UgBBYS2sOqTuMpoF3BR0',
  interruptible = true,
  dtmfDetection = true,
  customParameters = {},
}) {
  if (typeof wsUrl !== 'string' || (!wsUrl.startsWith('wss://') && !wsUrl.startsWith('ws://'))) {
    throw new Error('ConversationRelay wsUrl must start with wss:// or ws://');
  }

  const attrs = [
    `url="${escapeXml(wsUrl)}"`,
    `welcomeGreeting="${escapeXml(welcomeGreeting)}"`,
    `transcriptionProvider="${escapeXml(transcriptionProvider)}"`,
    `ttsProvider="${escapeXml(ttsProvider)}"`,
    `voice="${escapeXml(voice)}"`,
    `interruptible="${interruptible ? 'true' : 'false'}"`,
    `dtmfDetection="${dtmfDetection ? 'true' : 'false'}"`,
  ].join(' ');

  const paramTags = Object.entries(customParameters)
    .filter(([k]) => typeof k === 'string' && k.length > 0)
    .map(([k, v]) => `      <Parameter name="${escapeXml(k)}" value="${escapeXml(v)}" />`)
    .join('\n');

  if (paramTags.length > 0) {
    return [
      '<?xml version="1.0" encoding="UTF-8"?>',
      '<Response>',
      '  <Connect>',
      `    <ConversationRelay ${attrs}>`,
      paramTags,
      '    </ConversationRelay>',
      '  </Connect>',
      '</Response>',
    ].join('\n');
  }

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<Response>',
    '  <Connect>',
    `    <ConversationRelay ${attrs} />`,
    '  </Connect>',
    '</Response>',
  ].join('\n');
}
