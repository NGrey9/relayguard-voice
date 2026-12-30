import test from 'node:test';
import assert from 'node:assert/strict';
import {
  escapeXml,
  computeTwilioSignature,
  verifyTwilioSignature,
  verifyWebSocketUpgrade,
  buildConversationRelayTwiml,
} from '../src/twilio-auth.mjs';

test('computeTwilioSignature matches official Twilio HMAC-SHA1 documentation vector', () => {
  // Official Twilio Request Validation specification test vector
  const authToken = '12345';
  const url = 'https://mycompany.com/myapp.php?foo=1&bar=2';
  const params = {
    CallSid: 'CA1234567890ABCDE',
    Caller: '+14158675309',
    Digits: '1234',
    From: '+14158675309',
    To: '+18005551212',
  };
  const sig = computeTwilioSignature(authToken, url, params);
  assert.equal(sig, 'RSOYDt4T1cUTdK1PDd93/VVr8B8=');
});

test('computeTwilioSignature produces identical signatures for URLSearchParams and unsorted object keys', () => {
  const token = 'test-auth-token-999';
  const url = 'https://voice.example.com/twiml';
  const fromObject = computeTwilioSignature(token, url, {
    To: '+18005550100',
    CallSid: 'CA999',
    From: '+14155550199',
  });
  const fromSearchParams = computeTwilioSignature(
    token,
    url,
    new URLSearchParams('To=%2B18005550100&From=%2B14155550199&CallSid=CA999'),
  );
  assert.equal(fromObject, fromSearchParams);
});

test('verifyTwilioSignature validates authentic signatures and safely rejects invalid/missing inputs', () => {
  const authToken = 'secret-twilio-token';
  const url = 'https://voice.example.com/twiml';
  const params = { CallSid: 'CA1001', From: '+15550001111' };
  const validSig = computeTwilioSignature(authToken, url, params);

  assert.deepEqual(
    verifyTwilioSignature({ authToken, signature: validSig, url, params }),
    { valid: true, reason: 'verified' },
  );

  assert.deepEqual(
    verifyTwilioSignature({ authToken, signature: '', url, params }),
    { valid: false, reason: 'missing_signature' },
  );

  assert.deepEqual(
    verifyTwilioSignature({ authToken, signature: 'short', url, params }),
    { valid: false, reason: 'signature_length_mismatch' },
  );

  const tampered = (validSig[0] === 'A' ? 'B' : 'A') + validSig.slice(1);
  assert.deepEqual(
    verifyTwilioSignature({ authToken, signature: tampered, url, params }),
    { valid: false, reason: 'signature_mismatch' },
  );
});

test('verifyWebSocketUpgrade enforces CSWSH Origin defense and signed canonical wss URL', () => {
  const authToken = 'ws-auth-token';
  const canonicalUrl = 'wss://voice.example.com/ws';
  const validSig = computeTwilioSignature(authToken, canonicalUrl, {});

  // 1. Legitimate Twilio server-to-server upgrade (no Origin header + valid signature)
  assert.deepEqual(
    verifyWebSocketUpgrade({
      headers: { 'x-twilio-signature': validSig },
      canonicalUrl,
      authToken,
    }),
    { allowed: true, reason: 'verified' },
  );

  // 2. Cross-Site WebSocket Hijacking (CSWSH) with malicious browser Origin rejected even if signature somehow present
  assert.deepEqual(
    verifyWebSocketUpgrade({
      headers: {
        origin: 'https://evil-attacker.example',
        'x-twilio-signature': validSig,
      },
      canonicalUrl,
      authToken,
    }),
    { allowed: false, reason: 'cswsh_origin_rejected' },
  );

  // 3. Explicitly allowlisted Origin + valid signature is permitted
  assert.deepEqual(
    verifyWebSocketUpgrade({
      headers: {
        origin: 'https://trusted-console.example',
        'x-twilio-signature': validSig,
      },
      canonicalUrl,
      authToken,
      allowedOrigins: ['https://trusted-console.example'],
    }),
    { allowed: true, reason: 'verified' },
  );

  // 4. Missing signature rejected
  assert.deepEqual(
    verifyWebSocketUpgrade({
      headers: {},
      canonicalUrl,
      authToken,
    }),
    { allowed: false, reason: 'missing_twilio_signature' },
  );
});

test('buildConversationRelayTwiml escapes XML injection payloads in greetings and parameters', () => {
  const maliciousGreeting = 'Hello" interruptible="false"><Redirect>https://evil.test</Redirect><X a="';
  const twiml = buildConversationRelayTwiml({
    wsUrl: 'wss://relay.example.com/ws?env=prod&v=1',
    welcomeGreeting: maliciousGreeting,
    customParameters: {
      callSid: 'CA123" /><Say>pwned</Say>',
    },
  });

  assert.ok(twiml.includes('url="wss://relay.example.com/ws?env=prod&amp;v=1"'));
  assert.ok(twiml.includes('&quot; interruptible=&quot;false&quot;&gt;&lt;Redirect&gt;'));
  assert.ok(!twiml.includes('<Redirect>'));
  assert.ok(!twiml.includes('<Say>pwned</Say>'));
  assert.ok(twiml.includes('<Parameter name="callSid" value="CA123&quot; /&gt;&lt;Say&gt;pwned&lt;/Say&gt;" />'));
  assert.equal(escapeXml(`<tag attr="1" & '2'>`), '&lt;tag attr=&quot;1&quot; &amp; &apos;2&apos;&gt;');
});

test('buildConversationRelayTwiml rejects non-WebSocket schemes', () => {
  assert.throws(
    () => buildConversationRelayTwiml({ wsUrl: 'https://not-a-ws.example.com/ws' }),
    /must start with wss:\/\/ or ws:\/\//,
  );
});
