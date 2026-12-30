import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import http from 'node:http';
import crypto from 'node:crypto';
import { createRelayGuardServer } from '../server.mjs';
import { computeTwilioSignature } from '../src/twilio-auth.mjs';
import { computeWebSocketAccept, encodeClientFrame } from '../src/ws-server.mjs';

function httpRequest({ port, method, path, headers = {}, body = '' }) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        method,
        path,
        headers: {
          Host: `127.0.0.1:${port}`,
          ...headers,
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({
            status: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

function rawWsUpgrade({ port, path = '/ws', extraHeaders = {} }) {
  return new Promise((resolve, reject) => {
    const key = crypto.randomBytes(16).toString('base64');
    const socket = net.connect(port, '127.0.0.1', () => {
      const headerLines = [
        `GET ${path} HTTP/1.1`,
        `Host: 127.0.0.1:${port}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${key}`,
        'Sec-WebSocket-Version: 13',
        ...Object.entries(extraHeaders).map(([k, v]) => `${k}: ${v}`),
        '',
        '',
      ];
      socket.write(headerLines.join('\r\n'));
    });

    let headerBuf = Buffer.alloc(0);
    const onData = (chunk) => {
      headerBuf = Buffer.concat([headerBuf, chunk]);
      const sep = headerBuf.indexOf('\r\n\r\n');
      if (sep === -1) return;
      socket.off('data', onData);
      const rawHead = headerBuf.subarray(0, sep).toString('utf8');
      const rest = headerBuf.subarray(sep + 4);
      const statusLine = rawHead.split('\r\n')[0];
      resolve({ statusLine, rawHead, socket, rest, key });
    };
    socket.on('data', onData);
    socket.on('error', reject);
  });
}

function decodeServerFrames(buf) {
  const messages = [];
  let offset = 0;
  while (offset + 2 <= buf.length) {
    const opcode = buf[offset] & 0x0f;
    let len = buf[offset + 1] & 0x7f;
    let hdr = 2;
    if (len === 126) {
      if (offset + 4 > buf.length) break;
      len = buf.readUInt16BE(offset + 2);
      hdr = 4;
    } else if (len === 127) {
      if (offset + 10 > buf.length) break;
      len = Number(buf.readBigUInt64BE(offset + 2));
      hdr = 10;
    }
    if (offset + hdr + len > buf.length) break;
    const payload = buf.subarray(offset + hdr, offset + hdr + len);
    messages.push({ opcode, payload });
    offset += hdr + len;
  }
  return { messages, remaining: buf.subarray(offset) };
}

test('E2E HTTP + ConversationRelay WebSocket server enforces security gates and handles full live call lifecycle', async (t) => {
  const authToken = 'e2e-test-auth-token-01';
  const { server } = createRelayGuardServer({
    authToken,
    stepUpPin: '4829',
    tokenDelayMs: 10,
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  t.after(() => new Promise((resolve) => server.close(resolve)));

  // 1. Health endpoint + security headers
  const health = await httpRequest({ port, method: 'GET', path: '/health' });
  assert.equal(health.status, 200);
  assert.equal(health.headers['x-content-type-options'], 'nosniff');
  assert.equal(health.headers['x-frame-options'], 'DENY');
  assert.equal(JSON.parse(health.body).service, 'relayguard-voice');

  // 2. Path traversal blocked with 403
  const traversal1 = await httpRequest({ port, method: 'GET', path: '/../package.json' });
  assert.equal(traversal1.status, 403);
  const traversal2 = await httpRequest({ port, method: 'GET', path: '/%2e%2e/package.json' });
  assert.equal(traversal2.status, 403);

  // 3. POST /twiml rejects unsigned request with 403
  const unsignedTwiml = await httpRequest({
    port,
    method: 'POST',
    path: '/twiml',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'CallSid=CA123',
  });
  assert.equal(unsignedTwiml.status, 403);

  // 4. POST /twiml rejects >32 KiB oversized body with 413
  const hugeBody = 'A'.repeat(40 * 1024);
  const oversized = await httpRequest({
    port,
    method: 'POST',
    path: '/twiml',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Content-Length': String(Buffer.byteLength(hugeBody)),
    },
    body: hugeBody,
  });
  assert.equal(oversized.status, 413);

  // 5. POST /twiml accepts validly signed Twilio webhook and escapes XML injection in CallSid
  const twimlUrl = `http://127.0.0.1:${port}/twiml`;
  const formBody = new URLSearchParams({
    CallSid: 'CA777" /><Redirect>https://evil.test</Redirect>',
    From: '+14155550199',
  }).toString();
  const twimlSig = computeTwilioSignature(authToken, twimlUrl, new URLSearchParams(formBody));

  const signedTwiml = await httpRequest({
    port,
    method: 'POST',
    path: '/twiml',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'X-Twilio-Signature': twimlSig,
    },
    body: formBody,
  });
  assert.equal(signedTwiml.status, 200);
  assert.ok(signedTwiml.headers['content-type'].includes('text/xml'));
  assert.ok(signedTwiml.body.includes(`<ConversationRelay url="ws://127.0.0.1:${port}/ws"`));
  assert.ok(!signedTwiml.body.includes('<Redirect>'));

  // 6. WebSocket UPGRADE rejects unsigned and CSWSH Origin requests with 403
  const wsUrl = `ws://127.0.0.1:${port}/ws`;
  const wsSig = computeTwilioSignature(authToken, wsUrl, {});

  const unsignedWs = await rawWsUpgrade({ port });
  assert.ok(unsignedWs.statusLine.includes('403 Forbidden'));
  unsignedWs.socket.destroy();

  const cswshWs = await rawWsUpgrade({
    port,
    extraHeaders: {
      Origin: 'https://evil-cswsh.example',
      'X-Twilio-Signature': wsSig,
    },
  });
  assert.ok(cswshWs.statusLine.includes('403 Forbidden'));
  assert.ok(cswshWs.rest.toString('utf8').includes('cswsh_origin_rejected'));
  cswshWs.socket.destroy();

  // 7. Signed WebSocket UPGRADE succeeds with 101 + RFC 6455 Sec-WebSocket-Accept
  const liveWs = await rawWsUpgrade({
    port,
    extraHeaders: { 'X-Twilio-Signature': wsSig },
  });
  assert.ok(liveWs.statusLine.includes('101 Switching Protocols'));
  assert.ok(liveWs.rawHead.includes(`Sec-WebSocket-Accept: ${computeWebSocketAccept(liveWs.key)}`));

  const receivedJson = [];
  let rxBuf = liveWs.rest;
  liveWs.socket.on('data', (chunk) => {
    rxBuf = Buffer.concat([rxBuf, chunk]);
    const parsed = decodeServerFrames(rxBuf);
    rxBuf = parsed.remaining;
    for (const f of parsed.messages) {
      if (f.opcode === 0x1) {
        receivedJson.push(JSON.parse(f.payload.toString('utf8')));
      }
    }
  });

  const sendWsJson = (obj) => {
    liveWs.socket.write(encodeClientFrame(0x1, Buffer.from(JSON.stringify(obj), 'utf8')));
  };

  // Send ConversationRelay setup -> prompt -> interrupt -> privileged prompt -> DTMF 4829
  sendWsJson({ type: 'setup', callSid: 'CA-E2E-1', sessionId: 'VX-E2E-1', from: '+14155550188' });
  sendWsJson({ type: 'prompt', voicePrompt: 'Check gateway status and latency', last: true });

  await new Promise((r) => setTimeout(r, 55));
  sendWsJson({ type: 'interrupt', utteranceUntilInterrupt: 'All primary', durationUntilInterruptMs: 55 });

  await new Promise((r) => setTimeout(r, 30));
  sendWsJson({ type: 'prompt', voicePrompt: 'Rotate webhook signing secret', last: true });
  await new Promise((r) => setTimeout(r, 40));

  for (const digit of ['4', '8', '2', '9']) {
    sendWsJson({ type: 'dtmf', digit });
  }
  await new Promise((r) => setTimeout(r, 50));

  // Verify live streamed tokens arrived, PIN prompt fired, and INC-1001 executed after DTMF
  assert.ok(receivedJson.some((m) => m.type === 'text' && m.token.includes('All')));
  assert.ok(receivedJson.some((m) => m.type === 'text' && m.token.includes('4-digit authorization PIN')));
  assert.ok(receivedJson.some((m) => m.type === 'text' && m.token.includes('PIN verified. Executed Rotate Compromised Webhook Signing Secret')));

  // Close cleanly with masked RFC 6455 close frame
  const closePayload = Buffer.alloc(2);
  closePayload.writeUInt16BE(1000, 0);
  liveWs.socket.write(encodeClientFrame(0x8, closePayload));
  await new Promise((r) => setTimeout(r, 30));
  liveWs.socket.destroy();
});
