import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildConversationRelayTwiml,
  verifyTwilioSignature,
  verifyWebSocketUpgrade,
} from './src/twilio-auth.mjs';
import { acceptWebSocketUpgrade } from './src/ws-server.mjs';
import { TurnCoordinator } from './src/turn-coordinator.mjs';
import { streamTriageReply } from './src/llm-adapter.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, 'public');
const MAX_BODY_BYTES = 32 * 1024;

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
};

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Content-Security-Policy': "default-src 'self'; connect-src 'self' ws: wss:; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'; base-uri 'self'",
};

function readBoundedBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    let total = 0;
    let exceeded = false;
    const chunks = [];
    req.on('data', (chunk) => {
      if (exceeded) return;
      total += chunk.length;
      if (total > maxBytes) {
        exceeded = true;
        req.pause();
        reject(new Error('body_too_large'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!exceeded) {
        resolve(Buffer.concat(chunks).toString('utf8'));
      }
    });
    req.on('error', (err) => {
      if (!exceeded) reject(err);
    });
  });
}

function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    ...SECURITY_HEADERS,
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders,
  });
  res.end(body);
}

/**
 * Creates a hardened, zero-dependency Twilio ConversationRelay HTTP + WebSocket server.
 *
 * @param {object} [opts]
 * @param {string} [opts.authToken]
 * @param {string} [opts.publicOrigin]
 * @param {string} [opts.stepUpPin]
 * @param {number} [opts.tokenDelayMs]
 * @param {boolean} [opts.trustProxyProto]
 * @param {string[]} [opts.allowedWsOrigins]
 */
export function createRelayGuardServer({
  authToken = process.env.TWILIO_AUTH_TOKEN || 'demo-local-auth-token-change-me',
  publicOrigin = process.env.PUBLIC_BASE_URL || '',
  stepUpPin = process.env.STEP_UP_PIN || '4829',
  tokenDelayMs = 12,
  trustProxyProto = process.env.TRUST_PROXY === 'true',
  allowedWsOrigins = [],
} = {}) {
  const sessions = new Map();

  function getCanonicalBaseUrl(req, schemeKind) {
    if (publicOrigin) {
      const parsed = new URL(publicOrigin);
      const proto = schemeKind === 'ws'
        ? (parsed.protocol === 'https:' ? 'wss:' : 'ws:')
        : parsed.protocol;
      return `${proto}//${parsed.host}`;
    }
    const rawHost = req.headers.host || '127.0.0.1';
    const fwdProto = trustProxyProto ? String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() : '';
    const isHttps = fwdProto === 'https';
    const proto = schemeKind === 'ws' ? (isHttps ? 'wss:' : 'ws:') : (isHttps ? 'https:' : 'http:');
    return `${proto}//${rawHost}`;
  }

  const server = http.createServer(async (req, res) => {
    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');

    if (req.method === 'GET' && reqUrl.pathname === '/health') {
      sendJson(res, 200, {
        status: 'ok',
        service: 'relayguard-voice',
        activeSessions: sessions.size,
        mode: process.env.OPENAI_API_KEY && !process.env.RELAYGUARD_OFFLINE_ONLY ? 'openai-stream' : 'offline-deterministic',
      });
      return;
    }

    if (req.method === 'POST' && reqUrl.pathname === '/twiml') {
      let rawBody;
      try {
        rawBody = await readBoundedBody(req);
      } catch (err) {
        res.on('finish', () => req.destroy());
        sendJson(res, 413, { error: 'Payload Too Large', detail: err.message }, { Connection: 'close' });
        return;
      }

      const params = new URLSearchParams(rawBody);
      const canonicalUrl = `${getCanonicalBaseUrl(req, 'http')}${req.url}`;
      const sigHeader = Array.isArray(req.headers['x-twilio-signature'])
        ? req.headers['x-twilio-signature'][0]
        : req.headers['x-twilio-signature'];

      const check = verifyTwilioSignature({
        authToken,
        signature: sigHeader || '',
        url: canonicalUrl,
        params,
      });

      if (!check.valid) {
        sendJson(res, 403, { error: 'Invalid Twilio signature', reason: check.reason });
        return;
      }

      const wsUrl = `${getCanonicalBaseUrl(req, 'ws')}/ws`;
      const twiml = buildConversationRelayTwiml({
        wsUrl,
        customParameters: {
          callSid: params.get('CallSid') || 'unknown',
          guardPolicy: 'strict-v1',
        },
      });

      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'Content-Type': 'text/xml; charset=utf-8',
        'Content-Length': Buffer.byteLength(twiml),
      });
      res.end(twiml);
      return;
    }

    // Static workbench assets from ./public (confined with strict path resolution)
    if (req.method === 'GET') {
      const rawPathPart = (req.url || '/').split('?')[0];
      let decodedPath;
      try {
        decodedPath = decodeURIComponent(rawPathPart);
      } catch {
        sendJson(res, 400, { error: 'Malformed URL encoding' });
        return;
      }
      if (decodedPath.includes('..') || decodedPath.includes('\0') || decodedPath.includes('\\')) {
        sendJson(res, 403, { error: 'Forbidden path' });
        return;
      }
      const cleanRel = decodedPath === '/' ? 'index.html' : decodedPath.replace(/^\/+/, '');
      const resolved = path.resolve(PUBLIC_DIR, cleanRel);
      const relCheck = path.relative(PUBLIC_DIR, resolved);
      if (relCheck.startsWith('..') || path.isAbsolute(relCheck)) {
        sendJson(res, 403, { error: 'Forbidden path' });
        return;
      }

      try {
        const stat = fs.statSync(resolved);
        if (stat.isFile()) {
          const ext = path.extname(resolved).toLowerCase();
          const content = fs.readFileSync(resolved);
          res.writeHead(200, {
            ...SECURITY_HEADERS,
            'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
            'Content-Length': content.length,
          });
          res.end(content);
          return;
        }
      } catch {
        // Fall through to 404 below.
      }
    }

    sendJson(res, 404, { error: 'Not Found' });
  });

  server.on('upgrade', (req, socket, head) => {
    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
    if (reqUrl.pathname !== '/ws') {
      socket.write('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    const canonicalWsUrl = `${getCanonicalBaseUrl(req, 'ws')}${req.url}`;
    const check = verifyWebSocketUpgrade({
      headers: req.headers,
      canonicalUrl: canonicalWsUrl,
      authToken,
      allowedOrigins: allowedWsOrigins,
    });

    if (!check.allowed) {
      const body = JSON.stringify({ error: 'WebSocket upgrade rejected', reason: check.reason });
      socket.write(
        [
          'HTTP/1.1 403 Forbidden',
          'Content-Type: application/json; charset=utf-8',
          `Content-Length: ${Buffer.byteLength(body)}`,
          'Connection: close',
          '',
          body,
        ].join('\r\n'),
      );
      socket.destroy();
      return;
    }

    const ws = acceptWebSocketUpgrade(req, socket, head);
    if (!ws) return;

    const coordinator = new TurnCoordinator({
      stepUpPin,
      sendFrame: (frame) => ws.sendJson(frame),
      streamReply: (ctx) => streamTriageReply({ ...ctx, tokenDelayMs }),
    });

    ws.on('message', (raw) => {
      let msg;
      try {
        msg = JSON.parse(raw);
      } catch {
        ws.sendJson({ type: 'text', token: 'Malformed frame ignored.', last: true });
        return;
      }

      if (msg.type === 'setup') {
        coordinator.handleSetup(msg);
        sessions.set(coordinator.callSid, coordinator);
      } else if (msg.type === 'interrupt') {
        coordinator.handleInterrupt(msg);
      } else if (msg.type === 'dtmf') {
        coordinator.handleDtmf(msg);
      } else if (msg.type === 'prompt') {
        void coordinator.handlePrompt(msg);
      }
    });

    ws.on('close', () => {
      if (coordinator.activeAbort) {
        coordinator.activeAbort.abort(new Error('socket_closed'));
      }
      if (coordinator.callSid) {
        sessions.delete(coordinator.callSid);
      }
    });
  });

  return { server, sessions };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT || 3080);
  const host = process.env.HOST || '127.0.0.1';
  const { server } = createRelayGuardServer();
  server.listen(port, host, () => {
    console.log(`RelayGuard Voice listening on http://${host}:${port} (TwiML: POST /twiml, WS: /ws)`);
  });
}
