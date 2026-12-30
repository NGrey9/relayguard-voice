import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';

const WS_MAGIC_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';
const DEFAULT_MAX_FRAME_BYTES = 64 * 1024;

/**
 * Computes RFC 6455 Sec-WebSocket-Accept header value.
 * @param {string} key
 * @returns {string}
 */
export function computeWebSocketAccept(key) {
  return crypto.createHash('sha1').update(String(key) + WS_MAGIC_GUID, 'utf8').digest('base64');
}

/**
 * Encodes an unmasked server-to-client RFC 6455 frame.
 * @param {number} opcode
 * @param {Buffer} payload
 * @returns {Buffer}
 */
export function encodeServerFrame(opcode, payload) {
  const len = payload.length;
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([header, payload]);
}

/**
 * Encodes a masked client-to-server RFC 6455 frame (used in self-contained E2E tests).
 * @param {number} opcode
 * @param {Buffer} payload
 * @returns {Buffer}
 */
export function encodeClientFrame(opcode, payload) {
  const len = payload.length;
  const maskKey = crypto.randomBytes(4);
  let header;
  if (len < 126) {
    header = Buffer.alloc(2);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 0x80 | len;
  } else if (len < 65536) {
    header = Buffer.alloc(4);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 0x80 | 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.alloc(10);
    header[0] = 0x80 | (opcode & 0x0f);
    header[1] = 0x80 | 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  const masked = Buffer.alloc(len);
  for (let i = 0; i < len; i++) {
    masked[i] = payload[i] ^ maskKey[i % 4];
  }
  return Buffer.concat([header, maskKey, masked]);
}

/**
 * Zero-dependency RFC 6455 WebSocket connection wrapper for Twilio ConversationRelay.
 */
export class MinimalWebSocket extends EventEmitter {
  /**
   * @param {import('node:net').Socket} socket
   * @param {object} [opts]
   * @param {number} [opts.maxFrameBytes]
   */
  constructor(socket, { maxFrameBytes = DEFAULT_MAX_FRAME_BYTES } = {}) {
    super();
    this.socket = socket;
    this.maxFrameBytes = maxFrameBytes;
    this.buffer = Buffer.alloc(0);
    this.closed = false;

    socket.on('data', (chunk) => this._onData(chunk));
    socket.on('close', () => {
      if (!this.closed) {
        this.closed = true;
        this.emit('close', 1006);
      }
    });
    socket.on('error', (err) => {
      this.emit('error', err);
    });
  }

  /**
   * Sends a JSON frame as a UTF-8 RFC 6455 text message.
   * @param {object} obj
   */
  sendJson(obj) {
    if (this.closed || this.socket.destroyed) return;
    const payload = Buffer.from(JSON.stringify(obj), 'utf8');
    this.socket.write(encodeServerFrame(0x1, payload));
  }

  /**
   * Closes the WebSocket cleanly with an RFC 6455 close code.
   * @param {number} [code=1000]
   */
  close(code = 1000) {
    if (this.closed) return;
    this.closed = true;
    if (!this.socket.destroyed) {
      const payload = Buffer.alloc(2);
      payload.writeUInt16BE(code, 0);
      this.socket.write(encodeServerFrame(0x8, payload));
      this.socket.end();
    }
    this.emit('close', code);
  }

  _onData(chunk) {
    this.buffer = Buffer.concat([this.buffer, chunk]);
    if (this.buffer.length > this.maxFrameBytes + 16) {
      this.close(1009);
      return;
    }

    while (this.buffer.length >= 2) {
      const b0 = this.buffer[0];
      const b1 = this.buffer[1];
      const opcode = b0 & 0x0f;
      const masked = (b1 & 0x80) !== 0;
      let payloadLen = b1 & 0x7f;
      let offset = 2;

      if (!masked) {
        // RFC 6455 Section 5.1: client-to-server frames MUST be masked.
        this.close(1002);
        return;
      }

      if (payloadLen === 126) {
        if (this.buffer.length < 4) return;
        payloadLen = this.buffer.readUInt16BE(2);
        offset = 4;
      } else if (payloadLen === 127) {
        if (this.buffer.length < 10) return;
        const bigLen = this.buffer.readBigUInt64BE(2);
        if (bigLen > BigInt(this.maxFrameBytes)) {
          this.close(1009);
          return;
        }
        payloadLen = Number(bigLen);
        offset = 10;
      }

      if (payloadLen > this.maxFrameBytes) {
        this.close(1009);
        return;
      }

      const frameSize = offset + 4 + payloadLen;
      if (this.buffer.length < frameSize) return;

      const maskKey = this.buffer.subarray(offset, offset + 4);
      const encoded = this.buffer.subarray(offset + 4, frameSize);
      const decoded = Buffer.alloc(payloadLen);
      for (let i = 0; i < payloadLen; i++) {
        decoded[i] = encoded[i] ^ maskKey[i % 4];
      }

      this.buffer = this.buffer.subarray(frameSize);

      if (opcode === 0x8) {
        const closeCode = decoded.length >= 2 ? decoded.readUInt16BE(0) : 1000;
        this.close(closeCode);
        return;
      }
      if (opcode === 0x9) {
        if (!this.socket.destroyed) {
          this.socket.write(encodeServerFrame(0xA, decoded));
        }
        continue;
      }
      if (opcode === 0x1) {
        this.emit('message', decoded.toString('utf8'));
      }
    }
  }
}

/**
 * Completes the HTTP 101 Switching Protocols handshake and returns a MinimalWebSocket.
 * @param {import('node:http').IncomingMessage} req
 * @param {import('node:net').Socket} socket
 * @param {Buffer} [head]
 * @returns {MinimalWebSocket | null}
 */
export function acceptWebSocketUpgrade(req, socket, head) {
  const key = req.headers['sec-websocket-key'];
  if (typeof key !== 'string' || key.trim().length === 0) {
    socket.write('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return null;
  }

  const accept = computeWebSocketAccept(key.trim());
  socket.write(
    [
      'HTTP/1.1 101 Switching Protocols',
      'Upgrade: websocket',
      'Connection: Upgrade',
      `Sec-WebSocket-Accept: ${accept}`,
      '',
      '',
    ].join('\r\n'),
  );

  const ws = new MinimalWebSocket(socket);
  if (head && head.length > 0) {
    ws._onData(head);
  }
  return ws;
}
