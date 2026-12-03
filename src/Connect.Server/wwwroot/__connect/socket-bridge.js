/* WebSocket API adapter. Authorization remains in the enclosing surface broker. */
window.__tlbxSocketBridgeFactory = function ({ send, resolve }) {
  const NativeWebSocket = window.WebSocket, sockets = new Map();
  const encoder = new TextEncoder(), decoder = new TextDecoder();
  function encode(value) { const data = value instanceof Uint8Array ? value : new Uint8Array(value); if (typeof data.toBase64 === 'function') return data.toBase64(); let raw = ''; for (let i = 0; i < data.length; i += 16384) raw += String.fromCharCode(...data.subarray(i, i + 16384)); return btoa(raw); }
  function decode(value) {
    value ||= '';
    if (typeof Uint8Array.fromBase64 === 'function') return Uint8Array.fromBase64(value);
    const raw = atob(value), bytes = new Uint8Array(raw.length);
    for (let index = 0; index < bytes.length; index++) bytes[index] = raw.charCodeAt(index);
    return bytes;
  }
  class BridgedWebSocket extends EventTarget {
    static CONNECTING = 0; static OPEN = 1; static CLOSING = 2; static CLOSED = 3;
    CONNECTING = 0; OPEN = 1; CLOSING = 2; CLOSED = 3;
    constructor(url, protocols) {
      const context = resolve(url);
      if (context === null) return new NativeWebSocket(url, protocols);
      super();
      this.url = new URL(url, location.href).href; this.id = crypto.randomUUID(); this.readyState = 0; this.bufferedAmount = 0; this.binaryType = 'blob'; this.protocol = ''; this.extensions = '';
      this.onopen = null; this.onmessage = null; this.onerror = null; this.onclose = null; this._sendChain = Promise.resolve(); this._context = context;
      sockets.set(this.id, this); send({ ...context, type: 'ws-open', id: this.id, protocols: protocols ? (Array.isArray(protocols) ? protocols : [protocols]) : [] });
    }
    emit(type, event) { this.dispatchEvent(event); this[`on${type}`]?.call(this, event); }
    send(data) {
      if (this.readyState === 0) throw new DOMException('The socket is not open.', 'InvalidStateError');
      if (this.readyState !== 1) return;
      const binary = typeof data !== 'string', blob = data instanceof Blob;
      const bytes = blob ? null : binary ? (ArrayBuffer.isView(data) ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength).slice() : new Uint8Array(data).slice()) : encoder.encode(data);
      const size = blob ? data.size : bytes.byteLength;
      if (size > 20 * 1024 * 1024 || this.bufferedAmount + size > 32 * 1024 * 1024) throw new DOMException('Connect send buffer limit exceeded.', 'QuotaExceededError');
      this.bufferedAmount += size;
      this._sendChain = this._sendChain.then(async () => {
        try {
          const value = blob ? await data.arrayBuffer() : bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
          if (this.readyState !== 3) send({ ...this._context, type: 'ws-data', id: this.id, binary, rawData: value });
        }
        finally { this.bufferedAmount -= size; }
      }).catch(() => { this.readyState = 3; sockets.delete(this.id); this.emit('error', new Event('error')); this.emit('close', new CloseEvent('close', { code: 1006, reason: 'Send failed' })); });
    }
    close(code = 1000, reason = '') {
      if (code !== 1000 && (code < 3000 || code > 4999)) throw new DOMException('Invalid close code.', 'InvalidAccessError');
      if (encoder.encode(reason).byteLength > 123) throw new DOMException('Close reason is too long.', 'SyntaxError');
      if (this.readyState >= 2) return; this.readyState = 2; this._sendChain = this._sendChain.then(() => send({ ...this._context, type: 'ws-close', id: this.id, code, reason }));
    }
  }
  return {
    WebSocket: BridgedWebSocket,
    receive(message) {
      const socket = sockets.get(message.id); if (!socket) return false;
      if (message.type === 'ws-opened') { if (socket.readyState !== 0) return true; socket.protocol = message.protocol || ''; socket.readyState = 1; socket.emit('open', new Event('open')); }
      else if (message.type === 'ws-data') { if (socket.readyState >= 2) return true; const data = message.rawData instanceof ArrayBuffer ? new Uint8Array(message.rawData) : decode(message.data); socket.emit('message', new MessageEvent('message', { data: message.binary ? (socket.binaryType === 'arraybuffer' ? data.buffer : new Blob([data])) : decoder.decode(data), origin: location.origin })); }
      else if (message.type === 'ws-close' || message.type === 'ws-error') { socket.readyState = 3; sockets.delete(message.id); if (message.type === 'ws-error') socket.emit('error', new Event('error')); socket.emit('close', new CloseEvent('close', { code: message.code || 1006, reason: message.reason || '', wasClean: message.code === 1000 })); }
      return true;
    },
    closeAll() { for (const [id, socket] of sockets) send({ ...socket._context, type: 'ws-close', id, code: 1000, reason: 'Document closed' }); sockets.clear(); }
  };
};
