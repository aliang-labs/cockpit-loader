'use strict';

// 极简 HTTP/1.1 客户端：直连、HTTP 代理（CONNECT 隧道）、SOCKS5 代理。
// Node 自带的 fetch 不读系统代理，而令牌接口直连会被地区限制，所以自己实现一份，零依赖。

const net = require('node:net');
const tls = require('node:tls');

const CRLF = Buffer.from('\r\n');
const CRLF2 = Buffer.from('\r\n\r\n');

// 顺序读取 socket 上的字节：按需等够再返回，连接断开时让等待中的读取报错
class ByteReader {
  constructor(socket) {
    this.socket = socket;
    this.buffer = Buffer.alloc(0);
    this.waiters = [];
    this.failure = null;
    this.onData = (chunk) => {
      this.buffer = this.buffer.length ? Buffer.concat([this.buffer, chunk]) : chunk;
      this.pump();
    };
    const fail = (err) => {
      if (!this.failure) {
        this.failure = err instanceof Error ? err : new Error(String(err || '连接已关闭'));
      }
      this.pump();
    };
    socket.on('data', this.onData);
    socket.on('end', () => fail(new Error('连接被对端关闭')));
    socket.on('close', () => fail(new Error('连接已关闭')));
    socket.on('error', fail);
  }

  // 交给 TLS 层接管前先停止读数据，并把多读的字节塞回去
  detach() {
    this.socket.removeListener('data', this.onData);
    if (this.buffer.length) this.socket.unshift(this.buffer);
    this.buffer = Buffer.alloc(0);
  }

  pump() {
    while (this.waiters.length) {
      const waiter = this.waiters[0];
      let result;
      try {
        result = waiter.check();
      } catch (err) {
        this.waiters.shift();
        waiter.reject(err);
        continue;
      }
      if (result === undefined) {
        if (!this.failure) break;
        this.waiters.shift();
        waiter.reject(this.failure);
      } else {
        this.waiters.shift();
        waiter.resolve(result);
      }
    }
  }

  wait(check) {
    return new Promise((resolve, reject) => {
      this.waiters.push({ check, resolve, reject });
      this.pump();
    });
  }

  readUntil(delimiter) {
    return this.wait(() => {
      const index = this.buffer.indexOf(delimiter);
      if (index === -1) return undefined;
      const out = this.buffer.subarray(0, index);
      this.buffer = this.buffer.subarray(index + delimiter.length);
      return out;
    });
  }

  readExactly(size) {
    return this.wait(() => {
      if (this.buffer.length < size) return undefined;
      const out = this.buffer.subarray(0, size);
      this.buffer = this.buffer.subarray(size);
      return out;
    });
  }

  readToEnd() {
    return this.wait(() => {
      if (!this.failure) return undefined;
      const out = this.buffer;
      this.buffer = Buffer.alloc(0);
      return out;
    });
  }
}

function once(emitter, okEvent) {
  return new Promise((resolve, reject) => {
    const onOk = () => {
      cleanup();
      resolve();
    };
    const onErr = (err) => {
      cleanup();
      reject(err instanceof Error ? err : new Error(String(err)));
    };
    const cleanup = () => {
      emitter.removeListener(okEvent, onOk);
      emitter.removeListener('error', onErr);
    };
    emitter.once(okEvent, onOk);
    emitter.once('error', onErr);
  });
}

function parseProxy(proxyUrl) {
  const raw = String(proxyUrl || '').trim();
  let parsed;
  try {
    parsed = new URL(raw.includes('://') ? raw : `http://${raw}`);
  } catch {
    throw new Error(`代理地址格式不正确：${maskProxy(raw)}`);
  }
  const protocol = parsed.protocol.replace(':', '').toLowerCase();
  let type = null;
  if (protocol === 'http' || protocol === 'https') type = 'http';
  else if (protocol.startsWith('socks5')) type = 'socks5';
  if (!type || !parsed.hostname) throw new Error(`不支持的代理类型：${parsed.protocol || '(空)'}（支持 http://、https:// 与 socks5://）`);
  const secure = protocol === 'https';
  return {
    type,
    secure,
    host: parsed.hostname,
    port: Number(parsed.port) || (type === 'socks5' ? 1080 : secure ? 443 : 80),
    username: parsed.username ? decodeURIComponent(parsed.username) : null,
    password: parsed.password ? decodeURIComponent(parsed.password) : null,
  };
}

// 给界面和日志显示代理时隐藏其中的账号密码（URL 里未转义的 @ 以最后一个为准）
function maskProxy(proxyUrl) {
  if (proxyUrl === null || proxyUrl === undefined) return null;
  const raw = String(proxyUrl).trim();
  if (!raw) return '';
  return raw.replace(/^([a-z][a-z0-9+.-]*:\/\/)?[^/]*@/i, (match, scheme) => `${scheme || ''}***@`);
}

const hostPort = (host, port) => `${net.isIPv6(host) ? `[${host}]` : host}:${port}`;

function ipv6ToBuffer(host) {
  const [head, tail] = host.split('::');
  const headGroups = head ? head.split(':') : [];
  const tailGroups = tail ? tail.split(':') : [];
  const groups = [...headGroups, ...Array(8 - headGroups.length - tailGroups.length).fill('0'), ...tailGroups];
  const out = Buffer.alloc(16);
  groups.forEach((group, index) => out.writeUInt16BE(parseInt(group || '0', 16), index * 2));
  return out;
}

// 给握手阶段加超时，避免代理不回话时一直等
function withHandshakeTimeout(socket, timeoutMs) {
  const timer = setTimeout(() => {
    const err = new Error(`连接代理超时（${Math.round(timeoutMs / 1000)} 秒）`);
    err.code = 'ETIMEOUT';
    socket.destroy(err);
  }, timeoutMs);
  return () => clearTimeout(timer);
}

async function connectViaHttpProxy(proxy, host, port, timeoutMs = 30000) {
  const socket = proxy.secure
    ? tls.connect({ host: proxy.host, port: proxy.port, servername: net.isIP(proxy.host) ? undefined : proxy.host })
    : net.connect({ host: proxy.host, port: proxy.port });
  const done = withHandshakeTimeout(socket, timeoutMs);
  try {
    await once(socket, proxy.secure ? 'secureConnect' : 'connect');
    let request =
      `CONNECT ${hostPort(host, port)} HTTP/1.1\r\n` +
      `Host: ${hostPort(host, port)}\r\n` +
      'Proxy-Connection: keep-alive\r\n';
    if (proxy.username) {
      const credentials = Buffer.from(`${proxy.username}:${proxy.password || ''}`).toString('base64');
      request += `Proxy-Authorization: Basic ${credentials}\r\n`;
    }
    socket.write(request + '\r\n');
    const reader = new ByteReader(socket);
    const head = await reader.readUntil(CRLF2);
    const statusMatch = head.toString('latin1').match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})/);
    if (!statusMatch) throw new Error('代理返回了无法识别的响应');
    if (statusMatch[1] !== '200') {
      const hint = statusMatch[1] === '407' ? '（代理需要账号密码）' : '';
      throw Object.assign(new Error(`代理拒绝建立隧道（HTTP ${statusMatch[1]}）${hint}`), { code: 'EPROXY' });
    }
    reader.detach();
    done();
    return socket;
  } catch (err) {
    done();
    socket.destroy();
    throw err;
  }
}

async function connectViaSocks5Proxy(proxy, host, port, timeoutMs = 30000) {
  const socket = net.connect({ host: proxy.host, port: proxy.port });
  const done = withHandshakeTimeout(socket, timeoutMs);
  try {
    await once(socket, 'connect');
    const reader = new ByteReader(socket);
    const methods = proxy.username ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]);
    socket.write(methods);
    const greeting = await reader.readExactly(2);
    if (greeting[0] !== 0x05 || greeting[1] === 0xff) {
      throw Object.assign(new Error('代理不支持 SOCKS5 或要求的认证方式'), { code: 'EPROXY' });
    }
    if (greeting[1] === 0x02) {
      const user = Buffer.from(proxy.username, 'utf8');
      const pass = Buffer.from(proxy.password || '', 'utf8');
      socket.write(Buffer.concat([Buffer.from([0x01, user.length]), user, Buffer.from([pass.length]), pass]));
      const auth = await reader.readExactly(2);
      if (auth[1] !== 0x00) throw Object.assign(new Error('代理账号密码校验失败'), { code: 'EPROXY' });
    }
    const addressType = net.isIPv4(host) ? 0x01 : net.isIPv6(host) && !host.includes('.') ? 0x04 : 0x03;
    const hostPart =
      addressType === 0x01
        ? Buffer.from(host.split('.').map(Number))
        : addressType === 0x04
          ? ipv6ToBuffer(host)
          : Buffer.concat([Buffer.from([Buffer.byteLength(host)]), Buffer.from(host, 'utf8')]);
    const portPart = Buffer.alloc(2);
    portPart.writeUInt16BE(port);
    socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, addressType]), hostPart, portPart]));
    const reply = await reader.readExactly(4);
    if (reply[1] !== 0x00) {
      throw Object.assign(new Error(`代理无法连接目标（SOCKS5 状态 ${reply[1]}）`), { code: 'EPROXY' });
    }
    const addressLength = reply[3] === 0x01 ? 4 : reply[3] === 0x04 ? 16 : (await reader.readExactly(1))[0];
    await reader.readExactly(addressLength + 2);
    reader.detach();
    done();
    return socket;
  } catch (err) {
    done();
    socket.destroy();
    throw err;
  }
}

async function readResponse(reader) {
  const head = await reader.readUntil(CRLF2);
  const lines = head.toString('latin1').split('\r\n');
  const statusMatch = lines[0].match(/^HTTP\/\d(?:\.\d)?\s+(\d{3})\s*(.*)$/);
  if (!statusMatch) throw new Error('HTTP 响应格式异常');
  const status = Number(statusMatch[1]);
  const headers = Object.create(null);
  for (const line of lines.slice(1)) {
    const colon = line.indexOf(':');
    if (colon === -1) continue;
    headers[line.slice(0, colon).trim().toLowerCase()] = line.slice(colon + 1).trim();
  }

  let body;
  if (String(headers['transfer-encoding'] || '').toLowerCase().includes('chunked')) {
    const chunks = [];
    for (;;) {
      const sizeLine = await reader.readUntil(CRLF);
      const size = parseInt(sizeLine.toString('latin1').split(';')[0].trim(), 16);
      if (!Number.isFinite(size)) throw new Error('分块响应解析失败');
      if (size === 0) {
        // 结尾的 trailer 头，读到空行为止；不完整也不影响正文
        try {
          while ((await reader.readUntil(CRLF)).length > 0) {
            // 丢弃 trailer
          }
        } catch {
          // 忽略
        }
        break;
      }
      chunks.push(await reader.readExactly(size));
      await reader.readExactly(2);
    }
    body = Buffer.concat(chunks);
  } else if (headers['content-length'] !== undefined) {
    const length = Number(headers['content-length']);
    if (!Number.isFinite(length) || length < 0) throw new Error('Content-Length 异常');
    body = await reader.readExactly(length);
  } else {
    body = await reader.readToEnd();
  }

  return { status, reason: statusMatch[2], headers, body, text: body.toString('utf8') };
}

/**
 * 发送一次请求并读取完整响应。
 * @returns {Promise<{status:number, reason:string, headers:object, body:Buffer, text:string}>}
 */
async function httpRequest({ method = 'GET', url, headers = {}, body = '', proxy = null, timeoutMs = 30000 }) {
  const target = new URL(url);
  const secure = target.protocol === 'https:';
  if (!secure && target.protocol !== 'http:') throw new Error(`不支持的协议：${target.protocol}`);
  const port = Number(target.port) || (secure ? 443 : 80);
  const proxyConfig = proxy ? parseProxy(proxy) : null;

  let socket;
  if (proxyConfig && proxyConfig.type === 'http') socket = await connectViaHttpProxy(proxyConfig, target.hostname, port, timeoutMs);
  else if (proxyConfig) socket = await connectViaSocks5Proxy(proxyConfig, target.hostname, port, timeoutMs);
  else {
    socket = net.connect({ host: target.hostname, port });
    const done = withHandshakeTimeout(socket, timeoutMs);
    try {
      await once(socket, 'connect');
    } catch (err) {
      done();
      socket.destroy();
      throw err;
    }
    done();
  }

  // 从这里到响应读完，整体受同一个超时约束（含 TLS 握手）
  const timer = setTimeout(() => {
    const err = new Error(`请求超时（${Math.round(timeoutMs / 1000)} 秒）`);
    err.code = 'ETIMEOUT';
    socket.destroy(err);
  }, timeoutMs);
  try {
    if (secure) {
      const secureSocket = tls.connect({
        socket,
        servername: net.isIP(target.hostname) ? undefined : target.hostname,
        rejectUnauthorized: true,
      });
      socket = secureSocket;
      await once(secureSocket, 'secureConnect');
    }
    const reader = new ByteReader(socket);
    const payload = Buffer.isBuffer(body) ? body : Buffer.from(String(body ?? ''), 'utf8');
    const pathWithQuery = `${target.pathname || '/'}${target.search || ''}`;
    const headerLines = Object.entries({ Host: target.host, Connection: 'close', 'Content-Length': payload.length, ...headers }).map(
      ([key, value]) => `${key}: ${value}`,
    );
    socket.write(`${method} ${pathWithQuery} HTTP/1.1\r\n${headerLines.join('\r\n')}\r\n\r\n`);
    if (payload.length) socket.write(payload);
    return await readResponse(reader);
  } finally {
    clearTimeout(timer);
    socket.destroy();
  }
}

module.exports = { httpRequest, parseProxy, maskProxy };
