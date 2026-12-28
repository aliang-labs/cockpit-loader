'use strict';

// 浏览器：检测 Chrome/Edge，用独立临时配置启动（多账号互不串号），
// 通过 DevTools 协议做“尽力而为”的自动填表。不做任何伪装或绕过验证：页面识别不了就交给用户手动操作。

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');

const { totpStatus } = require('./core');

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function detectBrowsers() {
  const env = process.env;
  const programFiles = env.ProgramFiles || '';
  const programFilesX86 = env['ProgramFiles(x86)'] || '';
  const localAppData = env.LOCALAPPDATA || '';
  const candidates = [
    {
      id: 'chrome',
      name: 'Google Chrome',
      paths: [
        path.join(programFiles, 'Google', 'Chrome', 'Application', 'chrome.exe'),
        path.join(programFilesX86, 'Google', 'Chrome', 'Application', 'chrome.exe'),
        path.join(localAppData, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      ],
    },
    {
      id: 'edge',
      name: 'Microsoft Edge',
      paths: [
        path.join(programFilesX86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
        path.join(programFiles, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
      ],
    },
    {
      id: 'brave',
      name: 'Brave',
      paths: [
        path.join(programFilesX86, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
        path.join(localAppData, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
      ],
    },
  ];
  const found = [];
  for (const candidate of candidates) {
    const hit = candidate.paths.find((p) => path.isAbsolute(p) && fs.existsSync(p));
    if (hit) found.push({ id: candidate.id, name: candidate.name, path: hit });
  }
  return found;
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.unref();
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

async function launchBrowser({ browserPath, url, profileDir, headless = false, proxyServer = null, windowSize = '1100,860' }) {
  const debuggingPort = await getFreePort();
  fs.mkdirSync(profileDir, { recursive: true });
  const args = [
    `--user-data-dir=${profileDir}`,
    `--remote-debugging-port=${debuggingPort}`,
    '--no-first-run',
    '--no-default-browser-check',
    `--window-size=${windowSize}`,
  ];
  if (proxyServer) args.push(`--proxy-server=${proxyServer}`);
  if (headless) args.push('--headless=new');
  args.push(url);

  const proc = spawn(browserPath, args, { stdio: 'ignore', windowsHide: headless });
  const exited = new Promise((resolve) => proc.once('exit', (code, signal) => resolve({ code, signal })));
  proc.on('error', () => {});
  const session = { proc, pid: proc.pid, debuggingPort, profileDir, exited };

  // 路径错误等情况浏览器会立刻退出
  const early = await Promise.race([exited, sleep(1500).then(() => null)]);
  if (early && early.code !== 0) {
    await removeProfileDir(profileDir);
    throw new Error(`浏览器启动失败（退出码 ${early.code}）`);
  }
  return session;
}

async function removeProfileDir(dir) {
  try {
    // Windows 上浏览器子进程退出后还会短暂占用配置目录，给足重试时间
    await fs.promises.rm(dir, { recursive: true, force: true, maxRetries: 40, retryDelay: 500 });
  } catch {
    return false;
  }
  // 上级目录空了也一并收掉（非空时 rmdir 会失败，忽略即可）
  try {
    await fs.promises.rmdir(path.dirname(dir));
  } catch {
    // 非空，保留
  }
  return true;
}

// 异常退出时浏览器临时配置可能留在 %TEMP%\cockpit-loader，里面可能有登录 Cookie。
// 启动时只清理超过 maxAgeMs 的旧目录，正在使用的配置不受影响。
async function cleanupStaleProfiles({ profileRoot = path.join(os.tmpdir(), 'cockpit-loader'), maxAgeMs = 24 * 60 * 60 * 1000 } = {}) {
  let entries;
  try {
    entries = fs.readdirSync(profileRoot, { withFileTypes: true });
  } catch {
    return 0;
  }
  let removed = 0;
  const now = Date.now();
  for (const entry of entries) {
    if (!entry.isDirectory() || !entry.name.startsWith('profile-')) continue;
    const dir = path.join(profileRoot, entry.name);
    try {
      const stat = fs.statSync(dir);
      if (now - stat.mtimeMs <= maxAgeMs) continue;
      if (await removeProfileDir(dir)) removed += 1;
    } catch {
      // 清理失败不影响启动
    }
  }
  return removed;
}

async function closeBrowser(session, { gracefulMs = 4000 } = {}) {
  if (!session) return;
  const alive = session.proc.exitCode === null && session.proc.signalCode === null;
  if (alive) {
    try {
      await closeViaCdp(session.debuggingPort, 2500);
    } catch {
      // 调试端口不可用就走强杀
    }
    const exited = await Promise.race([session.exited, sleep(gracefulMs).then(() => null)]);
    if (exited === null) {
      try {
        session.proc.kill();
      } catch {
        // 已退出
      }
      await Promise.race([session.exited, sleep(2000)]);
    }
  }
  await removeProfileDir(session.profileDir);
}

// ---------------------------------------------------------------------------
// DevTools 协议最小客户端
// ---------------------------------------------------------------------------

class CdpClient {
  constructor(ws, targetId) {
    this.ws = ws;
    this.targetId = targetId;
    this.nextId = 1;
    this.pending = new Map();
    this.closed = false;
    ws.addEventListener('message', (event) => {
      let message;
      try {
        message = JSON.parse(typeof event.data === 'string' ? event.data : Buffer.from(event.data).toString('utf8'));
      } catch {
        return;
      }
      if (!message.id || !this.pending.has(message.id)) return;
      const pending = this.pending.get(message.id);
      this.pending.delete(message.id);
      if (message.error) pending.reject(new Error(`${message.error.message} (${message.error.code})`));
      else pending.resolve(message.result);
    });
    const markClosed = () => {
      this.closed = true;
      for (const pending of this.pending.values()) pending.reject(new Error('浏览器调试连接已断开'));
      this.pending.clear();
    };
    ws.addEventListener('close', markClosed);
    ws.addEventListener('error', markClosed);
  }

  static async connect(debuggingPort, { timeoutMs = 20000, pickTarget } = {}) {
    const deadline = Date.now() + timeoutMs;
    let lastError = null;
    while (Date.now() < deadline) {
      try {
        const response = await fetch(`http://127.0.0.1:${debuggingPort}/json/list`, { signal: AbortSignal.timeout(1500) });
        const targets = await response.json();
        if (Array.isArray(targets)) {
          const pages = targets.filter((t) => t.type === 'page' && t.webSocketDebuggerUrl);
          const target = (pickTarget && pickTarget(pages)) || pages[0];
          if (target) {
            const ws = new WebSocket(target.webSocketDebuggerUrl);
            await new Promise((resolve, reject) => {
              const timer = setTimeout(() => reject(new Error('连接浏览器调试端口超时')), 5000);
              ws.addEventListener('open', () => { clearTimeout(timer); resolve(); }, { once: true });
              ws.addEventListener('error', () => { clearTimeout(timer); reject(new Error('连接浏览器调试端口失败')); }, { once: true });
            });
            return new CdpClient(ws, target.id);
          }
        }
      } catch (err) {
        lastError = err;
      }
      await sleep(300);
    }
    throw lastError || new Error('未能连接到浏览器调试端口');
  }

  send(method, params = {}) {
    if (this.closed) return Promise.reject(new Error('浏览器调试连接已断开'));
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      try {
        this.ws.send(JSON.stringify({ id, method, params }));
      } catch (err) {
        this.pending.delete(id);
        reject(err);
      }
    });
  }

  // 在页面里执行 fn(...args)，参数必须可 JSON 序列化
  async evaluate(fn, ...args) {
    const expression = `(${fn.toString()})(${args.map((a) => JSON.stringify(a)).join(', ')})`;
    const result = await this.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
    if (result.exceptionDetails) {
      const detail = result.exceptionDetails;
      throw new Error((detail.exception && detail.exception.description) || detail.text || '页面脚本执行失败');
    }
    return result.result ? result.result.value : undefined;
  }

  async pressEnter() {
    const base = { key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13, nativeVirtualKeyCode: 13 };
    await this.send('Input.dispatchKeyEvent', { type: 'keyDown', ...base, text: '\r', unmodifiedText: '\r' });
    await this.send('Input.dispatchKeyEvent', { type: 'keyUp', ...base });
  }

  close() {
    try {
      this.ws.close();
    } catch {
      // 已关闭
    }
  }
}

async function closeViaCdp(debuggingPort, timeoutMs) {
  const response = await fetch(`http://127.0.0.1:${debuggingPort}/json/version`, { signal: AbortSignal.timeout(1500) });
  const info = await response.json();
  if (!info.webSocketDebuggerUrl) throw new Error('no browser websocket');
  const ws = new WebSocket(info.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('timeout')), timeoutMs);
    ws.addEventListener('open', () => {
      clearTimeout(timer);
      ws.send(JSON.stringify({ id: 1, method: 'Browser.close' }));
      setTimeout(() => resolve(), 300);
    }, { once: true });
    ws.addEventListener('error', () => { clearTimeout(timer); reject(new Error('ws error')); }, { once: true });
  });
}

// ---------------------------------------------------------------------------
// 页面内脚本：探测当前是哪一步、填写、提交
// ---------------------------------------------------------------------------

function pagePrelude() {
  return `
var __clVisible = function (el) {
  if (!el) return false;
  if (el.disabled || el.getAttribute('aria-hidden') === 'true') return false;
  var rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0;
};
var __clPick = function (selector) {
  return Array.prototype.slice.call(document.querySelectorAll(selector)).filter(__clVisible);
};
var __clSetValue = function (el, v) {
  el.focus();
  el.click();
  var desc = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value');
  if (desc && desc.set) desc.set.call(el, v); else el.value = v;
  el.dispatchEvent(new Event('input', { bubbles: true }));
  el.dispatchEvent(new Event('change', { bubbles: true }));
};
`;
}

const SELECTORS = {
  password: 'input[type="password"]',
  email: 'input[type="email"], input[name="email"], input[name="username"], input[autocomplete="username"], input#email-input',
  otp:
    'input[autocomplete="one-time-code"], input[inputmode="numeric"], input[name="code"], input[name="otp"], input[name="mfa"], input[name="totp"], input[name="verification_code"], input[id*="otp"], input[id*="code"]',
  otpCells: 'input[maxlength="1"]',
};

async function detectStep(client) {
  return client.evaluate(new Function(`
${pagePrelude()}
var password = __clPick(${JSON.stringify(SELECTORS.password)});
var otp = __clPick(${JSON.stringify(SELECTORS.otp)});
var otpCells = __clPick(${JSON.stringify(SELECTORS.otpCells)});
var email = __clPick(${JSON.stringify(SELECTORS.email)});
var step = 'unknown';
if (password.length) step = 'password';
else if (otp.length || otpCells.length >= 4) step = 'otp';
else if (email.length) step = 'email';
return { step: step, host: location.hostname, href: location.href.split('#')[0] };
`));
}

async function fillStep(client, step, value) {
  return client.evaluate(new Function('kind', 'v', `
${pagePrelude()}
var target = null; var cells = false; var text = String(v);
if (kind === 'password') target = __clPick(${JSON.stringify(SELECTORS.password)})[0] || null;
else if (kind === 'email') target = __clPick(${JSON.stringify(SELECTORS.email)})[0] || null;
else {
  target = __clPick(${JSON.stringify(SELECTORS.otp)})[0] || null;
  if (!target) { var c = __clPick(${JSON.stringify(SELECTORS.otpCells)}); if (c.length >= text.length) { target = c; cells = true; } }
}
if (!target) return { ok: false, reason: 'not-found' };
if (cells) { target.forEach(function (el, i) { __clSetValue(el, text.charAt(i)); }); }
else { __clSetValue(target, text); }
return { ok: true, cells: cells };
`), step, value);
}

async function submitStep(client) {
  return client.evaluate(new Function(`
${pagePrelude()}
var scope = document.activeElement && document.activeElement.form ? document.activeElement.form : document;
var candidates = Array.prototype.slice.call(scope.querySelectorAll('button, input[type="submit"], [role="button"]')).filter(function (b) {
  return __clVisible(b) && !b.disabled && b.getAttribute('aria-disabled') !== 'true';
});
var typed = candidates.filter(function (b) { return (b.tagName === 'BUTTON' || b.tagName === 'INPUT') && b.type === 'submit'; });
var byText = candidates.filter(function (b) {
  return /continue|log ?in|sign ?in|verify|next|submit|继续|登录|验证|下一步|确定/i.test(b.textContent || b.value || '');
});
var btn = typed[0] || byText[0];
if (!btn) return { ok: false };
btn.click();
return { ok: true };
`));
}

const STEP_LABEL = { email: '邮箱', password: '密码', otp: '动态码' };

function hostAllowed(hostname, allowedHosts) {
  return allowedHosts.some((allowed) =>
    allowed.startsWith('*.') ? hostname.endsWith(allowed.slice(1)) : hostname === allowed,
  );
}

function pickPage(pages, allowedHosts) {
  const score = (page) => {
    let hostname = '';
    try {
      hostname = new URL(page.url).hostname;
    } catch {
      return 0;
    }
    if (hostAllowed(hostname, allowedHosts)) return 3;
    return /^https?:/.test(page.url) ? 2 : 0;
  };
  return pages.slice().sort((a, b) => score(b) - score(a))[0];
}

/**
 * 自动填充循环：轮询页面，识别到 邮箱/密码/动态码 输入框就填写并提交。
 * 同一步填写后页面 12 秒内没有前进就停止自动（邮箱/密码各只提交一次，避免反复试错；动态码最多换 3 个新码）。
 * connect / settleMs / pollMs 供测试注入假页面和缩短等待时间。
 * @returns {() => void} 停止函数
 */
function startAutofill({ debuggingPort, account, allowedHosts, isFinished, report, connect, settleMs = 12000, pollMs = 900 }) {
  let stopped = false;
  // acted：这一页这一步已经提交过；fillFailures：连续填写失败次数
  const memory = { step: null, href: null, at: 0, attempts: 0, acted: false, gaveUp: false, fillFailures: 0 };
  const openClient =
    connect ||
    ((options) => CdpClient.connect(debuggingPort, options));

  const resetMemory = () => {
    Object.assign(memory, { step: null, href: null, at: 0, attempts: 0, acted: false, gaveUp: false, fillFailures: 0 });
  };

  const loop = (async () => {
    let client = null;
    try {
      while (!stopped && !isFinished()) {
        try {
          if (!client || client.closed) {
            report('正在连接浏览器页面…');
            client = await openClient({
              timeoutMs: 15000,
              pickTarget: (pages) => pickPage(pages, allowedHosts),
            });
            resetMemory();
          }
          const info = await detectStep(client);
          if (stopped || isFinished()) break;

          if (!info || !hostAllowed(info.host, allowedHosts)) {
            report(info ? `当前页面：${info.host}，等待进入 OpenAI 登录页` : '等待页面加载…');
            await sleep(pollMs);
            continue;
          }
          if (!STEP_LABEL[info.step]) {
            report('未识别到登录表单：若页面有人机验证，请在浏览器窗口手动点一下');
            await sleep(pollMs);
            continue;
          }

          const samePlace = memory.step === info.step && memory.href === info.href;
          if (!samePlace) {
            Object.assign(memory, { step: info.step, href: info.href, at: 0, attempts: 0, acted: false, gaveUp: false, fillFailures: 0 });
          }
          if (memory.gaveUp) {
            await sleep(pollMs);
            continue;
          }
          if (samePlace && memory.acted) {
            // 这一步已经提交过：先等页面反应
            if (Date.now() - memory.at < settleMs) {
              await sleep(Math.min(600, pollMs));
              continue;
            }
            const canRetryOtp = info.step === 'otp' && account.secretBuffer && memory.attempts < 3;
            if (!canRetryOtp) {
              report(`${STEP_LABEL[info.step]}这一步页面没有前进，请在浏览器窗口手动完成`);
              memory.gaveUp = true;
              await sleep(pollMs);
              continue;
            }
          }

          let value;
          if (info.step === 'otp') {
            if (!account.secretBuffer) {
              report('该账号没有可用的 2FA 密钥，请在浏览器窗口手动输入动态码');
              memory.gaveUp = true;
              await sleep(pollMs);
              continue;
            }
            const status = totpStatus(account.secretBuffer);
            if (status.secondsLeft < 6) {
              report('等待新的动态码…');
              await sleep(Math.max(500, (status.secondsLeft + 0.3) * 1000));
              continue;
            }
            value = status.code;
          } else if (info.step === 'email') {
            value = account.email;
          } else {
            value = account.password;
          }

          // 还没提交成功（或填写没成功）就再试一次填写，不会因为一次填写失败而放弃
          const filled = await fillStep(client, info.step, value);
          if (!filled || !filled.ok) {
            memory.fillFailures += 1;
            if (memory.fillFailures >= 5) {
              report(`没能自动填写${STEP_LABEL[info.step]}，请在浏览器窗口手动完成`);
              memory.gaveUp = true;
            }
            await sleep(400);
            continue;
          }
          await sleep(250);
          // 点了“继续”后页面可能立刻跳走，这次调用会因页面销毁而报错，属于正常情况
          const submitted = await submitStep(client).catch(() => null);
          if (!submitted || !submitted.ok) await client.pressEnter().catch(() => {});
          memory.acted = true;
          memory.at = Date.now();
          memory.attempts += 1;
          memory.fillFailures = 0;
          report(`已自动填写${STEP_LABEL[info.step]}并提交`);
        } catch (err) {
          if (stopped || isFinished()) break;
          report(`自动填充暂停：${err.message || '浏览器连接中断'}，重试中`);
          if (client) {
            client.close();
            client = null;
          }
          await sleep(1000);
        }
      }
    } finally {
      if (client) client.close();
    }
  })();

  return () => {
    stopped = true;
  };
}

module.exports = {
  detectBrowsers,
  getFreePort,
  launchBrowser,
  closeBrowser,
  cleanupStaleProfiles,
  CdpClient,
  startAutofill,
  hostAllowed,
  pickPage,
};
