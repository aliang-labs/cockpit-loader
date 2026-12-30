#!/usr/bin/env node
'use strict';

// Cockpit Tools 上号器 —— 入口。
// 本地开一个只监听 127.0.0.1 的小服务：给界面提供 API，同时接收 OAuth 回调。

const { spawn } = require('node:child_process');
const { once } = require('node:events');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const core = require('./lib/core');
const { httpRequest, parseProxy, maskProxy } = require('./lib/httpclient');
const sysproxy = require('./lib/sysproxy');
const browserLib = require('./lib/browser');
const cockpitLib = require('./lib/cockpit');
const { startCallbackServer } = require('./lib/callback');
const { Runner } = require('./lib/runner');

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// 打包成 exe 后，程序资源在只读快照里（__dirname），设置和输出默认写到 exe 旁边
const assetDir = __dirname;
const preferredDataDir = process.pkg ? path.dirname(process.execPath) : __dirname;

function isDirWritable(dir) {
  try {
    fs.mkdirSync(dir, { recursive: true });
    const probe = path.join(dir, `.cockpit-loader-write-test-${process.pid}-${Date.now()}`);
    fs.writeFileSync(probe, '');
    fs.unlinkSync(probe);
    return true;
  } catch {
    return false;
  }
}

// 数据目录优先级：环境变量指定 > exe/源码目录（可写时）> 用户目录下的回退位置
function resolveDataDir({ preferred = preferredDataDir, env = process.env, fallback } = {}) {
  const explicit = String(env.COCKPIT_LOADER_DATA_DIR || '').trim();
  if (explicit) {
    const dir = path.resolve(explicit);
    if (!isDirWritable(dir)) throw new Error(`数据目录不可写：${dir}（请检查 COCKPIT_LOADER_DATA_DIR）`);
    return { dir, notice: '' };
  }
  if (isDirWritable(preferred)) return { dir: preferred, notice: '' };
  const fallbackDir =
    fallback ||
    (process.platform === 'win32' && env.LOCALAPPDATA
      ? path.join(env.LOCALAPPDATA, 'CockpitLoader')
      : path.join(os.homedir(), '.cockpit-loader'));
  if (isDirWritable(fallbackDir)) {
    return { dir: fallbackDir, notice: `程序目录不可写，数据改存到：${fallbackDir}` };
  }
  throw new Error(`数据目录不可写：${preferred}（回退目录也不可用：${fallbackDir}）`);
}

function isProcessAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return Boolean(err && err.code === 'EPERM');
  }
}

function readLockInfo(file) {
  try {
    const data = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (!data || typeof data !== 'object') return null;
    return { pid: Number(data.pid), url: typeof data.url === 'string' ? data.url : '' };
  } catch {
    return null;
  }
}

// 同一数据目录只允许一个实例：锁文件记录当前进程和界面地址，重复启动时返回已有实例的地址
function acquireInstanceLock(lockFile, { pid = process.pid, url = '' } = {}) {
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      fs.writeFileSync(lockFile, JSON.stringify({ pid, url }), { encoding: 'utf8', flag: 'wx' });
      return {
        acquired: true,
        release: () => {
          try {
            const current = readLockInfo(lockFile);
            if (current && current.pid === pid) fs.unlinkSync(lockFile);
          } catch {
            // 清理失败不影响退出
          }
        },
      };
    } catch (err) {
      if (err.code !== 'EEXIST') throw err;
      const info = readLockInfo(lockFile);
      if (info && info.pid !== pid && isProcessAlive(info.pid)) return { acquired: false, existing: info };
      // 上次异常退出残留的锁（或文件损坏），删掉后重试一次
      try {
        fs.unlinkSync(lockFile);
      } catch {
        // 另一个实例刚好删掉/重建了锁，交给下一轮判断
      }
    }
  }
  throw new Error(`无法创建实例锁：${lockFile}`);
}

function isLocalUiUrl(value) {
  try {
    const url = new URL(String(value || ''));
    return url.protocol === 'http:' && url.hostname === '127.0.0.1' && /^#t=[\w-]+$/.test(url.hash);
  } catch {
    return false;
  }
}

function waitUntil(read, timeoutMs, intervalMs = 300) {
  const deadline = Date.now() + timeoutMs;
  const poll = () => {
    const value = read();
    if (value) return Promise.resolve(value);
    if (Date.now() >= deadline) return Promise.resolve(null);
    return sleep(intervalMs).then(poll);
  };
  return poll();
}

// 与 Cockpit Tools / Codex CLI 相同的官方 OAuth 参数
const CONSTANTS = {
  authorizeUrl: process.env.COCKPIT_LOADER_AUTHORIZE_URL || 'https://auth.openai.com/oauth/authorize',
  tokenUrl: process.env.COCKPIT_LOADER_TOKEN_URL || 'https://auth.openai.com/oauth/token',
  clientId: 'app_EMoamEEZ73f0CkXaXp7hrann',
  scope: 'openid profile email offline_access api.connectors.read api.connectors.invoke',
  originator: 'Codex Desktop',
};

const DEFAULT_SETTINGS = {
  browserId: 'chrome',
  browserMode: 'auto', // auto：自动开独立浏览器窗口；manual：只给授权链接
  autofill: true,
  autoStartOnPaste: true, // 粘贴卡密后自动解析并开始上号
  callbackPort: 1455,
  timeoutMinutes: 5,
  skipIfInCockpit: false, // 授权失效的号本来就在库里，需要重新登录，所以默认不跳过
  proxyMode: 'system', // system：跟随系统代理；none：直连；custom：用下面填的
  proxyUrl: '',
  allowedHosts: ['auth.openai.com', '*.openai.com'],
  headless: false,
  hourlyCheck: false,
  autoRenew: false,
};

const PERSISTED_KEYS = [
  'browserId',
  'browserMode',
  'autofill',
  'autoStartOnPaste',
  'timeoutMinutes',
  'skipIfInCockpit',
  'proxyMode',
  'proxyUrl',
  'hourlyCheck',
  'autoRenew',
];

// 读取 settings.json 时的宽松校验：无效项忽略并退回默认值，避免手改坏的配置文件导致运行时出错
function sanitizeSavedSettings(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return {};
  const out = {};
  for (const key of PERSISTED_KEYS) {
    const value = raw[key];
    if (value === undefined) continue;
    if (typeof DEFAULT_SETTINGS[key] === 'boolean') {
      if (typeof value === 'boolean') out[key] = value;
    } else if (key === 'timeoutMinutes') {
      const minutes = typeof value === 'number' ? value : typeof value === 'string' && value.trim() !== '' ? Number(value) : NaN;
      if (Number.isFinite(minutes) && minutes >= 1 && minutes <= 60) out[key] = minutes;
    } else if (key === 'browserMode') {
      if (value === 'auto' || value === 'manual') out[key] = value;
    } else if (key === 'proxyMode') {
      if (value === 'system' || value === 'none' || value === 'custom') out[key] = value;
    } else if (key === 'proxyUrl') {
      if (typeof value === 'string') out[key] = value.trim();
    } else if (key === 'browserId') {
      if (typeof value === 'string') out[key] = value;
    }
  }
  if (out.proxyMode === 'custom') {
    let valid = false;
    if (out.proxyUrl) {
      try {
        parseProxy(out.proxyUrl);
        valid = true;
      } catch {
        valid = false;
      }
    }
    if (!valid) {
      out.proxyMode = DEFAULT_SETTINGS.proxyMode;
      out.proxyUrl = '';
    }
  }
  return out;
}

function readJson(file) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    return {};
  }
}

function atomicWrite(file, content) {
  const temp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(temp, content, 'utf8');
  fs.renameSync(temp, file);
}

function timestampForDir(now = new Date()) {
  const pad = (n) => String(n).padStart(2, '0');
  return `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
}

// 每轮上号一个独立目录；同一秒内开启下一轮时加后缀，避免覆盖上一轮的文件
function makeRunDir(toolDir) {
  const base = path.join(toolDir, 'output', timestampForDir());
  let dir = base;
  for (let index = 2; fs.existsSync(dir); index += 1) dir = `${base}-${String(index).padStart(2, '0')}`;
  return dir;
}

function findCockpitExecutable() {
  const env = process.env;
  const candidates = [
    path.join(env.LOCALAPPDATA || '', 'Cockpit Tools', 'cockpit-tools.exe'),
    path.join(env.LOCALAPPDATA || '', 'Programs', 'Cockpit Tools', 'cockpit-tools.exe'),
    path.join(env.ProgramFiles || '', 'Cockpit Tools', 'cockpit-tools.exe'),
    path.join(env['ProgramFiles(x86)'] || '', 'Cockpit Tools', 'cockpit-tools.exe'),
  ];
  for (const candidate of candidates) {
    if (path.isAbsolute(candidate) && fs.existsSync(candidate)) return candidate;
  }
  const installLocation = sysproxy.queryReg('HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Cockpit Tools', 'InstallLocation');
  if (installLocation) {
    const guess = path.join(installLocation, 'cockpit-tools.exe');
    if (fs.existsSync(guess)) return guess;
  }
  return null;
}

function describeTokenError(response, data) {
  const detail = data && data.error ? data.error : {};
  if (response.status === 403 && detail.code === 'unsupported_country_region_territory') {
    return '令牌接口拒绝访问：当前网络出口地区不受支持，请检查代理设置';
  }
  if (detail.code === 'invalid_grant' || detail.code === 'token_expired') {
    return '授权码已失效，请重试这个账号';
  }
  const message = typeof detail === 'string' ? detail : detail.message || detail.code || response.text.slice(0, 200);
  return `令牌接口返回 HTTP ${response.status}：${message}`;
}

async function exchangeTokens({ code, codeVerifier, redirectUri }, { proxy, getProxy, log }) {
  const body = core.buildQuery({
    grant_type: 'authorization_code',
    code,
    redirect_uri: redirectUri,
    client_id: CONSTANTS.clientId,
    code_verifier: codeVerifier,
  });
  let lastError;
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    try {
      // 第二、三次重试强制重新读取系统代理：用户可能在程序启动后才打开代理软件
      const currentProxy = getProxy ? getProxy(attempt > 1) : proxy;
      const response = await httpRequest({
        method: 'POST',
        url: CONSTANTS.tokenUrl,
        headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
        body,
        proxy: currentProxy,
        timeoutMs: 30000,
      });
      let data = null;
      try {
        data = JSON.parse(response.text);
      } catch {
        // 非 JSON 响应按状态码处理
      }
      if (response.status >= 500 || response.status === 429) throw new Error(`令牌接口暂时不可用（HTTP ${response.status}）`);
      if (response.status >= 400) {
        const err = new Error(describeTokenError(response, data));
        err.noRetry = true;
        throw err;
      }
      const tokens = data && {
        id_token: data.id_token,
        access_token: data.access_token,
        refresh_token: data.refresh_token,
      };
      if (!tokens || !tokens.id_token || !tokens.access_token) throw new Error('令牌接口的返回里缺少 id_token / access_token');
      return tokens;
    } catch (err) {
      lastError = err;
      if (err.noRetry) break;
      log(`换取令牌失败（第 ${attempt} 次）：${err.message}`);
      if (attempt < 3) await sleep(800 * attempt);
    }
  }
  throw lastError;
}

// 用一个必然无效的授权码探一次令牌接口，确认代理链路可用（不涉及任何账号）
async function probeTokenEndpoint(proxy) {
  const body = core.buildQuery({
    grant_type: 'authorization_code',
    code: 'connectivity-probe-invalid-code',
    redirect_uri: 'http://localhost:1455/auth/callback',
    client_id: CONSTANTS.clientId,
    code_verifier: 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM',
  });
  const via = proxy ? maskProxy(proxy) : '直连';
  try {
    const response = await httpRequest({
      method: 'POST',
      url: CONSTANTS.tokenUrl,
      headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
      body,
      proxy,
      timeoutMs: 20000,
    });
    let data = null;
    try {
      data = JSON.parse(response.text);
    } catch {
      // 忽略
    }
    const code = data && data.error ? data.error.code : null;
    if (response.status === 403 && code === 'unsupported_country_region_territory') {
      return { ok: false, message: `令牌接口拒绝访问：当前出口地区不受支持（经 ${via}）。请换一个可用地区的代理。`, at: Date.now() };
    }
    if (response.status === 400 || response.status === 401) {
      return { ok: true, message: `连接正常：令牌接口可达（经 ${via}），返回 HTTP ${response.status}`, at: Date.now() };
    }
    return {
      ok: response.status < 500,
      message: `令牌接口返回 HTTP ${response.status}（经 ${via}）`,
      at: Date.now(),
    };
  } catch (err) {
    return { ok: false, message: `连不上令牌接口（经 ${via}）：${err.message}`, at: Date.now() };
  }
}

function setClipboard(text) {
  return new Promise((resolve, reject) => {
    const script =
      '[Console]::InputEncoding=[Text.Encoding]::UTF8; $t=[Console]::In.ReadToEnd(); if ($t.Length -gt 0) { Set-Clipboard -Value $t -ErrorAction Stop }';
    const child = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], {
      stdio: ['pipe', 'ignore', 'ignore'],
      windowsHide: true,
    });
    child.on('error', reject);
    child.stdin.on('error', reject);
    child.on('exit', (code) => (code === 0 ? resolve() : reject(new Error('写入剪贴板失败'))));
    child.stdin.end(text, 'utf8');
  });
}

async function openCockpit(exe) {
  const child = spawn(exe, [], { detached: true, stdio: 'ignore', windowsHide: true });
  await once(child, 'spawn');
  child.unref();
}

function openExternal(target) {
  if (process.platform === 'win32') {
    spawn('cmd.exe', ['/c', 'start', '', target], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
  } else {
    const opener = process.platform === 'darwin' ? 'open' : 'xdg-open';
    spawn(opener, [target], { detached: true, stdio: 'ignore' }).unref();
  }
}

function openFolder(dir) {
  if (process.platform === 'win32') {
    spawn('explorer.exe', [dir], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
  } else {
    openExternal(dir);
  }
}

// 汇总文件的内容指纹：同一批账号、同一份令牌才是“已经推送过”
function bundleHash(app) {
  return crypto.createHash('sha256').update(JSON.stringify(app.state.imported)).digest('hex');
}

// 给界面看的推送状态：不带深链接（里面有本工具的访问令牌）和指纹
function publicPush(app) {
  const push = app.state.push;
  if (!push) return null;
  const { link, hash, ...rest } = push;
  return rest;
}

function readBundle(app) {
  const file = path.join(app.state.runDir || '', 'cockpit-import-all.json');
  if (!app.state.runDir || !fs.existsSync(file)) return null;
  return fs.readFileSync(file);
}

// 把这一轮上号成功的账号推进 Cockpit Tools：发深链接 → 等 Cockpit 来取导入包 → 从它的日志核对保存条数
async function pushToCockpit(app, { reason = 'manual', send = null } = {}) {
  const total = app.state.imported.length;
  const at = Date.now();
  const version = `${at}-${++app.state.pushSeq}`;
  const push = {
    status: 'sending',
    reason,
    at,
    total,
    saved: 0,
    message: '',
    hash: bundleHash(app),
    link: '',
  };
  app.state.push = push;
  app.state.pushing += 1;
  try {
    // 本次导入包单独留一份快照：新一轮开始后状态会被重置，Cockpit 来取旧链接时仍能拿到正确的那一批
    const bundle = readBundle(app);
    if (!bundle) throw new Error('还没有上号成功的账号');
    // 取包地址用每次推送独立的一次性令牌，不把工具的固定访问令牌放进命令行参数
    const fetchToken = core.randomToken(24);
    app.state.bundles.set(version, { data: bundle, count: total, token: fetchToken });
    const label = reason === 'auto' ? '本轮结束，自动推送' : '手动推送';
    app.logger(`${label}到 Cockpit Tools：${total} 个账号`);
    const { fetchMs = 20000, confirmMs = 20000 } = app.pushTimeouts;
    const bundleUrl = `${app.baseUrl}/api/import/bundle?t=${encodeURIComponent(fetchToken)}&v=${encodeURIComponent(version)}`;
    push.link = cockpitLib.buildImportDeepLink(bundleUrl);
    // 必须在发深链接之前记下日志偏移，否则快速保存的记录会被当成推送前已有内容
    const savedLogTail = cockpitLib.createSavedLogTail(app.cockpitDataDir);
    // 测试里可以换成一个假的“发送”函数
    if (send) await send({ link: push.link });
    else await cockpitLib.sendImportDeepLink({ cockpitExe: app.cockpitExe, link: push.link });
    const fetched = await waitUntil(() => app.state.fetchedVersions.has(version), fetchMs);
    if (!fetched) {
      push.status = 'sent';
      push.message = 'Cockpit 没有来取导入包。确认 Cockpit Tools 已打开后点“立即推送”重试，或者用“复制导入 JSON”手动导入。';
      app.logger(push.message);
    } else {
      let savedCount = 0;
      const pollSaved = () => {
        savedCount += savedLogTail.readNew().length;
        return savedCount;
      };
      const confirmed = await waitUntil(() => {
        const count = pollSaved();
        return count >= total ? count : null;
      }, confirmMs);
      if (!confirmed) pollSaved();
      push.saved = savedCount;
      if (push.saved >= total) {
        push.status = 'confirmed';
        app.logger(`Cockpit 已保存 ${push.saved} / ${total} 个账号`);
      } else if (push.saved > 0) {
        push.status = 'partial';
        push.message = `Cockpit 只保存了 ${push.saved} / ${total} 个，剩下的可以点“立即推送”重试。`;
        app.logger(push.message);
      } else {
        push.status = 'fetched';
        push.message = 'Cockpit 取走了导入包，但日志里没看到保存记录。请到 Cockpit Tools 的 Codex 账号页确认。';
        app.logger(push.message);
      }
    }
  } catch (err) {
    push.status = 'error';
    push.message = `推送失败：${err.message || String(err)}`;
    app.logger(push.message);
  } finally {
    app.state.bundles.delete(version);
    app.state.fetchedVersions.delete(version);
    app.state.pushing = Math.max(0, app.state.pushing - 1);
  }
  // 导入后账号库变了，顺手刷新“已在库中”标记
  void app.refreshCockpitAccounts();
  return push;
}

function createApp(options = {}) {
  const toolDir = options.toolDir || resolveDataDir().dir;
  const settingsPath = path.join(toolDir, 'settings.json');
  const saved = options.skipSettingsFile ? {} : sanitizeSavedSettings(readJson(settingsPath));
  const settings = { ...DEFAULT_SETTINGS, ...saved, ...(options.settings || {}) };

  const log = [];
  const logger = (message) => {
    log.push({ t: Date.now(), message: String(message) });
    if (log.length > 300) log.splice(0, log.length - 300);
  };

  const app = {
    toolDir,
    settings,
    settingsPath,
    skipSettingsFile: Boolean(options.skipSettingsFile),
    log,
    apiToken: core.randomToken(24),
    browsers: browserLib.detectBrowsers(),
    cockpitDataDir: options.cockpitDataDir || path.join(os.homedir(), '.cockpit_tools'),
    cockpitExe: options.skipCockpitLookup ? null : findCockpitExecutable(),
    setClipboard,
    openCockpit,
    cockpitSend: options.cockpitSend || null,
    baseUrl: 'http://127.0.0.1',
    detectedProxy: null,
    detectedProxyAt: 0,
    state: {
      runDir: null,
      imported: [],
      importKeys: new Map(),
      seq: 0,
      pushSeq: 0,
      bundles: new Map(),
      fetchedVersions: new Set(),
      connectionCheck: null,
      cockpitAccounts: null,
      push: null,
      pushing: 0,
      autoPushPending: false,
    },
  };
  app.logger = logger;

  // 只在正式实例持有锁时调度。只读检查和默认账号续期各自计时。
  const health = { checking: false, lastCheckAt: null, nextCheckAt: null, result: null, error: null };
  const renewal = { checking: false, lastCheckAt: null, nextCheckAt: null, result: null };
  app.health = health;
  app.renewal = renewal;
  let schedulerStarted = false;
  const scan = options.scanAccountHealth || cockpitLib.scanAccountHealth;
  const renew = options.renewDefaultAccount || cockpitLib.renewDefaultAccount;
  function makeSchedule(state, key, run) {
    let timer;
    return (delay) => {
      clearTimeout(timer);
      state.nextCheckAt = null;
      if (delay == null || !schedulerStarted || !settings[key] || state.checking) return;
      state.nextCheckAt = Date.now() + delay;
      timer = setTimeout(run, delay);
      timer.unref();
    };
  }
  const scheduleCheck = makeSchedule(health, 'hourlyCheck', () => app.checkHealth());
  let renewalGeneration = 0;
  let pendingRenewal;
  const scheduleRenewal = makeSchedule(renewal, 'autoRenew', () => { pendingRenewal = runRenewal(); });
  async function runRenewal() {
    const generation = renewalGeneration;
    const isEnabled = () => schedulerStarted && settings.autoRenew && generation === renewalGeneration;
    if (!isEnabled() || renewal.checking) return;
    renewal.checking = true;
    renewal.nextCheckAt = null;
    let result;
    try {
      result = app.cockpitExe
        ? await renew({ cockpitExe: app.cockpitExe, isEnabled })
        : { status: 'review', message: '未找到 Cockpit Tools，请检查安装后重启上号器。' };
    } catch {
      result = { status: 'review', message: '无法完成按需续期，请在 Cockpit 核对。' };
    }
    renewal.checking = false;
    if (!isEnabled()) return scheduleRenewal(5000);
    renewal.lastCheckAt = Date.now();
    renewal.result = result;
    logger('自动续期 · ' + result.message);
    scheduleRenewal(60 * 60 * 1000);
  }
  app.startHealthChecks = () => {
    schedulerStarted = true;
    scheduleRenewal(5000);
    scheduleCheck(5000);
  };
  app.stopHealthChecks = () => {
    schedulerStarted = false;
    renewalGeneration++;
    scheduleRenewal();
    scheduleCheck();
  };
  app.checkHealth = async () => {
    if (health.checking) return;
    health.checking = true;
    health.error = null;
    health.result = null;
    scheduleCheck();
    try {
      if (!app.cockpitExe) throw new Error('未找到 Cockpit Tools');
      if (renewal.checking) await pendingRenewal;
      const result = await scan({ cockpitExe: app.cockpitExe });
      health.result = result;
      logger(`授权检查完成，共 ${result.total} 个账号，授权失效 ${result.revoked.length} 个，需核对 ${result.unknown.length} 个`);
    } catch {
      health.error = app.cockpitExe ? '无法读取账号列表，请确认 Cockpit Tools 已打开后重试' : '未找到 Cockpit Tools，请检查安装后重启上号器';
      logger(health.error);
    } finally {
      health.lastCheckAt = Date.now();
      health.checking = false;
      scheduleCheck(60 * 60 * 1000);
    }
  };
  app.updateCheckSchedule = () => scheduleCheck(5000);
  app.updateRenewalSchedule = () => {
    renewalGeneration++;
    renewal.lastCheckAt = null;
    renewal.result = null;
    scheduleRenewal(5000);
  };

  // 记住的浏览器已被卸载时，退回到第一个能找到的
  if (!app.browsers.some((b) => b.id === settings.browserId)) {
    settings.browserId = app.browsers[0] ? app.browsers[0].id : '';
  }
  app.refreshDetectedProxy = () => {
    app.detectedProxy = sysproxy.detectSystemProxy();
    app.detectedProxyAt = Date.now();
    return app.detectedProxy;
  };
  app.effectiveProxy = () => {
    if (settings.proxyMode === 'none') return null;
    if (settings.proxyMode === 'custom') return String(settings.proxyUrl || '').trim() || null;
    return app.detectedProxy;
  };
  app.proxyForToken = (refresh = false) => {
    if (settings.proxyMode === 'system') {
      const maxAgeMs = 5000;
      if (refresh || !app.detectedProxyAt || Date.now() - app.detectedProxyAt > maxAgeMs) app.refreshDetectedProxy();
    }
    return app.effectiveProxy();
  };
  app.refreshDetectedProxy();

  const resolveBrowserPath = () => {
    const browser = app.browsers.find((b) => b.id === settings.browserId) || app.browsers[0];
    if (!browser) throw new Error('没有找到 Chrome / Edge');
    return browser.path;
  };

  const writeResult = ({ account, tokens, summary }) => {
    if (!app.state.runDir) app.state.runDir = makeRunDir(toolDir);
    fs.mkdirSync(app.state.runDir, { recursive: true });
    const authFile = core.buildAuthFile(tokens, summary);
    const expected = account.email.toLowerCase();
    const actual = (summary.email || '').toLowerCase();
    const mismatch = Boolean(actual && actual !== expected);
    const unverified = !actual;
    app.state.seq += 1;
    const suffix = mismatch ? '.账号不符' : unverified ? '.无法核对' : '';
    const fileName = `${String(app.state.seq).padStart(2, '0')}_${core.safeFileName(account.email)}${suffix}.json`;
    const filePath = path.join(app.state.runDir, fileName);
    fs.writeFileSync(filePath, JSON.stringify(authFile, null, 2) + '\n', 'utf8');
    let combinedFile = null;
    if (!mismatch && !unverified) {
      // 同一轮里同一个账号重新登录后，汇总文件里只留最新的一份令牌，免得把旧令牌又推回 Cockpit
      const key = String(summary.accountId || account.email).toLowerCase();
      const previous = app.state.importKeys.get(key);
      if (previous === undefined) {
        app.state.importKeys.set(key, app.state.imported.length);
        app.state.imported.push(authFile);
      } else {
        app.state.imported[previous] = authFile;
      }
      combinedFile = path.join(app.state.runDir, 'cockpit-import-all.json');
      atomicWrite(combinedFile, JSON.stringify(app.state.imported, null, 2));
    }
    return {
      mismatch,
      unverified,
      authorizedEmail: summary.email || '（令牌里没有邮箱信息）',
      planType: summary.planType,
      file: filePath,
      combinedFile,
      hasRefreshToken: Boolean(tokens.refresh_token),
    };
  };

  const runner = new Runner({
    settings,
    constants: CONSTANTS,
    log: logger,
    startCallback: (opts) => startCallbackServer(opts),
    launchBrowser: (opts) => browserLib.launchBrowser({ ...opts, browserPath: resolveBrowserPath(), headless: Boolean(settings.headless) }),
    closeBrowser: (session) => browserLib.closeBrowser(session),
    startAutofill: browserLib.startAutofill,
    exchange: (opts) => exchangeTokens(opts, { getProxy: (refresh) => app.proxyForToken(refresh), log: logger }),
    writeResult,
    cockpitEmails: () =>
      new Set(
        (app.state.cockpitAccounts || core.readCockpitAccounts(app.cockpitDataDir)).map((a) => a.email.toLowerCase()).filter(Boolean),
      ),
  });
  app.runner = runner;
  app.pushTimeouts = options.pushTimeouts || {};

  // 读 Cockpit 的账号库：找得到它自带的命令行工具就走它（1.6.3 起账号文件加密，读不出邮箱），否则退回读文件
  app.refreshCockpitAccounts = async () => {
    if (app.cockpitExe) {
      try {
        app.state.cockpitAccounts = await cockpitLib.listAccounts({ cockpitExe: app.cockpitExe });
        logger(`已读取 Cockpit 账号库：${app.state.cockpitAccounts.length} 个账号`);
      } catch (err) {
        logger(err.message);
      }
    }
    runner.refreshCockpitFlags();
  };

  const resetBatch = () => {
    app.state.runDir = null;
    app.state.imported = [];
    app.state.importKeys = new Map();
    app.state.seq = 0;
    app.state.push = null;
    app.state.autoPushPending = false;
  };

  const maybeAutoPush = () => {
    if (!app.state.autoPushPending) return;
    // 找不到 Cockpit、也没有注入发送函数（测试）时什么都不做，只能走手动复制
    if (!app.cockpitExe && !app.cockpitSend) {
      app.state.autoPushPending = false;
      return;
    }
    if (app.state.pushing) return; // 当前推送结束后会再调用一次
    app.state.autoPushPending = false;
    if (!app.state.imported.length) return;
    if (app.state.push && app.state.push.hash === bundleHash(app)) return;
    pushToCockpit(app, { reason: 'auto', send: app.cockpitSend }).then(maybeAutoPush, maybeAutoPush);
  };
  app.maybeAutoPush = maybeAutoPush;

  // 每开始新的一轮上号，重置本轮的输出目录、汇总和推送状态，避免把上一轮的旧令牌再推一次
  runner.on('started', resetBatch);

  // 一轮结束后自动把本轮成功的账号推进 Cockpit；这一批已经推过、或者正在推，就不重复
  runner.on('finished', () => {
    app.state.autoPushPending = true;
    maybeAutoPush();
  });
  return app;
}

function sendJson(res, status, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache': 'no-store', 'content-length': Buffer.byteLength(body) });
  res.end(body);
}

async function readBody(req, limit = 2 * 1024 * 1024) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > limit) throw new Error('请求体过大');
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks).toString('utf8');
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    throw new Error('请求体不是合法 JSON');
  }
}

function buildState(app) {
  const { runner, settings } = app;
  const current = runner.current ? runner.current.account : null;
  // 状态轮询时顺便按缓存时效刷新系统代理，界面上的代理信息能跟上系统设置变化
  const effectiveProxy = app.proxyForToken(false);
  return {
    settings,
    browsers: app.browsers,
    proxy: {
      detected: app.detectedProxy ? maskProxy(app.detectedProxy) : null,
      effective: effectiveProxy ? maskProxy(effectiveProxy) : null,
    },
    running: runner.running,
    pauseRequested: runner.pauseRequested,
    stopRequested: runner.stopRequested,
    currentId: current ? current.id : null,
    accounts: runner.snapshot(),
    log: app.log.slice(-150),
    runDir: app.state.runDir,
    dataDir: app.toolDir,
    importedCount: app.state.imported.length,
    push: publicPush(app),
    // 上次推送之后又有新登录的账号，或者令牌更新了
    pushStale: app.state.imported.length > 0 && bundleHash(app) !== (app.state.push ? app.state.push.hash : ''),
    cockpitExe: app.cockpitExe,
    cockpitDataDir: app.cockpitDataDir,
    connectionCheck: app.state.connectionCheck,
    health: app.health,
    renewal: app.renewal,
    platform: process.platform,
  };
}

// 设置接口的参数校验：前端 input 的 min/max 挡不住直接调接口的请求
function validateSettingsPatch(app, body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('设置参数格式不正确');
  const patch = {};
  for (const key of PERSISTED_KEYS) {
    const value = body[key];
    if (value === undefined) continue;
    if (typeof DEFAULT_SETTINGS[key] === 'boolean') {
      if (typeof value !== 'boolean') throw new Error(`设置项 ${key} 必须是 true 或 false`);
      patch[key] = value;
    } else if (key === 'timeoutMinutes') {
      const minutes = typeof value === 'number' ? value : typeof value === 'string' && value.trim() !== '' ? Number(value) : NaN;
      if (!Number.isFinite(minutes) || minutes < 1 || minutes > 60) throw new Error('每个账号的超时需在 1–60 分钟之间');
      patch[key] = minutes;
    } else if (key === 'browserMode') {
      if (value !== 'auto' && value !== 'manual') throw new Error('登录方式只能是 auto 或 manual');
      patch[key] = value;
    } else if (key === 'proxyMode') {
      if (value !== 'system' && value !== 'none' && value !== 'custom') throw new Error('代理模式只能是 system、none 或 custom');
      patch[key] = value;
    } else if (key === 'proxyUrl' || key === 'browserId') {
      if (value !== null && typeof value !== 'string') throw new Error(key === 'proxyUrl' ? '代理地址必须是文本' : '浏览器选项格式不正确');
      patch[key] = key === 'proxyUrl' ? String(value || '').trim() : String(value || '');
    } else {
      patch[key] = String(value);
    }
  }
  if (patch.browserId && app.browsers.length && !app.browsers.some((b) => b.id === patch.browserId)) {
    throw new Error('没有找到所选的浏览器');
  }
  const proxyMode = patch.proxyMode === undefined ? app.settings.proxyMode : patch.proxyMode;
  const proxyUrl = patch.proxyUrl === undefined ? String(app.settings.proxyUrl || '').trim() : patch.proxyUrl;
  if (proxyMode === 'custom') {
    if (!proxyUrl) throw new Error('使用自定义代理时请填写代理地址');
    parseProxy(proxyUrl);
  }
  return patch;
}

function createRequestHandler(app) {
  const { runner, settings } = app;
  const indexFile = path.join(assetDir, 'public', 'index.html');
  let openingCockpit = false;

  return async (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    try {
      const host = req.headers.host || '';
      if (!/^(127\.0\.0\.1|localhost):\d+$/.test(host)) return sendJson(res, 403, { error: 'forbidden host' });
      if (req.headers.origin && req.headers.origin !== `http://${host}`) return sendJson(res, 403, { error: 'forbidden origin' });

      if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
        const html = fs.readFileSync(indexFile);
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache': 'no-store', 'content-length': html.length });
        return res.end(html);
      }
      if (url.pathname === '/favicon.ico') {
        res.writeHead(204);
        return res.end();
      }

      // 这一条是 Cockpit 那边的程序来取导入包，带不了请求头，所以一次性令牌放在查询参数里
      if (req.method === 'GET' && url.pathname === '/api/import/bundle') {
        const version = url.searchParams.get('v') || '';
        const token = url.searchParams.get('t') || '';
        // 按推送时的快照取包：即使新一轮已经开始，旧链接也不会拿到新一轮的令牌
        const entry = version ? app.state.bundles.get(version) : null;
        if (!entry) return sendJson(res, 404, { error: '导入包已失效，请重新推送' });
        if (!token || token !== entry.token) return sendJson(res, 401, { error: 'unauthorized' });
        // 一次性凭证：取走即失效，重复请求同一链接会得到 404
        app.state.bundles.delete(version);
        const { data, count } = entry;
        app.state.fetchedVersions.add(version);
        app.logger(`Cockpit 取走了导入包（${count} 个账号）`);
        res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'cache': 'no-store', 'content-length': data.length });
        return res.end(data);
      }

      const authorization = req.headers.authorization || '';
      if (authorization !== `Bearer ${app.apiToken}`) return sendJson(res, 401, { error: 'unauthorized' });

      if (req.method === 'GET' && url.pathname === '/api/state') return sendJson(res, 200, buildState(app));

      if (req.method === 'GET' && url.pathname === '/api/import/all') {
        const data = readBundle(app);
        if (!data) return sendJson(res, 404, { error: '还没有上号成功的账号' });
        res.writeHead(200, { 'content-type': 'application/json; charset=utf-8', 'content-disposition': 'attachment; filename="cockpit-import-all.json"' });
        return res.end(data);
      }

      if (req.method === 'POST') {
        const body = await readBody(req);
        switch (url.pathname) {
          case '/api/accounts': {
            const parsed = core.parseAccountsText(body.text);
            const added = runner.addAccounts(parsed.accounts);
            const skipped = parsed.accounts.length - added;
            app.logger(`解析账号：识别 ${parsed.accounts.length} 个，加入队列 ${added} 个${skipped ? `，已在队列 ${skipped} 个` : ''}${parsed.errors.length ? `，无法识别 ${parsed.errors.length} 行` : ''}`);
            return sendJson(res, 200, { added, errors: parsed.errors, recognized: parsed.accounts.length });
          }
          case '/api/queue': {
            if (body.action === 'start') {
              const result = await runner.start();
              return sendJson(res, result.ok ? 200 : 400, result);
            }
            if (body.action === 'pause') runner.requestPause();
            else if (body.action === 'stop') runner.requestStop();
            else if (body.action === 'clear-finished') runner.clearFinished();
            else if (body.action === 'clear-all') {
              if (!runner.clearAll()) return sendJson(res, 400, { error: '运行中不能清空队列' });
            } else return sendJson(res, 400, { error: 'unknown action' });
            return sendJson(res, 200, { ok: true });
          }
          case '/api/account': {
            if (body.action === 'remove') {
              const removed = runner.removeAccount(body.id);
              return sendJson(res, removed ? 200 : 400, removed ? { ok: true } : { error: '该账号正在上号，不能删除' });
            }
            if (body.action === 'retry') {
              const ok = runner.retryAccount(body.id);
              return sendJson(res, ok ? 200 : 400, ok ? { ok } : { error: '运行中或该账号正在上号，不能重试' });
            }
            return sendJson(res, 400, { error: 'unknown action' });
          }
          case '/api/callback':
            return sendJson(res, 200, runner.submitCallback(String(body.url || '')));
          case '/api/refresh-cockpit': {
            app.refreshDetectedProxy();
            await app.refreshCockpitAccounts();
            return sendJson(res, 200, { ok: true, count: app.state.cockpitAccounts ? app.state.cockpitAccounts.length : null });
          }
          case '/api/account-health': {
            if (app.health.checking) return sendJson(res, 409, { error: '正在检查授权状态，请稍候' });
            await app.checkHealth();
            if (app.health.error) return sendJson(res, 503, { error: app.health.error });
            return sendJson(res, 200, { ok: true, health: app.health });
          }
          case '/api/cockpit-push': {
            if (app.state.pushing) return sendJson(res, 409, { error: '正在推送中，请稍候' });
            if (!app.cockpitExe && !app.cockpitSend) return sendJson(res, 400, { error: '没有找到 Cockpit Tools，不能自动推送。请用“复制导入 JSON”手动导入' });
            if (!app.state.imported.length) return sendJson(res, 400, { error: '还没有上号成功的账号' });
            const last = app.state.push;
            // 同一批已经推过且没有变化：不悄悄重推。Cockpit 自己刷新过令牌的话，重推会把令牌覆盖成旧的。
            if (body.force !== true && last && last.hash === bundleHash(app) && last.status !== 'sent' && last.status !== 'error') {
              return sendJson(res, 200, { ok: true, alreadyPushed: true, push: publicPush(app) });
            }
            pushToCockpit(app, { reason: 'manual', send: app.cockpitSend }).then(app.maybeAutoPush, app.maybeAutoPush);
            return sendJson(res, 200, { ok: true, push: publicPush(app) });
          }
          case '/api/settings': {
            let patch;
            try {
              patch = validateSettingsPatch(app, body || {});
            } catch (err) {
              return sendJson(res, 400, { error: err.message || String(err) });
            }
            const previousCheck = settings.hourlyCheck;
            const previousRenew = settings.autoRenew;
            if (!app.skipSettingsFile) atomicWrite(app.settingsPath, JSON.stringify(pick({ ...settings, ...patch }, PERSISTED_KEYS), null, 2));
            Object.assign(settings, patch);
            if (settings.autoRenew !== previousRenew) app.updateRenewalSchedule();
            if (settings.hourlyCheck !== previousCheck) app.updateCheckSchedule();
            app.refreshDetectedProxy();
            runner.refreshCockpitFlags();
            return sendJson(res, 200, { ok: true, settings: pick(settings, PERSISTED_KEYS), health: app.health, renewal: app.renewal });
          }
          case '/api/check-connection': {
            app.state.connectionCheck = await probeTokenEndpoint(app.proxyForToken(true));
            return sendJson(res, 200, app.state.connectionCheck);
          }
          case '/api/copy': {
            const account = body.id ? runner.findAccount(body.id) : runner.current ? runner.current.account : null;
            let text = '';
            if (body.what === 'import') {
              const data = readBundle(app);
              if (!data) return sendJson(res, 400, { error: '还没有上号成功的账号' });
              text = data.toString('utf8');
            } else if (body.what === 'link') {
              if (!account || !account.authUrl) return sendJson(res, 400, { error: '当前账号没有可用的授权链接' });
              text = account.authUrl;
            } else {
              if (!account) return sendJson(res, 400, { error: '找不到这个账号' });
              if (body.what === 'email') text = account.email;
              else if (body.what === 'password') text = account.password;
              else if (body.what === 'code') {
                const status = core.totpStatus(account.secretBuffer);
                if (!status) return sendJson(res, 400, { error: '这个账号没有可用的 2FA 密钥' });
                text = status.code;
              } else return sendJson(res, 400, { error: 'unknown copy target' });
            }
            await setClipboard(text);
            return sendJson(res, 200, { ok: true });
          }
          case '/api/reveal': {
            const account = body.id ? runner.findAccount(body.id) : runner.current ? runner.current.account : null;
            if (!account) return sendJson(res, 400, { error: '找不到这个账号' });
            return sendJson(res, 200, { password: account.password });
          }
          case '/api/open': {
            if (body.target === 'output') {
              if (!app.state.runDir) return sendJson(res, 400, { error: '还没有输出目录' });
              openFolder(app.state.runDir);
            } else if (body.target === 'cockpit' || body.target === 'cockpit-reauth') {
              if (!app.cockpitExe) return sendJson(res, 400, { error: '没有找到 Cockpit Tools 的安装位置' });
              if (openingCockpit) return sendJson(res, 409, { error: '正在打开 Cockpit，请稍候' });
              const reauth = body.target === 'cockpit-reauth';
              if (reauth) {
                const { email } = body;
                const result = app.health.result;
                if (!result || typeof email !== 'string' || !/^[^\s@\x00-\x1f]+@[^\s@\x00-\x1f]+\.[^\s@\x00-\x1f]+$/.test(email) ||
                    !(result.revoked.includes(email) || result.unknown.some((item) => item.email === email))) {
                  return sendJson(res, 409, { error: '请重新检查，并从需处理的账号中选择有效邮箱' });
                }
              }
              openingCockpit = true;
              let copied = false;
              try {
                if (reauth) {
                  await app.setClipboard(body.email);
                  copied = true;
                }
                await app.openCockpit(app.cockpitExe);
              } catch {
                if (reauth && !copied) return sendJson(res, 500, { error: '邮箱复制失败，请重试或手动复制后点击「在 Cockpit 中核对」' });
                return sendJson(res, 500, { error: (copied ? '邮箱已复制，' : '') + '无法打开 Cockpit Tools，请手动打开' });
              } finally {
                openingCockpit = false;
              }
            } else if (body.target === 'link') {
              const account = runner.current ? runner.current.account : null;
              if (!account || !account.authUrl) return sendJson(res, 400, { error: '当前账号没有可用的授权链接' });
              openExternal(account.authUrl);
            } else return sendJson(res, 400, { error: 'unknown open target' });
            return sendJson(res, 200, { ok: true });
          }
          default:
            return sendJson(res, 404, { error: 'not found' });
        }
      }

      return sendJson(res, 404, { error: 'not found' });
    } catch (err) {
      return sendJson(res, 500, { error: err.message || String(err) });
    }
  };
}

function pick(object, keys) {
  const out = {};
  for (const key of keys) out[key] = object[key];
  return out;
}

async function startServer(app, { port = 0, host = '127.0.0.1' } = {}) {
  const server = http.createServer(createRequestHandler(app));
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, resolve);
  });
  const actualPort = server.address().port;
  app.baseUrl = `http://127.0.0.1:${actualPort}`;
  return {
    server,
    port: actualPort,
    url: `${app.baseUrl}/#t=${app.apiToken}`,
    close: () =>
      new Promise((resolve) => {
        app.stopHealthChecks();
        if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

function main() {
  let resolved;
  try {
    resolved = resolveDataDir();
  } catch (err) {
    console.error(`启动失败：${err.message}`);
    process.exit(1);
  }
  const app = createApp({ toolDir: resolved.dir });
  const port = Number(process.env.COCKPIT_LOADER_UI_PORT || 0);
  const lockFile = path.join(resolved.dir, '.cockpit-loader.lock');
  startServer(app, { port })
    .then(async (ui) => {
      let lock;
      try {
        lock = acquireInstanceLock(lockFile, { url: ui.url });
      } catch (err) {
        await ui.close();
        throw err;
      }
      if (!lock.acquired) {
        await ui.close();
        const existingUrl = lock.existing && isLocalUiUrl(lock.existing.url) ? lock.existing.url : '';
        console.log('');
        console.log('  Cockpit Tools 上号器 已经在运行。');
        if (existingUrl) console.log(`  界面地址：${existingUrl}`);
        console.log('');
        if (existingUrl && !process.argv.includes('--no-open')) openExternal(existingUrl);
        return;
      }
      process.once('exit', lock.release);
      app.startHealthChecks();
      console.log('');
      console.log('  Cockpit Tools 上号器 已启动');
      console.log(`  界面地址：${ui.url}`);
      console.log(`  数据目录：${resolved.dir}${resolved.notice ? `（${resolved.notice}）` : ''}`);
      console.log('  请保持这个窗口开着；关闭窗口即退出工具。');
      console.log('');
      if (!process.argv.includes('--no-open')) openExternal(ui.url);
      void app.refreshCockpitAccounts();
      void browserLib.cleanupStaleProfiles().catch(() => {});
    })
    .catch((err) => {
      console.error(`启动失败：${err.message}`);
      process.exit(1);
    });
}

module.exports = {
  createApp,
  startServer,
  pushToCockpit,
  CONSTANTS,
  DEFAULT_SETTINGS,
  exchangeTokens,
  probeTokenEndpoint,
  setClipboard,
  openExternal,
  resolveDataDir,
  acquireInstanceLock,
};

if (require.main === module) main();
