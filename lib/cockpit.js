'use strict';

// 与 Cockpit Tools 对接：
// 1) 读它的账号库，判断账号是否“已在库中”——1.6.3 起账号文件是加密的，只能走它自带的命令行工具；
// 2) 把登录结果通过深链接直接推进去（cockpit-tools://import），不用手工复制粘贴；
// 3) 从它的日志里核对这一批到底保存了几个账号；
// 4) 只读检查 Cockpit 报告的授权与额度状态；
// 5) 按用户设置，由 Cockpit 为默认实例的个人账号按需续期。

const { execFile, spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { StringDecoder } = require('node:string_decoder');

// Cockpit 收到这个链接后会自己来取 import_url 指向的 JSON 并逐个导入，不弹对话框
// （源码 src/hooks/useProviderAccountsPage.ts 的 runExternalProviderImport：Codex 平台只要带了
// token 或 import_url 就直接导入）。链接里只放一个取包地址，不受命令行长度限制。
function buildImportDeepLink(bundleUrl) {
  return `cockpit-tools://import?${new URLSearchParams({ provider: 'codex', import_url: bundleUrl })}`;
}

// 把链接直接作为启动参数交给 cockpit-tools.exe：它已经在运行时会把参数转交给那个实例（单实例），
// 没在运行时按启动参数处理。两种情况都不需要用户再点任何东西。
function sendImportDeepLink({ cockpitExe, link }) {
  return new Promise((resolve, reject) => {
    const child = spawn(cockpitExe, [link], { detached: true, stdio: 'ignore', windowsHide: true });
    child.once('error', reject);
    child.once('spawn', () => {
      child.unref();
      resolve();
    });
  });
}

// cockpit-cli-bundled.exe --json list codex 输出 [{ id, email, plan, tags }]，这里只留用得到的字段
function parseAccountList(text, strict = false) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    if (strict) throw new Error('Cockpit 账号列表无法解析');
    return [];
  }
  const list = Array.isArray(parsed) ? parsed : parsed?.accounts;
  if (!Array.isArray(list)) {
    if (strict) throw new Error('Cockpit 账号列表格式不正确');
    return [];
  }
  const out = [];
  for (const item of list) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      if (strict) throw new Error('Cockpit 账号列表包含无效记录');
      continue;
    }
    out.push({
      id: typeof item.id === 'string' ? item.id : '',
      email: typeof item.email === 'string' ? item.email : '',
      planType: typeof item.plan === 'string' ? item.plan : '',
    });
  }
  return out;
}

function readCli({ cockpitExe, timeoutMs = 20000 }, args) {
  const cli = path.join(path.dirname(cockpitExe), 'cockpit-cli-bundled.exe');
  return new Promise((resolve, reject) => {
    execFile(
      cli,
      ['--json', ...args],
      { windowsHide: true, timeout: timeoutMs, encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 },
      (err, stdout) => {
        if (err) return reject(new Error('读取 Cockpit 数据失败，请确认 Cockpit Tools 已打开'));
        resolve(stdout);
      },
    );
  });
}

async function listAccounts(options) {
  return parseAccountList(await readCli(options, ['list', 'codex']), true);
}

// Cockpit 1.7.1 在联网刷新额度时自行判断是否需要续期。CLI 不报告令牌是否发生轮换。
async function renewDefaultAccount(options) {
  const read = options.read || ((args) => readCli(options, args));
  const binding = async () => JSON.parse(await read(['account', 'codex-status'])).boundAccountId;
  const review = { status: 'review', message: '无法确认刷新结果，请在 Cockpit 核对默认账号的授权和网络状态。' };
  try {
    const id = await binding();
    if (id === '__api_service__') return { status: 'service', message: '默认实例使用 API 服务。切回个人账号后，下次执行时会重新判断。' };
    if (typeof id !== 'string' || !/^codex_[0-9a-f]{32}$/.test(id)) {
      return { status: 'unbound', message: '默认实例未绑定可识别的个人账号。' };
    }
    const query = ['account', 'quota', 'codex', id];
    function availableAt(data) {
      if (data.platform !== 'codex' || data.accountId !== id || data.quota?.status !== 'available') return 0;
      const at = data.quota.updatedAt;
      return Number.isSafeInteger(at) && at > 0 && at <= Math.floor(Date.now() / 1000) ? at : 0;
    }
    const previous = availableAt(JSON.parse(await read(query)));
    if (!previous) return { status: 'review', message: '默认账号状态异常或没有可用缓存，已跳过，请在 Cockpit 核对。' };
    if (await binding() !== id || (options.isEnabled && !options.isEnabled())) {
      return { status: 'skipped', message: '检查期间默认实例的绑定或设置发生了变化。' };
    }
    const started = Math.floor(Date.now() / 1000);
    const updated = availableAt(JSON.parse(await read([...query, '--refresh'])));
    if (updated < started || updated <= previous) return review;
    return { status: 'updated', message: '默认账号额度已刷新，令牌由 Cockpit 按需续期。' };
  } catch {
    return review;
  }
}

// 只读本地缓存。额度为零或读取失败都不能证明授权已失效。
async function scanAccountHealth(options) {
  const read = options.read || ((args) => readCli(options, args));
  const accounts = parseAccountList(await read(['list', 'codex']), true);
  const revoked = [];
  const unknown = [];
  let oldestCacheAt = null;
  for (const [index, account] of accounts.entries()) {
    const email = account.email || `账号 #${index + 1}`;
    if (!account.id || account.id.startsWith('-')) {
      unknown.push({ email, reason: '缺少有效的账号 ID' });
      continue;
    }
    try {
      const data = JSON.parse(await read(['account', 'quota', 'codex', account.id]));
      if (data.accountId && data.accountId !== account.id) throw new Error('账号不匹配');
      const { status, updatedAt } = data.quota || {};
      const cachedAt = updatedAt * 1000;
      const validTime = Number.isSafeInteger(updatedAt) && cachedAt > 0 && cachedAt <= Date.now();
      if (validTime && (!oldestCacheAt || cachedAt < oldestCacheAt)) oldestCacheAt = cachedAt;
      if (['token_revoked', 'token_invalidated', 'refresh_token_invalidated'].includes(status)) revoked.push(email);
      else if (status === 'stale') unknown.push({ email, reason: '上次查询失败，仅有缓存' });
      else if (status === 'failed') unknown.push({ email, reason: '额度查询失败' });
      else if (status === 'unavailable') unknown.push({ email, reason: '暂无额度数据' });
      else if (status !== 'available') unknown.push({ email, reason: '无法识别额度状态' });
      else if (!validTime) unknown.push({ email, reason: '无法确认缓存更新时间' });
      else if (Date.now() - cachedAt >= 3600000) unknown.push({ email, reason: '缓存已超过一小时，请在 Cockpit 刷新后核对' });
    } catch {
      unknown.push({ email, reason: '无法读取该账号的额度信息' });
    }
  }
  return { total: accounts.length, revoked, unknown, oldestCacheAt };
}

// Cockpit 每保存一个账号会记一行“2026-12-19T19:18:41.672951+08:00  INFO Codex 账号已保存: email=…”。
// 日志文件名形如 app.log.2026-12-19，行首时间戳是本地时间，邮箱是打码的，所以只按条数核对。
const SAVED_LINE = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})\S*\s+\w+\s+Codex 账号已保存: email=/;

function localStamp(date) {
  const pad = (n) => String(n).padStart(2, '0');
  return (
    `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
    `T${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
  );
}

const SAVED_LOG_NAME = /^app\.log\.\d{4}-\d{2}-\d{2}$/;

function savedLogNames(logsDir) {
  try {
    return fs.readdirSync(logsDir).filter((name) => SAVED_LOG_NAME.test(name));
  } catch {
    return [];
  }
}

// since 之后 Cockpit 保存账号的次数（时间戳列表）。跨过午夜时 since 和 now 可能落在两个文件里。
function readSavedAccounts({ dataDir, since, now = new Date() }) {
  const saved = [];
  const logsDir = path.join(dataDir, 'logs');
  const sinceStamp = localStamp(since);
  const untilDay = localStamp(now).slice(0, 10);
  for (const name of savedLogNames(logsDir)) {
    const match = /^app\.log\.(\d{4}-\d{2}-\d{2})$/.exec(name);
    // 跨过午夜时日期比较按字符串比，格式固定为 YYYY-MM-DD，所以直接比就行
    if (!match || match[1] < sinceStamp.slice(0, 10) || match[1] > untilDay) continue;
    let text;
    try {
      text = fs.readFileSync(path.join(logsDir, name), 'utf8');
    } catch {
      continue;
    }
    for (const line of text.split(/\r?\n/)) {
      const hit = SAVED_LINE.exec(line);
      if (hit && hit[1] >= sinceStamp) saved.push(hit[1]);
    }
  }
  return saved;
}

// 推送前先给现有日志记下字节偏移，之后每次只读新增的部分。
// 这样既不用每 300ms 重读整个日志，也不会把推送前同一秒写下的旧保存记录算进来。
function createSavedLogTail(dataDir) {
  const logsDir = path.join(dataDir, 'logs');
  const files = new Map();

  const captureBaseline = () => {
    files.clear();
    for (const name of savedLogNames(logsDir)) {
      try {
        files.set(name, {
          offset: fs.statSync(path.join(logsDir, name)).size,
          partial: '',
          decoder: new StringDecoder('utf8'),
        });
      } catch {
        // 文件刚好被轮转走，忽略
      }
    }
  };

  const readNew = () => {
    const saved = [];
    for (const name of savedLogNames(logsDir)) {
      const file = path.join(logsDir, name);
      let entry = files.get(name);
      if (!entry) {
        // 推送后才出现的新日志文件（例如跨过午夜）从头开始读
        entry = { offset: 0, partial: '', decoder: new StringDecoder('utf8') };
        files.set(name, entry);
      }
      let stat;
      try {
        stat = fs.statSync(file);
      } catch {
        continue;
      }
      if (stat.size < entry.offset) {
        // 日志被截断或重建
        entry.offset = 0;
        entry.partial = '';
        entry.decoder = new StringDecoder('utf8');
      }
      if (stat.size === entry.offset) continue;
      const length = stat.size - entry.offset;
      let chunk;
      let fd;
      try {
        fd = fs.openSync(file, 'r');
        chunk = Buffer.alloc(length);
        const bytes = fs.readSync(fd, chunk, 0, length, entry.offset);
        if (bytes <= 0) continue;
        chunk = chunk.subarray(0, bytes);
        entry.offset += bytes;
      } catch {
        continue;
      } finally {
        if (fd !== undefined) {
          try {
            fs.closeSync(fd);
          } catch {
            // 忽略关闭失败
          }
        }
      }
      // 用 StringDecoder 接住被分块读取截断的 UTF-8 字符，否则日志里的中文会解码失败导致漏数
      const lines = (entry.partial + entry.decoder.write(chunk)).split(/\r?\n/);
      entry.partial = lines.pop() || '';
      for (const line of lines) {
        const hit = SAVED_LINE.exec(line);
        if (hit) saved.push(hit[1]);
      }
    }
    return saved;
  };

  captureBaseline();
  return { readNew };
}

module.exports = {
  buildImportDeepLink,
  sendImportDeepLink,
  parseAccountList,
  listAccounts,
  scanAccountHealth,
  renewDefaultAccount,
  readSavedAccounts,
  createSavedLogTail,
};
