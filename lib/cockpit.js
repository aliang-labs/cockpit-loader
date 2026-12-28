'use strict';

// 与 Cockpit Tools 对接的三件事：
// 1) 读它的账号库，判断账号是否“已在库中”——1.6.3 起账号文件是加密的，只能走它自带的命令行工具；
// 2) 把登录结果通过深链接直接推进去（cockpit-tools://import），不用手工复制粘贴；
// 3) 从它的日志里核对这一批到底保存了几个账号。

const { execFile, spawn } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');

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
function parseAccountList(text) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return [];
  }
  const list = Array.isArray(parsed) ? parsed : parsed && Array.isArray(parsed.accounts) ? parsed.accounts : [];
  const out = [];
  for (const item of list) {
    if (!item || typeof item !== 'object') continue;
    out.push({
      id: typeof item.id === 'string' ? item.id : '',
      email: typeof item.email === 'string' ? item.email : '',
      planType: typeof item.plan === 'string' ? item.plan : '',
    });
  }
  return out;
}

function listAccounts({ cockpitExe, timeoutMs = 20000 }) {
  const cli = path.join(path.dirname(cockpitExe), 'cockpit-cli-bundled.exe');
  return new Promise((resolve, reject) => {
    execFile(
      cli,
      ['--json', 'list', 'codex'],
      { windowsHide: true, timeout: timeoutMs, encoding: 'utf8', maxBuffer: 4 * 1024 * 1024 },
      (err, stdout) => {
        if (err) return reject(new Error(`读取 Cockpit 账号库失败：${err.message}`));
        resolve(parseAccountList(stdout));
      },
    );
  });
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

// since 之后 Cockpit 保存账号的次数（时间戳列表）。跨过午夜时 since 和 now 可能落在两个文件里。
function readSavedAccounts({ dataDir, since, now = new Date() }) {
  const saved = [];
  const logsDir = path.join(dataDir, 'logs');
  const sinceStamp = localStamp(since);
  const untilDay = localStamp(now).slice(0, 10);
  let names;
  try {
    names = fs.readdirSync(logsDir);
  } catch {
    return saved;
  }
  for (const name of names) {
    const match = /^app\.log\.(\d{4}-\d{2}-\d{2})$/.exec(name);
    // 跨过午夜时日期比较按字符串比，格式固定为 YYYY-MM-DD，所以直接比就行
    if (!match || match[1] < sinceStamp.slice(0, 10) || match[1] > untilDay) continue;
    let text;
    try {
      text = fs.readFileSync(path.join(logsDir, name), 'utf8');
    } catch {
      continue;
    }
    for (const line of text.split('\n')) {
      const hit = SAVED_LINE.exec(line);
      if (hit && hit[1] >= sinceStamp) saved.push(hit[1]);
    }
  }
  return saved;
}

module.exports = { buildImportDeepLink, sendImportDeepLink, parseAccountList, listAccounts, readSavedAccounts };
