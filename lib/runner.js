'use strict';

// 队列调度：逐个账号走 官方 OAuth 登录 → 换取令牌 → 生成交给 Cockpit Tools 的导入文件。
// 具体“怎么开浏览器 / 怎么换令牌 / 怎么写文件”由 deps 注入，方便测试时替换。

const { EventEmitter } = require('node:events');
const os = require('node:os');
const path = require('node:path');

const {
  base32ToBuffer,
  buildAuthUrl,
  createPkce,
  parseCallbackUrl,
  randomToken,
  summarizeTokens,
  totpStatus,
} = require('./core');

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const OUTCOME_LABEL = {
  success: '成功',
  mismatch: '账号不符',
  unverified: '无法核对',
  failed: '失败',
  cancelled: '已取消',
};

class Runner extends EventEmitter {
  constructor(deps) {
    super();
    this.deps = deps;
    this.accounts = [];
    this.running = false;
    this.pauseRequested = false;
    this.stopRequested = false;
    this.current = null;
    this.listeners = new Map();
  }

  // ---------------- 队列管理 ----------------

  makeAccount(item) {
    let secretBuffer = null;
    let secretWarning = item.secretWarning || null;
    if (item.secret) {
      try {
        secretBuffer = base32ToBuffer(item.secret);
      } catch (err) {
        secretWarning = err.message;
      }
    }
    return {
      id: randomToken(8),
      line: item.line || 0,
      email: item.email,
      password: item.password,
      secretBuffer,
      secretWarning,
      status: 'pending',
      error: null,
      note: '',
      inCockpit: false,
      result: null,
      authUrl: null,
      startedAt: null,
      finishedAt: null,
    };
  }

  addAccounts(parsed) {
    let added = 0;
    for (const item of parsed) {
      const key = item.email.toLowerCase();
      const index = this.accounts.findIndex((a) => a.email.toLowerCase() === key);
      if (index === -1) {
        this.accounts.push(this.makeAccount(item));
        added += 1;
        continue;
      }
      const existing = this.accounts[index];
      // 正在排队或正在上号的不重复加入；已经结束的账号（例如授权异常要重登）按新卡密重新排队
      if (existing.status === 'pending' || existing.status === 'in_progress') continue;
      this.accounts[index] = this.makeAccount(item);
      added += 1;
    }
    this.refreshCockpitFlags();
    this.emit('change');
    return added;
  }

  findAccount(id) {
    return this.accounts.find((a) => a.id === id) || null;
  }

  isCurrent(id) {
    return Boolean(this.current && this.current.account.id === id);
  }

  removeAccount(id) {
    if (this.isCurrent(id)) return false;
    const before = this.accounts.length;
    this.accounts = this.accounts.filter((a) => a.id !== id);
    this.emit('change');
    return this.accounts.length !== before;
  }

  clearFinished() {
    this.accounts = this.accounts.filter((a) => a.status === 'pending' || this.isCurrent(a.id));
    this.emit('change');
  }

  clearAll() {
    if (this.running) return false;
    this.accounts = [];
    this.emit('change');
    return true;
  }

  retryAccount(id) {
    const account = this.findAccount(id);
    if (!account || this.isCurrent(id) || this.running) return false;
    account.status = 'pending';
    account.error = null;
    account.result = null;
    account.note = '等待重新登录';
    account.authUrl = null;
    account.startedAt = null;
    account.finishedAt = null;
    this.emit('change');
    return true;
  }

  refreshCockpitFlags() {
    const emails = this.deps.cockpitEmails();
    for (const account of this.accounts) {
      account.inCockpit = emails.has(account.email.toLowerCase());
    }
    this.emit('change');
  }

  // ---------------- 运行控制 ----------------

  async start() {
    if (this.running) return { ok: false, error: '正在运行中' };
    this.refreshCockpitFlags();
    const skipEnabled = this.deps.settings.skipIfInCockpit;
    for (const account of this.accounts) {
      if (account.status === 'pending' && skipEnabled && account.inCockpit) {
        account.status = 'skipped';
        account.note = '已在 Cockpit Tools 账号库中，自动跳过（点“重试”可强制重新登录）';
      }
    }
    if (!this.accounts.some((a) => a.status === 'pending')) {
      this.emit('change');
      return { ok: false, error: '队列里没有需要上号的账号' };
    }
    this.running = true;
    this.pauseRequested = false;
    this.stopRequested = false;
    this.emit('started');
    this.emit('change');
    this.loop().catch((err) => {
      this.deps.log(`队列运行出错：${err.message}`);
      this.running = false;
      this.current = null;
      this.emit('change');
    });
    return { ok: true };
  }

  requestPause() {
    if (!this.running) return;
    this.pauseRequested = true;
    this.emit('change');
  }

  requestStop() {
    if (!this.running) return;
    this.stopRequested = true;
    if (this.current) this.signal(this.current.token, 'stop');
    this.emit('change');
  }

  async loop() {
    try {
      for (;;) {
        if (this.stopRequested || this.pauseRequested) break;
        const next = this.accounts.find((a) => a.status === 'pending');
        if (!next) break;
        await this.runAccount(next);
        if (!this.stopRequested) await sleep(800);
      }
    } finally {
      const summary = {};
      for (const account of this.accounts) summary[account.status] = (summary[account.status] || 0) + 1;
      const parts = Object.entries(summary).filter(([k]) => k !== 'pending').map(([k, v]) => `${OUTCOME_LABEL[k] || k} ${v}`);
      this.deps.log(`本轮结束：${parts.join('，') || '无'}`);
      this.running = false;
      this.current = null;
      this.emit('change');
      this.emit('finished', summary);
    }
  }

  async runAccount(account) {
    const deps = this.deps;
    const settings = deps.settings;
    const token = {};
    Object.assign(account, {
      status: 'in_progress',
      error: null,
      result: null,
      note: '准备中',
      authUrl: null,
      startedAt: Date.now(),
      finishedAt: null,
    });
    this.emit('change');

    let callback = null;
    let browser = null;
    let stopAutofill = null;
    try {
      const { verifier, challenge } = createPkce();
      const state = randomToken(32);
      callback = await deps.startCallback({ preferredPort: settings.callbackPort, state });
      callback.onResult((result) => this.signal(token, result.ok ? 'callback' : 'callbackError', result));
      const authUrl = buildAuthUrl({
        authorizeUrl: deps.constants.authorizeUrl,
        clientId: deps.constants.clientId,
        redirectUri: callback.redirectUri,
        scope: deps.constants.scope,
        challenge,
        state,
        originator: deps.constants.originator,
      });
      this.current = { account, state, token, verifier, redirectUri: callback.redirectUri };
      account.authUrl = authUrl;

      if (settings.browserMode !== 'manual') {
        try {
          browser = await deps.launchBrowser({
            url: authUrl,
            profileDir: path.join(os.tmpdir(), 'cockpit-loader', `profile-${account.id}`),
          });
          browser.exited.then(() => this.signal(token, 'browser-closed'));
          account.note = settings.autofill ? '浏览器已打开，正在自动填写…' : '浏览器已打开，请在窗口里手动填写';
          if (settings.autofill) {
            stopAutofill = deps.startAutofill({
              debuggingPort: browser.debuggingPort,
              account,
              allowedHosts: settings.allowedHosts,
              isFinished: () => account.status !== 'in_progress',
              report: (note) => {
                // 提交动作一定记进日志：回调有时比这条提示来得还快，不能因为状态已变就丢掉
                if (/并提交$/.test(note)) deps.log(`${account.email}：${note}`);
                if (account.status !== 'in_progress') return;
                account.note = note;
                this.emit('change');
              },
            });
          }
        } catch (err) {
          deps.log(`账号 ${account.email} 的浏览器没能启动：${err.message}`);
          account.note = `浏览器没能自动打开（${err.message}），请点“打开授权链接”手动完成`;
        }
      } else {
        account.note = '请点“打开授权链接”完成登录，完成后把跳转得到的链接粘贴到下方';
      }
      this.emit('change');
      deps.log(`开始上号：${account.email}`);

      const minutes = Number(settings.timeoutMinutes) || 5;
      const timeoutMs = Math.max(1000, minutes * 60 * 1000);
      const timeoutLabel = minutes >= 1 ? `${minutes} 分钟` : `${Math.round(minutes * 60)} 秒`;
      let outcome = await this.waitFor(token, ['callback', 'callbackError', 'browser-closed', 'stop'], timeoutMs);
      // 回调请求可能比浏览器退出事件晚到一点
      if (outcome.type === 'browser-closed') {
        const grace = await this.waitFor(token, ['callback'], 1500);
        if (grace.type === 'callback') outcome = grace;
      }

      if (outcome.type === 'callback') {
        // 回调一到就停掉自动填充，免得它把“正在换取令牌”的提示盖掉
        if (stopAutofill) {
          stopAutofill();
          stopAutofill = null;
        }
        account.note = '已收到授权，正在换取登录令牌…';
        this.emit('change');
        let tokens;
        try {
          tokens = await deps.exchange({ code: outcome.payload.code, codeVerifier: verifier, redirectUri: callback.redirectUri });
        } catch (err) {
          account.status = 'failed';
          account.error = `换取令牌失败：${err.message}`;
        }
        if (tokens) {
          const summary = summarizeTokens(tokens);
          account.result = deps.writeResult({ account, tokens, summary });
          if (account.result.unverified) {
            account.status = 'unverified';
            account.error = '令牌里没有邮箱信息，无法核对授权账号；令牌已单独保存，未加入导入文件';
          } else if (account.result.mismatch) {
            account.status = 'mismatch';
            account.error = `授权回来的账号是 ${account.result.authorizedEmail}，和队列里的不一致；令牌已单独保存，未加入导入文件`;
          } else {
            account.status = 'success';
            account.note = `上号成功${summary.planType ? `（${summary.planType}）` : ''}，稍后自动推送到 Cockpit`;
            account.inCockpit = false;
          }
        }
      } else if (outcome.type === 'callbackError') {
        account.status = 'failed';
        account.error = outcome.payload.error;
      } else if (outcome.type === 'browser-closed') {
        account.status = 'cancelled';
        account.error = '浏览器窗口在授权完成前被关闭';
      } else if (outcome.type === 'stop') {
        account.status = 'cancelled';
        account.error = '已手动停止';
      } else {
        account.status = 'failed';
        account.error = `超过 ${timeoutLabel} 没有完成授权`;
      }
    } catch (err) {
      account.status = 'failed';
      account.error = err.message || String(err);
    } finally {
      account.finishedAt = Date.now();
      if (stopAutofill) {
        try {
          stopAutofill();
        } catch {
          // 清理失败不影响队列继续
        }
      }
      if (browser) {
        try {
          await deps.closeBrowser(browser);
        } catch (err) {
          deps.log(`关闭浏览器失败：${err.message || err}`);
        }
      }
      if (callback) {
        try {
          await callback.close();
        } catch (err) {
          deps.log(`关闭回调服务失败：${err.message || err}`);
        }
      }
      this.listeners.delete(token);
      if (this.current && this.current.account === account) this.current = null;
      deps.log(`结束 ${account.email}：${OUTCOME_LABEL[account.status] || account.status}${account.error ? `（${account.error}）` : ''}`);
      this.emit('change');
    }
  }

  waitFor(token, types, timeoutMs) {
    return new Promise((resolve) => {
      let timer;
      const entry = {
        types,
        resolve: (value) => {
          clearTimeout(timer);
          resolve(value);
        },
      };
      timer = setTimeout(() => {
        this.removeWaiter(token, entry);
        resolve({ type: 'timeout' });
      }, timeoutMs);
      let set = this.listeners.get(token);
      if (!set) {
        set = new Set();
        this.listeners.set(token, set);
      }
      set.add(entry);
    });
  }

  removeWaiter(token, entry) {
    const set = this.listeners.get(token);
    if (!set) return;
    set.delete(entry);
    if (!set.size) this.listeners.delete(token);
  }

  signal(token, type, payload) {
    const set = this.listeners.get(token);
    if (!set) return;
    for (const entry of [...set]) {
      if (!entry.types.includes(type)) continue;
      set.delete(entry);
      entry.resolve({ type, payload });
    }
    if (!set.size) this.listeners.delete(token);
  }

  // 浏览器没能跳回本机时，把地址栏里的回调链接粘过来
  submitCallback(text) {
    const current = this.current;
    if (!current || !this.running) return { ok: false, error: '当前没有正在上号的账号' };
    let code;
    try {
      code = parseCallbackUrl(text, current.state);
    } catch (err) {
      return { ok: false, error: err.message };
    }
    this.signal(current.token, 'callback', { ok: true, code });
    return { ok: true };
  }

  // 给界面看的状态：不带密码
  snapshot() {
    const now = Date.now();
    return this.accounts.map((a) => ({
      id: a.id,
      line: a.line,
      email: a.email,
      hasSecret: Boolean(a.secretBuffer),
      secretWarning: a.secretWarning,
      status: a.status,
      error: a.error,
      note: a.note,
      inCockpit: a.inCockpit,
      result: a.result,
      authUrl: a.status === 'in_progress' ? a.authUrl : null,
      totp: a.secretBuffer && (a.status === 'pending' || a.status === 'in_progress') ? totpStatus(a.secretBuffer, now) : null,
      startedAt: a.startedAt,
      finishedAt: a.finishedAt,
    }));
  }
}

module.exports = { Runner };
