'use strict';

// 端到端：用本机真实浏览器（无头模式）对着模拟登录站走完整流程。
// 不碰真实 OpenAI，不碰真实 Cockpit 账号库，不写用户剪贴板。

const test = require('node:test');
const assert = require('node:assert');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');

const { startMockLogin } = require('./mock-login');
const browserLib = require('../lib/browser');

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function pollUntil(read, isDone, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    last = await read();
    if (await isDone(last)) return last;
    await sleep(120);
  }
  throw new Error(`等待超时：${label}（最后状态：${JSON.stringify(last).slice(0, 600)}）`);
}

function makeToolDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cl-e2e-'));
  fs.mkdirSync(path.join(dir, 'public'));
  fs.copyFileSync(path.join(__dirname, '..', 'public', 'index.html'), path.join(dir, 'public', 'index.html'));
  return dir;
}

// 只数浏览器进程，避免这条查询命令自己的命令行里带了关键字而被算进去
function countLoaderBrowserProcesses() {
  if (process.platform !== 'win32') return 0;
  const out = execFileSync(
    'powershell.exe',
    [
      '-NoProfile',
      '-Command',
      "@(Get-CimInstance Win32_Process -Filter \"Name='chrome.exe' OR Name='msedge.exe' OR Name='brave.exe'\" | Where-Object { $_.CommandLine -like '*cockpit-loader*' }).Count",
    ],
    { encoding: 'utf8' },
  );
  return Number(out.trim()) || 0;
}

async function startApp(mock, settings) {
  process.env.COCKPIT_LOADER_AUTHORIZE_URL = mock.authorizeUrl;
  process.env.COCKPIT_LOADER_TOKEN_URL = mock.tokenUrl;
  delete require.cache[require.resolve('../server')];
  const { createApp, startServer } = require('../server');
  const toolDir = makeToolDir();
  const app = createApp({
    toolDir,
    skipSettingsFile: true,
    skipCockpitLookup: true,
    cockpitDataDir: path.join(toolDir, 'no-cockpit'),
    settings,
  });
  const ui = await startServer(app, { port: 0 });
  const call = (pathname, body) =>
    fetch(`http://127.0.0.1:${ui.port}${pathname}`, {
      method: body === undefined ? 'GET' : 'POST',
      headers: { authorization: `Bearer ${app.apiToken}`, 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    }).then((res) => res.json());
  return {
    app,
    toolDir,
    port: ui.port,
    url: ui.url,
    call,
    close: async () => {
      app.runner.requestStop();
      await pollUntil(async () => app.runner.running, (running) => !running, 15000, '运行结束').catch(() => {});
      await ui.close();
      await new Promise((resolve) => setTimeout(resolve, 300));
      fs.rmSync(toolDir, { recursive: true, force: true });
    },
  };
}

test('无头浏览器端到端：自动填表 → 回调 → 换令牌 → 生成导入文件', { timeout: 240000 }, async (t) => {
  const browsers = browserLib.detectBrowsers();
  if (!browsers.length) return t.skip('没有找到 Chrome / Edge');
  if (process.platform !== 'win32') return t.skip('只在 Windows 上跑');

  const mock = await startMockLogin();
  const harness = await startApp(mock, {
    browserId: browsers[0].id,
    browserMode: 'auto',
    autofill: true,
    proxyMode: 'none',
    timeoutMinutes: 2,
    skipIfInCockpit: false,
    headless: true,
    allowedHosts: ['127.0.0.1'],
    callbackPort: 0,
  });
  const notes = new Set();
  try {
    // 与真实发货格式一致：邮箱----密码----密钥，密钥不带 2FA 标记，每个账号一行
    const added = await harness.call('/api/accounts', {
      text: '=== 卡密内容 ===\nalice@example.com----pw-alice-123!----JBSWY3DPEHPK3PXP\n=== 卡密内容 ===\nbob@example.com----pw-bob-456----KRSXG5CTMVRXEZLU',
    });
    assert.equal(added.added, 2);
    assert.deepEqual(added.errors, []);

    const started = await harness.call('/api/queue', { action: 'start' });
    assert.equal(started.ok, true);

    const state = await pollUntil(
      () => harness.call('/api/state'),
      (s) => {
        s.accounts.forEach((a) => a.note && notes.add(a.note));
        return !s.running;
      },
      150000,
      '两个账号都走完',
    );

    assert.equal(state.accounts[0].status, 'success', state.accounts[0].error);
    assert.equal(state.accounts[0].error, null);
    assert.equal(state.accounts[0].result.planType, 'plus');
    assert.equal(state.accounts[1].status, 'mismatch');
    assert.match(state.accounts[1].error, /carol@example\.com/);
    assert.equal(state.importedCount, 1);

    // 自动填充确实填了三类内容（没有人在操作这个无头窗口）
    const steps = mock.hits.steps;
    assert.ok(steps.some((s) => s.step === 'email' && s.value === 'alice@example.com'));
    assert.ok(steps.some((s) => s.step === 'password' && s.value === 'pw-alice-123!'));
    assert.ok(steps.some((s) => s.step === 'otp' && /^\d{6}$/.test(s.value)));
    assert.ok(steps.some((s) => s.step === 'email' && s.value === 'bob@example.com'));
    assert.deepEqual(mock.hits.wrongPassword, []);
    assert.ok(mock.hits.wrongOtp.length <= 2, `错误动态码次数：${mock.hits.wrongOtp.length}`);
    assert.equal(mock.hits.completed.length, 2);
    const logText = state.log.map((entry) => entry.message).join('\n');
    assert.match(logText, /alice@example\.com：已自动填写邮箱并提交/);
    assert.match(logText, /alice@example\.com：已自动填写密码并提交/);
    assert.match(logText, /alice@example\.com：已自动填写动态码并提交/);
    assert.match(logText, /bob@example\.com：已自动填写动态码并提交/);

    // 授权链接与令牌交换用的都是官方参数
    assert.equal(mock.hits.authorize.length, 2);
    for (const authorize of mock.hits.authorize) {
      assert.match(authorize.redirect_uri, /^http:\/\/localhost:\d+\/auth\/callback$/);
      assert.equal(authorize.client_id, 'app_EMoamEEZ73f0CkXaXp7hrann');
      assert.equal(authorize.code_challenge_method, 'S256');
      assert.equal(authorize.code_challenge.length, 43);
      assert.ok(authorize.state);
    }
    assert.equal(mock.hits.tokenRequests.length, 2);
    for (const request of mock.hits.tokenRequests) {
      assert.equal(request.grantType, 'authorization_code');
      assert.equal(request.clientId, 'app_EMoamEEZ73f0CkXaXp7hrann');
      assert.equal(request.verifierOk, true);
      assert.match(request.redirectUri, /^http:\/\/localhost:\d+\/auth\/callback$/);
    }

    // 导入文件：成功账号汇总，账号不符的单独放
    assert.deepEqual(fs.readdirSync(state.runDir).sort(), [
      '01_alice@example.com.json',
      '02_bob@example.com.账号不符.json',
      'cockpit-import-all.json',
    ]);
    const single = JSON.parse(fs.readFileSync(path.join(state.runDir, '01_alice@example.com.json'), 'utf8'));
    assert.equal(single.auth_mode, 'chatgpt');
    assert.equal(single.OPENAI_API_KEY, null);
    assert.equal(single.tokens.account_id, 'acct-alice');
    assert.match(single.tokens.id_token, /^eyJ/);
    assert.match(single.tokens.access_token, /^eyJ/);
    assert.match(single.tokens.refresh_token, /^rt-/);
    assert.ok(!Number.isNaN(Date.parse(single.last_refresh)));
    const combined = JSON.parse(fs.readFileSync(path.join(state.runDir, 'cockpit-import-all.json'), 'utf8'));
    assert.equal(Array.isArray(combined), true);
    assert.equal(combined.length, 1);
    assert.deepEqual(combined[0].tokens.account_id, 'acct-alice');
    assert.equal(JSON.stringify(combined).includes('acct-carol'), false);

    // 临时浏览器配置清理干净，没有残留的浏览器进程
    const leftover = await pollUntil(
      () => countLoaderBrowserProcesses(),
      (count) => count === 0,
      15000,
      '浏览器进程退出',
    );
    assert.equal(leftover, 0);
    const profileRoot = path.join(os.tmpdir(), 'cockpit-loader');
    assert.equal(fs.existsSync(profileRoot) && fs.readdirSync(profileRoot).length > 0, false);
  } finally {
    await harness.close();
    await mock.close();
  }
});

test('手动模式：不开浏览器，粘贴回调链接完成上号；错误的回调不影响会话', { timeout: 60000 }, async () => {
  const mock = await startMockLogin();
  const harness = await startApp(mock, {
    browserId: 'chrome',
    browserMode: 'manual',
    autofill: false,
    proxyMode: 'none',
    timeoutMinutes: 1,
    skipIfInCockpit: false,
    callbackPort: 0,
  });
  try {
    await harness.call('/api/accounts', { text: 'alice@example.com---pw-alice-123!---2FA：JBSWY3DPEHPK3PXP' });
    assert.equal((await harness.call('/api/queue', { action: 'start' })).ok, true);
    const active = await pollUntil(() => harness.call('/api/state'), (s) => Boolean(s.currentId), 10000, '进入上号');
    const current = active.accounts.find((a) => a.id === active.currentId);
    assert.equal(current.status, 'in_progress');
    const authUrl = new URL(current.authUrl);
    const redirectUri = authUrl.searchParams.get('redirect_uri');
    assert.match(redirectUri, /^http:\/\/localhost:\d+\/auth\/callback$/);

    // 直接访问回调地址但 state 不对：页面提示失败，账号仍在等待
    const wrong = await fetch(`${redirectUri}?code=steal&state=wrong`);
    assert.match(await wrong.text(), /授权未完成/);
    const rejected = await harness.call('/api/callback', { url: `${redirectUri}?code=steal&state=wrong` });
    assert.equal(rejected.ok, false);
    const still = await harness.call('/api/state');
    assert.equal(still.accounts[0].status, 'in_progress');

    const code = mock.issueCode('alice@example.com');
    const accepted = await harness.call('/api/callback', { url: `${redirectUri}?code=${code}&state=${authUrl.searchParams.get('state')}` });
    assert.equal(accepted.ok, true);
    const done = await pollUntil(() => harness.call('/api/state'), (s) => !s.running, 15000, '上号结束');
    assert.equal(done.accounts[0].status, 'success');
    assert.equal(mock.hits.tokenRequests.length, 1);
    assert.equal(mock.hits.tokenRequests[0].verifierOk, true);
    assert.equal(done.accounts[0].authUrl, null);
    assert.equal('password' in done.accounts[0], false);
  } finally {
    await harness.close();
    await mock.close();
  }
});

test('本地接口只接受带令牌的请求，并拒绝伪造的 Host / Origin', { timeout: 30000 }, async () => {
  const mock = await startMockLogin();
  const harness = await startApp(mock, { browserMode: 'manual', autofill: false, proxyMode: 'none', callbackPort: 0 });
  const { app, port, url } = harness;
  try {
    assert.ok(Number.isInteger(port) && port > 0);
    assert.match(url, /^http:\/\/127\.0\.0\.1:\d+\/#t=[\w-]+$/);

    const anonymous = await fetch(`http://127.0.0.1:${port}/api/state`);
    assert.equal(anonymous.status, 401);
    const wrongToken = await fetch(`http://127.0.0.1:${port}/api/state`, { headers: { authorization: 'Bearer nope' } });
    assert.equal(wrongToken.status, 401);
    const crossOrigin = await fetch(`http://127.0.0.1:${port}/api/state`, {
      headers: { authorization: `Bearer ${app.apiToken}`, origin: 'http://evil.example' },
    });
    assert.equal(crossOrigin.status, 403);
    const spoofedHost = await new Promise((resolve, reject) => {
      const req = http.request(
        { host: '127.0.0.1', port, path: '/api/state', headers: { host: 'evil.example', authorization: `Bearer ${app.apiToken}` } },
        (res) => {
          res.resume();
          resolve(res.statusCode);
        },
      );
      req.on('error', reject);
      req.end();
    });
    assert.equal(spoofedHost, 403);

    const page = await fetch(`http://127.0.0.1:${port}/`);
    assert.equal(page.status, 200);
    assert.match(await page.text(), /Cockpit Tools 上号器/);
    const allowed = await harness.call('/api/state');
    assert.equal(Array.isArray(allowed.accounts), true);
    assert.equal(allowed.proxy.effective, null);
    assert.equal(allowed.settings.autoStartOnPaste, true);
    const savedSettings = await harness.call('/api/settings', { autoStartOnPaste: false });
    assert.equal(savedSettings.settings.autoStartOnPaste, false);

    const copyBeforeRun = await harness.call('/api/copy', { what: 'import' });
    assert.match(copyBeforeRun.error, /还没有/);
  } finally {
    await harness.close();
    await mock.close();
  }
});
