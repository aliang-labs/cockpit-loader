'use strict';

// 与 Cockpit Tools 对接的部分：深链接格式、账号库解析、日志核对、取包接口鉴权、自动推送与去重。
// 全程用假的“发送”函数代替真的启动 Cockpit，不碰真实账号库。

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const cockpitLib = require('../lib/cockpit');
const { startMockLogin, ACCOUNTS } = require('./mock-login');

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function pollUntil(read, isDone, timeoutMs, label) {
  const deadline = Date.now() + timeoutMs;
  let last;
  while (Date.now() < deadline) {
    last = await read();
    if (await isDone(last)) return last;
    await sleep(120);
  }
  throw new Error(`等待超时：${label}（最后状态：${JSON.stringify(last && last.push)}）`);
}

const pad = (n) => String(n).padStart(2, '0');
function localStamp(date) {
  return (
    `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
    `T${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
  );
}

// 假的 Cockpit：收到深链接后按它的做法去取导入包，再往自己的日志里记“账号已保存”
function makeFakeCockpit({ fetchBundle = true, saveCount = null, fail = null } = {}) {
  const state = { links: [], bundles: [], dataDir: '' };
  state.send = async ({ link }) => {
    state.links.push(link);
    if (fail) throw new Error(fail);
    if (!fetchBundle) return;
    const target = new URL(link).searchParams.get('import_url');
    const response = await fetch(target);
    assert.equal(response.status, 200);
    const bundle = await response.json();
    state.bundles.push(bundle);
    const count = saveCount === null ? bundle.length : saveCount;
    const file = path.join(state.dataDir, 'logs', `app.log.${localStamp(new Date()).slice(0, 10)}`);
    const lines = Array.from(
      { length: count },
      () => `${localStamp(new Date())}.000000+08:00  INFO Codex 账号已保存: email=a***@x.com, account_id=Some("x")`,
    );
    fs.appendFileSync(file, `${lines.join('\n')}\n`, 'utf8');
  };
  return state;
}

async function startApp(mock, fake) {
  try {
    process.env.COCKPIT_LOADER_AUTHORIZE_URL = mock.authorizeUrl;
    process.env.COCKPIT_LOADER_TOKEN_URL = mock.tokenUrl;
    delete require.cache[require.resolve('../server')];
    const { createApp, startServer } = require('../server');
    const toolDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cl-cockpit-'));
    fs.mkdirSync(path.join(toolDir, 'public'));
    fs.copyFileSync(path.join(__dirname, '..', 'public', 'index.html'), path.join(toolDir, 'public', 'index.html'));
    const cockpitDataDir = path.join(toolDir, 'cockpit');
    fs.mkdirSync(path.join(cockpitDataDir, 'logs'), { recursive: true });
    fake.dataDir = cockpitDataDir;
    const app = createApp({
      toolDir,
      skipSettingsFile: true,
      skipCockpitLookup: true,
      cockpitDataDir,
      cockpitSend: fake.send,
      pushTimeouts: { fetchMs: 1500, confirmMs: 2500 },
      settings: { browserMode: 'manual', autofill: false, proxyMode: 'none', timeoutMinutes: 1, callbackPort: 0 },
    });
    const ui = await startServer(app, { port: 0 });
    const call = (pathname, body) =>
      fetch(`http://127.0.0.1:${ui.port}${pathname}`, {
        method: body === undefined ? 'GET' : 'POST',
        headers: { authorization: `Bearer ${app.apiToken}`, 'content-type': 'application/json' },
        body: body === undefined ? undefined : JSON.stringify(body),
      }).then(async (res) => {
        const text = await res.text();
        const data = text ? JSON.parse(text) : null;
        if (!res.ok) throw new Error((data && data.error) || `HTTP ${res.status}`);
        return data;
      });
    return {
      app,
      port: ui.port,
      toolDir,
      call,
      close: async () => {
        await ui.close();
        fs.rmSync(toolDir, { recursive: true, force: true });
      },
    };
  } catch (err) {
    // 没搭起来就没有 finally 来收尾，模拟登录站还开着会让测试进程退不出去
    await mock.close();
    throw err;
  }
}

// 手动模式走完一个账号：粘贴卡密 → 开始 → 提交回调 → 等这一轮结束
async function loginAccount(harness, mock, email) {
  await harness.call('/api/accounts', { text: `${email}---${ACCOUNTS[email].password}` });
  assert.equal((await harness.call('/api/queue', { action: 'start' })).ok, true);
  const active = await pollUntil(() => harness.call('/api/state'), (s) => Boolean(s.currentId), 10000, '进入上号');
  const current = active.accounts.find((a) => a.id === active.currentId);
  const authUrl = new URL(current.authUrl);
  const callback = `${authUrl.searchParams.get('redirect_uri')}?code=${mock.issueCode(email)}&state=${authUrl.searchParams.get('state')}`;
  assert.equal((await harness.call('/api/callback', { url: callback })).ok, true);
  return pollUntil(() => harness.call('/api/state'), (s) => !s.running, 15000, '上号结束');
}

async function loginOne(harness, mock, email) {
  const done = await loginAccount(harness, mock, email);
  assert.equal(done.accounts.find((a) => a.email === email).status, 'success');
  return done;
}

const pushStatus = (status, extra = () => true) => (s) => Boolean(s.push && s.push.status === status && extra(s.push));

test('深链接指向 Codex 平台并带回取包地址，不带任何令牌内容', () => {
  const bundleUrl = 'http://127.0.0.1:4321/api/import/bundle?t=abc_-XYZ&v=173';
  const link = cockpitLib.buildImportDeepLink(bundleUrl);
  const parsed = new URL(link);
  assert.equal(parsed.protocol, 'cockpit-tools:');
  assert.equal(parsed.host, 'import');
  assert.equal(parsed.searchParams.get('provider'), 'codex');
  assert.equal(parsed.searchParams.get('import_url'), bundleUrl);
  assert.equal(parsed.searchParams.get('token'), null);
  assert.equal(parsed.searchParams.get('activate'), null);
});

test('账号库列表解析：数组、带 accounts 的对象、脏数据', () => {
  assert.deepEqual(
    cockpitLib.parseAccountList('[{"id":"codex_a","email":"A@x.com","plan":"plus","tags":""},{"email":"b@x.com"},null]'),
    [
      { id: 'codex_a', email: 'A@x.com', planType: 'plus' },
      { id: '', email: 'b@x.com', planType: '' },
    ],
  );
  assert.deepEqual(cockpitLib.parseAccountList('{"accounts":[{"id":"c","email":"c@x.com","plan":"pro"}]}'), [
    { id: 'c', email: 'c@x.com', planType: 'pro' },
  ]);
  assert.deepEqual(cockpitLib.parseAccountList('not json'), []);
});

test('日志核对：只数 since 之后的保存记录，跨午夜也能数到，别的日志文件不算', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cl-cockpit-logs-'));
  try {
    fs.mkdirSync(path.join(dir, 'logs'));
    const write = (name, lines) => fs.writeFileSync(path.join(dir, 'logs', name), `${lines.join('\n')}\n`, 'utf8');
    write('app.log.2026-12-19', [
      '2026-12-19T23:59:00.000000+08:00  INFO Codex 账号已保存: email=a***@x.com, account_id=Some("x")',
      '2026-12-19T23:59:30.000000+08:00  INFO Codex 配额响应元信息: status=200 OK',
      '2026-12-19T23:59:40.000000+08:00  INFO Codex 账号已保存: email=b***@x.com, account_id=Some("y")',
    ]);
    write('app.log.2026-12-20', ['2026-12-20T00:00:05.000000+08:00  INFO Codex 账号已保存: email=c***@x.com, account_id=Some("z")']);
    write('codex-api.log.2026-12-19', ['2026-12-20T00:00:09.000000+08:00  INFO Codex 账号已保存: email=nope@x.com']);
    const since = new Date(2026, 11, 19, 23, 59, 20);
    const now = new Date(2026, 11, 20, 0, 0, 30);
    assert.deepEqual(cockpitLib.readSavedAccounts({ dataDir: dir, since, now }), ['2026-12-19T23:59:40', '2026-12-20T00:00:05']);
    assert.deepEqual(cockpitLib.readSavedAccounts({ dataDir: path.join(dir, 'missing'), since, now }), []);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('一轮结束后自动推送：Cockpit 取走导入包并保存后显示已导入；取包链接是一次性凭证', { timeout: 60000 }, async () => {
  const mock = await startMockLogin();
  const fake = makeFakeCockpit();
  const harness = await startApp(mock, fake);
  try {
    // 还没有账号时：取包接口 404，推送接口报错
    assert.equal((await fetch(`http://127.0.0.1:${harness.port}/api/import/bundle?t=${harness.app.apiToken}`)).status, 404);
    await assert.rejects(harness.call('/api/cockpit-push', {}), /还没有上号成功的账号/);

    await loginOne(harness, mock, 'alice@example.com');
    const done = await pollUntil(() => harness.call('/api/state'), pushStatus('confirmed'), 10000, '自动推送完成');
    assert.equal(done.push.total, 1);
    assert.equal(done.push.saved, 1);
    assert.equal(done.push.reason, 'auto');
    assert.equal(done.pushStale, false);
    assert.equal(fake.links.length, 1);
    assert.equal(fake.bundles.length, 1);
    assert.equal(fake.bundles[0].length, 1);
    assert.equal(fake.bundles[0][0].auth_mode, 'chatgpt');
    assert.ok(fake.bundles[0][0].tokens.refresh_token);

    const bundleUrl = new URL(new URL(fake.links[0]).searchParams.get('import_url'));
    assert.equal(bundleUrl.origin, `http://127.0.0.1:${harness.port}`);
    assert.equal(bundleUrl.pathname, '/api/import/bundle');
    assert.ok(bundleUrl.searchParams.get('v'));
    assert.notEqual(bundleUrl.searchParams.get('t'), harness.app.apiToken);
    assert.equal((await fetch(bundleUrl)).status, 404, '取走后的取包链接应失效');
    assert.equal((await fetch(`http://127.0.0.1:${harness.port}/api/import/bundle?t=${harness.app.apiToken}`)).status, 404);
    // 推送状态里不暴露深链接和取包令牌
    assert.equal(JSON.stringify(done).includes('cockpit-tools://'), false);
    assert.equal(JSON.stringify(done).includes(harness.app.apiToken), false);
    assert.equal(JSON.stringify(done).includes(bundleUrl.searchParams.get('t')), false);
  } finally {
    await harness.close();
    await mock.close();
  }
});

test('令牌里没有邮箱时不按成功处理：单独保存为无法核对，不自动推送', { timeout: 60000 }, async () => {
  const mock = await startMockLogin();
  const fake = makeFakeCockpit();
  const harness = await startApp(mock, fake);
  try {
    const done = await loginAccount(harness, mock, 'erin@example.com');
    const account = done.accounts.find((a) => a.email === 'erin@example.com');
    assert.equal(account.status, 'unverified');
    assert.match(account.error, /没有邮箱信息/);
    assert.equal(done.importedCount, 0);
    assert.equal(done.push, null);
    assert.equal(done.pushStale, false);
    assert.deepEqual(fs.readdirSync(done.runDir).sort(), ['01_erin@example.com.无法核对.json']);
    const saved = JSON.parse(fs.readFileSync(path.join(done.runDir, '01_erin@example.com.无法核对.json'), 'utf8'));
    assert.equal(saved.tokens.account_id, 'acct-erin');
    assert.equal(fs.existsSync(path.join(done.runDir, 'cockpit-import-all.json')), false);
    await sleep(300);
    assert.equal(fake.links.length, 0);
    assert.equal(fake.bundles.length, 0);
    const again = await harness.call('/api/state');
    assert.equal(again.push, null);
    assert.equal(again.importedCount, 0);
  } finally {
    await harness.close();
    await mock.close();
  }
});

test('解析失败的卡密行只返回脱敏预览，不回显密码和 2FA 密钥', { timeout: 30000 }, async () => {
  const mock = await startMockLogin();
  const fake = makeFakeCockpit();
  const harness = await startApp(mock, fake);
  try {
    const result = await harness.call('/api/accounts', { text: 'bad@invalid----P@ssw0rd!----JBSWY3DPEHPK3PXP' });
    assert.equal(result.added, 0);
    assert.equal(result.errors.length, 1);
    const dump = JSON.stringify(result.errors);
    assert.equal(dump.includes('P@ssw0rd!'), false);
    assert.equal(dump.includes('JBSWY3DPEHPK3PXP'), false);
  } finally {
    await harness.close();
    await mock.close();
  }
});

test('连续两轮上号：每轮独立输出目录，自动推送只包含本轮账号，不重推上一轮', { timeout: 90000 }, async () => {
  const mock = await startMockLogin();
  const fake = makeFakeCockpit();
  const harness = await startApp(mock, fake);
  try {
    await loginOne(harness, mock, 'alice@example.com');
    const first = await pollUntil(() => harness.call('/api/state'), pushStatus('confirmed'), 10000, '第一轮自动推送');
    assert.equal(fake.links.length, 1);
    assert.equal(fake.bundles.length, 1);
    assert.deepEqual(fake.bundles[0].map((item) => item.tokens.account_id), ['acct-alice']);
    const firstDir = first.runDir;
    assert.equal(first.importedCount, 1);

    await loginOne(harness, mock, 'dave@example.com');
    const second = await pollUntil(
      () => harness.call('/api/state'),
      pushStatus('confirmed', (push) => push.at !== first.push.at),
      10000,
      '第二轮自动推送',
    );
    assert.equal(fake.links.length, 2);
    assert.equal(fake.bundles.length, 2);
    assert.deepEqual(fake.bundles[1].map((item) => item.tokens.account_id), ['acct-dave']);
    assert.equal(second.importedCount, 1);
    assert.equal(second.push.total, 1);
    assert.notEqual(second.runDir, firstDir);
    assert.deepEqual(fs.readdirSync(firstDir).sort(), ['01_alice@example.com.json', 'cockpit-import-all.json']);
    assert.deepEqual(fs.readdirSync(second.runDir).sort(), ['01_dave@example.com.json', 'cockpit-import-all.json']);
    const secondBundle = JSON.parse(fs.readFileSync(path.join(second.runDir, 'cockpit-import-all.json'), 'utf8'));
    assert.deepEqual(secondBundle.map((item) => item.tokens.account_id), ['acct-dave']);
    assert.equal(JSON.stringify(fake.bundles[1]).includes('acct-alice'), false);
  } finally {
    await harness.close();
    await mock.close();
  }
});

test('同一个账号重新登录后只推最新的一份令牌，汇总文件里不重复', { timeout: 90000 }, async () => {
  const mock = await startMockLogin();
  const fake = makeFakeCockpit();
  const harness = await startApp(mock, fake);
  try {
    const first = await loginOne(harness, mock, 'alice@example.com');
    await pollUntil(() => harness.call('/api/state'), pushStatus('confirmed'), 10000, '第一次推送完成');
    const id = first.accounts[0].id;

    assert.equal((await harness.call('/api/account', { action: 'retry', id })).ok, true);
    assert.equal((await harness.call('/api/queue', { action: 'start' })).ok, true);
    const active = await pollUntil(() => harness.call('/api/state'), (s) => Boolean(s.currentId), 10000, '进入重新登录');
    const current = active.accounts.find((a) => a.id === active.currentId);
    const authUrl = new URL(current.authUrl);
    const callback = `${authUrl.searchParams.get('redirect_uri')}?code=${mock.issueCode('alice@example.com')}&state=${authUrl.searchParams.get('state')}`;
    assert.equal((await harness.call('/api/callback', { url: callback })).ok, true);

    const second = await pollUntil(
      () => harness.call('/api/state'),
      pushStatus('confirmed', (push) => push.at !== first.push.at),
      15000,
      '第二次推送完成',
    );
    assert.equal(fake.links.length, 2);
    assert.equal(fake.bundles[1].length, 1);
    assert.notEqual(fake.bundles[0][0].tokens.refresh_token, fake.bundles[1][0].tokens.refresh_token);
    const file = JSON.parse(fs.readFileSync(path.join(second.runDir, 'cockpit-import-all.json'), 'utf8'));
    assert.equal(file.length, 1);
    assert.equal(file[0].tokens.refresh_token, fake.bundles[1][0].tokens.refresh_token);
    assert.equal(second.importedCount, 1);
  } finally {
    await harness.close();
    await mock.close();
  }
});

test('手动推送：这一批没变化时不会悄悄重推，确认强制后才再发一次', { timeout: 60000 }, async () => {
  const mock = await startMockLogin();
  const fake = makeFakeCockpit();
  const harness = await startApp(mock, fake);
  try {
    await loginOne(harness, mock, 'alice@example.com');
    await pollUntil(() => harness.call('/api/state'), pushStatus('confirmed'), 10000, '自动推送完成');

    const again = await harness.call('/api/cockpit-push', {});
    assert.equal(again.alreadyPushed, true);
    assert.equal(again.push.reason, 'auto');
    assert.equal(fake.links.length, 1);

    const forced = await harness.call('/api/cockpit-push', { force: true });
    assert.equal(forced.ok, true);
    assert.equal(forced.alreadyPushed, undefined);
    const done = await pollUntil(
      () => harness.call('/api/state'),
      pushStatus('confirmed', (push) => push.reason === 'manual'),
      10000,
      '手动推送完成',
    );
    assert.equal(fake.links.length, 2);
    assert.notEqual(fake.links[0], fake.links[1]);
    assert.equal(done.pushStale, false);
  } finally {
    await harness.close();
    await mock.close();
  }
});

test('Cockpit 取走了却没保存、根本没来取、启动它失败：三种情况都如实显示原因', { timeout: 90000 }, async () => {
  const cases = [
    { fake: makeFakeCockpit({ saveCount: 0 }), status: 'fetched', message: /没看到保存记录/ },
    { fake: makeFakeCockpit({ fetchBundle: false }), status: 'sent', message: /没有来取导入包/ },
    { fake: makeFakeCockpit({ fail: 'cockpit-tools.exe 启动失败' }), status: 'error', message: /启动失败/ },
  ];
  for (const item of cases) {
    const mock = await startMockLogin();
    const harness = await startApp(mock, item.fake);
    try {
      await loginOne(harness, mock, 'alice@example.com');
      const state = await pollUntil(() => harness.call('/api/state'), pushStatus(item.status), 10000, item.status);
      assert.match(state.push.message, item.message);
      assert.equal(state.push.saved, 0);
    } finally {
      await harness.close();
      await mock.close();
    }
  }
});
