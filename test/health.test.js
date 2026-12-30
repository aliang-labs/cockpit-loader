'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { scanAccountHealth, renewDefaultAccount } = require('../lib/cockpit');
const { createApp, startServer } = require('../server');

test('只读检查区分明确的授权失效与额度异常，零额度不算掉号', async () => {
  const states = ['available', 'failed', 'stale', 'unavailable', 'token_revoked', 'refresh_token_invalidated', 'other'];
  const accounts = states.map((status, i) => ({ id: 'id' + i, email: 'user' + i + '@example.com' }));
  const calls = [];
  const result = await scanAccountHealth({ read: async (args) => {
    calls.push(args);
    if (args[0] === 'list') return JSON.stringify(accounts);
    const status = states[accounts.findIndex((a) => a.id === args[3])];
    return JSON.stringify({ quota: { status, updatedAt: Math.floor(Date.now() / 1000), data: { hourly: { remainingPercent: 0 } } } });
  } });
  assert.deepEqual(calls, [['list', 'codex'], ...accounts.map((a) => ['account', 'quota', 'codex', a.id])]);
  assert.equal(result.total, accounts.length);
  assert.deepEqual(result.revoked, ['user4@example.com', 'user5@example.com']);
  assert.deepEqual(result.unknown.map((a) => a.email), [1, 2, 3, 6].map((i) => accounts[i].email));
  assert.match(result.unknown[1].reason, /缓存/);
});

test('CLI 返回损坏、缺少 ID 或读取失败时，不误报正常，也不回显原始输出', async () => {
  for (const text of ['not-json', '{}', '[null]']) {
    await assert.rejects(scanAccountHealth({ read: async () => text }), /账号列表/);
  }
  assert.deepEqual(await scanAccountHealth({ read: async () => '[]' }), { total: 0, revoked: [], unknown: [], oldestCacheAt: null });
  const result = await scanAccountHealth({ read: async (args) => {
    if (args[0] === 'list') return '{"accounts":[{},{"id":"a"},{"id":"b"},{"id":"c"},{"id":"d"}]}';
    if (args[3] === 'a') throw new Error('private-value');
    if (args[3] === 'b') return 'private-value';
    if (args[3] === 'c') return '{"quota":{"status":"private-value"}}';
    return '{"accountId":"different","quota":{"status":"available"}}';
  } });
  assert.equal(result.unknown.length, 5);
  assert.equal(result.revoked.length, 0);
  assert.doesNotMatch(JSON.stringify(result), /private-value/);
});

test('检查显示最早的缓存时间，过期缓存和无效时间需人工核对', async () => {
  const now = Math.floor(Date.now() / 1000);
  const times = [now - 60, now - 3700, now + 86400, null];
  const result = await scanAccountHealth({ read: async (args) => {
    if (args[0] === 'list') return JSON.stringify(times.map((_, i) => ({ id: String(i) })));
    return JSON.stringify({ quota: { status: 'available', updatedAt: times[Number(args[3])] } });
  } });
  assert.equal(result.oldestCacheAt, (now - 3700) * 1000);
  assert.equal(result.unknown.length, 3);
  assert.match(result.unknown[0].reason, /小时/);
  assert.deepEqual(result.revoked, []);
});

const personalId = 'codex_' + 'a'.repeat(32);
const otherId = 'codex_' + 'b'.repeat(32);
const binding = (id) => JSON.stringify({ boundAccountId: id, running: true });
const quota = (status, updatedAt, accountId = personalId) =>
  JSON.stringify({ accountId, platform: 'codex', quota: { status, updatedAt, data: { hourly: { remainingPercent: 0 } } } });

test('按需续期只委托 Cockpit 刷新默认个人账号一次，不读取其他账号或回传原始数据', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: 10000000 });
  const now = Math.floor(Date.now() / 1000);
  const calls = [];
  const result = await renewDefaultAccount({ read: async (args) => {
    calls.push(args);
    if (args[1] === 'codex-status') return binding(personalId);
    return quota('available', args.includes('--refresh') ? now : now - 7200);
  } });
  assert.deepEqual(calls, [
    ['account', 'codex-status'],
    ['account', 'quota', 'codex', personalId],
    ['account', 'codex-status'],
    ['account', 'quota', 'codex', personalId, '--refresh'],
  ]);
  assert.equal(result.status, 'updated');
  assert.doesNotMatch(JSON.stringify(result), /codex_|remainingPercent|令牌已续期/);
});

test('默认实例绑定 API 服务、非个人账号或未绑定时只查实例状态', async () => {
  for (const id of ['__api_service__', 'codex_apikey_' + 'a'.repeat(32), null, '--refresh', '', 123, 'unknown']) {
    const calls = [];
    const result = await renewDefaultAccount({ read: async (args) => { calls.push(args); return binding(id); } });
    assert.deepEqual(calls, [['account', 'codex-status']]);
    assert.equal(result.status, id === '__api_service__' ? 'service' : 'unbound');
  }
});

test('已失效、上次查询失败、账号不符或缓存无效时不发起续期', async () => {
  const now = Math.floor(Date.now() / 1000);
  for (const cached of [quota('token_revoked', now), quota('failed', now), quota('stale', now),
    quota('available', now, otherId), quota('available', null), quota('available', now + 60), 'private-error']) {
    const calls = [];
    const result = await renewDefaultAccount({ read: async (args) => {
      calls.push(args);
      return args[1] === 'codex-status' ? binding(personalId) : cached;
    } });
    assert.equal(calls.some((args) => args.includes('--refresh')), false);
    assert.equal(result.status, 'review');
    assert.doesNotMatch(JSON.stringify(result), /private-error|codex_/);
  }
});

test('续期前重新核对绑定，切号、切到 API 服务或关闭开关时中止', async () => {
  for (const second of [otherId, '__api_service__', personalId]) {
    let count = 0;
    const calls = [];
    const result = await renewDefaultAccount({
      isEnabled: () => second !== personalId || count < 2,
      read: async (args) => {
        calls.push(args);
        if (args[1] === 'codex-status') return binding(++count === 1 ? personalId : second);
        return quota('available', 100);
      },
    });
    assert.equal(calls.some((args) => args.includes('--refresh')), false);
    assert.equal(result.status, 'skipped');
  }
});

test('Cockpit 刷新报错、返回旧缓存、错误账号或失败状态时不宣称更新成功，不重试', async () => {
  const now = Math.floor(Date.now() / 1000);
  for (const response of [quota('available', now - 300), quota('available', now, otherId), quota('stale', now), null]) {
    let refreshes = 0;
    const result = await renewDefaultAccount({ read: async (args) => {
      if (args[1] === 'codex-status') return binding(personalId);
      if (!args.includes('--refresh')) return quota('available', now - 300);
      refreshes++;
      if (response === null) throw new Error('private-error');
      return response;
    } });
    assert.equal(refreshes, 1);
    assert.equal(result.status, 'review');
    assert.doesNotMatch(JSON.stringify(result), /private-error|codex_/);
  }
});

function makeApp(t, scan, settings = {}, renew) {
  const toolDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cl-health-'));
  const app = createApp({
    toolDir, skipCockpitLookup: true, cockpitDataDir: path.join(toolDir, 'mock'),
    settings: { proxyMode: 'none', ...settings }, scanAccountHealth: scan, renewDefaultAccount: renew,
  });
  app.cockpitExe = 'mock.exe';
  t.after(() => {
    app.stopHealthChecks();
    fs.rmSync(toolDir, { recursive: true, force: true });
  });
  return app;
}

const issue = { total: 1, revoked: ['user@example.com'], unknown: [] };
const flush = () => new Promise((resolve) => setImmediate(resolve));

test('续期可单独开启，手动检查不联网或推迟续期，每小时重新判断一次', async (t) => {
  let renewals = 0;
  let scans = 0;
  const app = makeApp(t, async () => { scans++; return issue; }, { autoRenew: true }, async () => {
    renewals++;
    return { status: renewals === 1 ? 'service' : 'updated', message: 'test' };
  });
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 10000 });
  app.startHealthChecks();
  t.mock.timers.tick(4999);
  await app.checkHealth();
  assert.equal(renewals, 0);
  t.mock.timers.tick(1);
  await flush();
  assert.equal(renewals, 1);
  assert.equal(app.renewal.result.status, 'service');
  assert.equal(app.renewal.nextCheckAt, 3615000);
  assert.equal(app.health.nextCheckAt, null);
  t.mock.timers.tick(3599999);
  assert.equal(renewals, 1);
  t.mock.timers.tick(1);
  await flush();
  assert.equal(app.renewal.result.status, 'updated');
  assert.equal(renewals, 2);
  assert.equal(scans, 1);
  assert.deepEqual(app.runner.accounts, []);
  assert.deepEqual(fs.readdirSync(app.toolDir), []);
  app.stopHealthChecks();
  t.mock.timers.tick(7200000);
  assert.equal(renewals, 2);
  assert.equal(app.renewal.nextCheckAt, null);
});

test('续期进行中不会并发，关闭时使进行中的操作失效且不会重启计时器', async (t) => {
  let finish;
  let enabled;
  let calls = 0;
  const app = makeApp(t, async () => issue, { autoRenew: true }, ({ isEnabled }) => {
    enabled = isEnabled;
    calls++;
    return new Promise((resolve) => { finish = resolve; });
  });
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 10000 });
  app.startHealthChecks();
  t.mock.timers.tick(7200000);
  assert.equal(calls, 1);
  assert.equal(enabled(), true);
  app.stopHealthChecks();
  assert.equal(enabled(), false);
  finish({ status: 'updated', message: 'test' });
  await flush();
  assert.equal(app.renewal.nextCheckAt, null);
  assert.equal(app.renewal.result, null);
  assert.equal(app.renewal.checking, false);
});

test('定时续期失败后仍执行只读检查，错误不包含 CLI 原始内容', async (t) => {
  const order = [];
  const app = makeApp(t, async () => { order.push('scan'); return issue; },
    { hourlyCheck: true, autoRenew: true }, async () => {
      order.push('renew');
      await flush();
      throw new Error('private-error');
    });
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 10000 });
  app.startHealthChecks();
  t.mock.timers.tick(5000);
  await flush();
  assert.deepEqual(order, ['renew', 'scan']);
  assert.equal(app.renewal.result.status, 'review');
  assert.equal(app.renewal.nextCheckAt, 3615000);
  assert.deepEqual(app.health.result, issue);
  assert.doesNotMatch(JSON.stringify([app.renewal, app.log]), /private-error/);
});

test('定时检查仅在启动后运行，每小时一次，关闭时取消，不触碰队列和凭据', async (t) => {
  let scans = 0;
  const app = makeApp(t, async () => { scans += 1; return issue; }, { hourlyCheck: true });
  t.mock.timers.enable({ apis: ['Date', 'setTimeout'], now: 10000 });
  assert.equal(app.health.nextCheckAt, null);
  app.startHealthChecks();
  t.mock.timers.tick(5000);
  await flush();
  assert.equal(scans, 1);
  assert.equal(app.health.nextCheckAt, Date.now() + 3600000);
  t.mock.timers.tick(3599999);
  assert.equal(scans, 1);
  t.mock.timers.tick(1);
  await flush();
  assert.equal(scans, 2);
  assert.deepEqual(app.health.result, issue);
  assert.equal(app.runner.running, false);
  assert.deepEqual(app.runner.accounts, []);
  assert.deepEqual(fs.readdirSync(app.toolDir), []);
  app.stopHealthChecks();
  t.mock.timers.tick(7200000);
  assert.equal(scans, 2);
  assert.equal(app.health.nextCheckAt, null);
});

test('检查未完成时关闭服务，结果返回后不会重启定时器', async (t) => {
  let finish;
  const app = makeApp(t, () => new Promise((resolve) => { finish = resolve; }), { hourlyCheck: true });
  const ui = await startServer(app);
  app.startHealthChecks();
  const pending = app.checkHealth();
  await ui.close();
  finish(issue);
  await pending;
  assert.equal(app.health.checking, false);
  assert.equal(app.health.nextCheckAt, null);
});

function requestFor(app) {
  return (route, body, auth = true) => new Promise((resolve, reject) => {
    const req = http.request(app.baseUrl + route, {
      method: body ? 'POST' : 'GET',
      agent: false,
      headers: { authorization: auth ? 'Bearer ' + app.apiToken : '', 'content-type': 'application/json' },
    }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (chunk) => { text += chunk; });
      req.on('close', () => resolve({ status: res.statusCode, data: JSON.parse(text) }));
    });
    req.on('error', reject);
    req.end(JSON.stringify(body));
  });
}

test('去重新授权只复制最新异常列表中的邮箱，再打开 Cockpit，不触发续期或队列', async (t) => {
  const other = 'review+2@example.com';
  const app = makeApp(t, async () => ({ ...issue, total: 3, unknown: [{ email: other }, { email: '账号 #3' }] }));
  const calls = [];
  app.setClipboard = async (email) => calls.push(['copy', email]);
  app.openCockpit = async (...args) => calls.push(['open', ...args]);
  const ui = await startServer(app);
  t.after(() => ui.close());
  const request = requestFor(app);
  const open = (email, auth) => request('/api/open', { target: 'cockpit-reauth', email }, auth);
  assert.equal((await open(other, false)).status, 401);
  assert.equal((await open(other)).status, 409);
  await app.checkHealth();
  for (const email of ['账号 #3', undefined, 'unlisted@example.com', ['user@example.com']]) {
    assert.equal((await open(email)).status, 409);
  }
  assert.deepEqual(calls, []);
  for (const email of [...issue.revoked, other]) {
    assert.deepEqual(await open(email), { status: 200, data: { ok: true } });
    assert.deepEqual(calls.splice(0), [['copy', email], ['open', 'mock.exe']]);
  }
  app.health.result = { total: 3, revoked: [], unknown: [] };
  assert.equal((await open(other)).status, 409);
  assert.equal((await request('/api/open', { target: 'cockpit' })).status, 200);
  assert.deepEqual(calls, [['open', 'mock.exe']]);
  assert.equal(app.renewal.lastCheckAt, null);
  assert.equal(app.runner.accounts.length, 0);
  assert.doesNotMatch(JSON.stringify(app.log), /@example/);
});

test('去重新授权拒绝并发，复制和打开失败均给出可重试的提示', async (t) => {
  const app = makeApp(t, async () => issue);
  const ui = await startServer(app);
  t.after(() => ui.close());
  await app.checkHealth();
  const open = () => requestFor(app)('/api/open', { target: 'cockpit-reauth', email: issue.revoked[0] });
  let copying, finish;
  const started = new Promise((resolve) => { copying = resolve; });
  const blocked = new Promise((resolve) => { finish = resolve; });
  app.setClipboard = async () => { copying(); await blocked; throw new Error('private-value'); };
  let launches = 0;
  app.openCockpit = async () => { launches++; throw new Error('private-value'); };
  const pending = open();
  await Promise.race([started, pending]);
  app.setClipboard = async () => { throw new Error('unexpected second copy'); };
  assert.equal((await open()).status, 409);
  finish();
  const failedCopy = await pending;
  assert.equal(failedCopy.status, 500);
  assert.match(failedCopy.data.error, /复制失败/);
  assert.equal(launches, 0);
  app.setClipboard = async () => {};
  const failedOpen = await open();
  assert.equal(failedOpen.status, 500);
  assert.match(failedOpen.data.error, /邮箱已复制.*Cockpit/);
  assert.doesNotMatch(JSON.stringify([failedCopy, failedOpen]), /private-value/);
  assert.equal(launches, 1);
  app.cockpitExe = null;
  app.setClipboard = t.mock.fn();
  assert.equal((await open()).status, 400);
  assert.equal(app.setClipboard.mock.callCount(), 0);
});

test('检查接口要求鉴权、拒绝并发，失败后清除旧结论，设置可保存和关闭', async (t) => {
  let finish;
  const app = makeApp(t, () => finish ? issue : new Promise((resolve) => { finish = resolve; }));
  const ui = await startServer(app);
  app.startHealthChecks();
  const request = requestFor(app);
  try {
    assert.equal(app.settings.hourlyCheck, false);
    assert.equal(app.settings.autoRenew, false);
    assert.equal(app.renewal.nextCheckAt, null);
    assert.equal((await request('/api/settings', { autoRenew: 'true' })).status, 400);
    const saved = await request('/api/settings', { autoRenew: true });
    assert.equal(saved.status, 200);
    assert.ok(saved.data.renewal?.nextCheckAt);
    assert.equal(saved.data.health.nextCheckAt, null);
    await request('/api/settings', { timeoutMinutes: 7 });
    const renewed = await request('/api/state');
    assert.equal(renewed.data.renewal.nextCheckAt, saved.data.renewal.nextCheckAt);
    const restored = createApp({ toolDir: app.toolDir, skipCockpitLookup: true });
    assert.equal(restored.settings.autoRenew, true);
    assert.equal(restored.renewal.nextCheckAt, null);
    const disabled = await request('/api/settings', { autoRenew: false });
    assert.equal(disabled.status, 200);
    assert.equal(disabled.data.renewal.nextCheckAt, null);
    assert.equal(app.renewal.nextCheckAt, null);
    assert.equal(app.health.nextCheckAt, null);
    assert.equal((await request('/api/account-health', {}, false)).status, 401);
    assert.equal((await request('/api/settings', { hourlyCheck: 'yes' })).status, 400);
    assert.equal((await request('/api/settings', { hourlyCheck: true })).status, 200);
    assert.equal(JSON.parse(fs.readFileSync(app.settingsPath, 'utf8')).hourlyCheck, true);
    const due = app.health.nextCheckAt;
    assert.ok(due);
    await request('/api/settings', { timeoutMinutes: 6 });
    assert.equal(app.health.nextCheckAt, due);
    await request('/api/settings', { hourlyCheck: false });
    assert.equal(app.health.nextCheckAt, null);
    const pending = app.checkHealth();
    assert.equal((await request('/api/account-health', {})).status, 409);
    finish(issue);
    await pending;
    assert.deepEqual((await request('/api/state')).data.health.result, issue);
    const manual = await request('/api/account-health', {});
    assert.equal(manual.status, 200);
    assert.deepEqual(manual.data.health.result, issue);
    app.cockpitExe = null;
    const fail = await request('/api/account-health', {});
    assert.equal(fail.status, 503);
    assert.match(fail.data.error, /Cockpit Tools/);
    assert.equal((await request('/api/state')).data.health.result, null);
    assert.equal(app.health.nextCheckAt, null);
    assert.equal(app.runner.accounts.length, 0);
  } finally {
    await ui.close();
  }
});
