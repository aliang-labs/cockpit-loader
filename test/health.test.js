'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { scanAccountHealth } = require('../lib/cockpit');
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

function makeApp(t, scan, settings = {}) {
  const toolDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cl-health-'));
  const app = createApp({
    toolDir, skipCockpitLookup: true, cockpitDataDir: path.join(toolDir, 'mock'),
    settings: { proxyMode: 'none', ...settings }, scanAccountHealth: scan,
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

test('检查接口要求鉴权、拒绝并发，失败后清除旧结论，设置可保存和关闭', async (t) => {
  let finish;
  const app = makeApp(t, () => finish ? issue : new Promise((resolve) => { finish = resolve; }));
  const ui = await startServer(app);
  app.startHealthChecks();
  const request = (route, body, auth = true) => new Promise((resolve, reject) => {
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
  try {
    assert.equal(app.settings.hourlyCheck, false);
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
