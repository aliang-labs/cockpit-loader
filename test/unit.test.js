'use strict';

const test = require('node:test');
const assert = require('node:assert');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');

const core = require('../lib/core');
const { httpRequest, parseProxy, maskProxy } = require('../lib/httpclient');
const sysproxy = require('../lib/sysproxy');
const cockpitLib = require('../lib/cockpit');
const { startCallbackServer } = require('../lib/callback');
const { Runner } = require('../lib/runner');
const browserLib = require('../lib/browser');
const { createApp, startServer, pushToCockpit, resolveDataDir, acquireInstanceLock, DEFAULT_SETTINGS } = require('../server');

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const jwt = (payload) => `eyJhbGciOiJub25lIn0.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.sig`;

async function waitFor(condition, ms = 8000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (condition()) return;
    await sleep(25);
  }
  throw new Error('等待条件超时');
}

// ---------------------------------------------------------------------------
// 2FA 动态码
// ---------------------------------------------------------------------------

test('TOTP 与 RFC 6238 附录 B 的 SHA-1 测试向量一致', () => {
  const key = Buffer.from('12345678901234567890');
  const vectors = [
    [59, '287082'],
    [1111111109, '081804'],
    [1111111111, '050471'],
    [1234567890, '005924'],
    [2000000000, '279037'],
    [20000000000, '353130'],
  ];
  for (const [seconds, expected] of vectors) assert.equal(core.totpCode(key, seconds), expected);
  assert.equal(core.totpCode(key, 59, 30, 8), '94287082');
});

test('Base32 密钥解码正确，非法长度报错', () => {
  const buffer = core.base32ToBuffer('gezd gnbv gy3t qojq gezd gnbv gy3t qojq');
  assert.equal(buffer.toString(), '12345678901234567890');
  assert.equal(core.totpCode(buffer, 59), '287082');
  assert.throws(() => core.base32ToBuffer('ABC'), /Base32/);
  const status = core.totpStatus(core.base32ToBuffer('JBSWY3DPEHPK3PXP'), 1_700_000_000_000);
  assert.match(status.code, /^\d{6}$/);
  assert.ok(status.secondsLeft >= 1 && status.secondsLeft <= 30);
});

// ---------------------------------------------------------------------------
// 账号行解析
// ---------------------------------------------------------------------------

test('按发货格式解析账号行，兼容常见变体', () => {
  const text = [
    '# 这是注释',
    'a@example.com---pw-a---2FA：JBSWY3DPEHPK3PXP',
    'b@example.com----pw-b----2fa:KRSXG5CTMVRXEZLU',
    'c@example.com---pw-c---JBSWY3DPEHPK3PXP',
    'd@example.com---pw-d',
    'e@example.com---pa---ss---2FA：JBSWY3DPEHPK3PXP',
    'f@example.com|pw-f|2FA：JBSWY3DPEHPK3PXP',
    'h@example.com---pw-h---otpauth://totp/OpenAI?secret=JBSWY3DPEHPK3PXP&issuer=x',
    'not-an-email---pw',
    'a@example.com---dup---2FA：JBSWY3DPEHPK3PXP',
    'g@example.com---pw-g---2FA：ABC',
  ].join('\r\n');
  const { accounts, errors } = core.parseAccountsText(text);
  assert.deepEqual(
    accounts.map((a) => a.email),
    ['a@example.com', 'b@example.com', 'c@example.com', 'd@example.com', 'e@example.com', 'f@example.com', 'h@example.com', 'g@example.com'],
  );
  assert.equal(accounts[0].password, 'pw-a');
  assert.equal(accounts[0].secret, 'JBSWY3DPEHPK3PXP');
  assert.equal(accounts[1].password, 'pw-b');
  assert.equal(accounts[1].secret, 'KRSXG5CTMVRXEZLU');
  assert.equal(accounts[2].secret, 'JBSWY3DPEHPK3PXP');
  assert.equal(accounts[3].secret, null);
  assert.equal(accounts[4].password, 'pa---ss');
  assert.equal(accounts[5].password, 'pw-f');
  assert.equal(accounts[6].secret, 'JBSWY3DPEHPK3PXP');
  assert.equal(accounts[7].secret, null);
  assert.match(accounts[7].secretWarning, /动态码/);
  assert.deepEqual(
    errors.map((e) => e.line),
    [9, 10],
  );
});

test('无法识别的卡密行只在错误提示里带行号和邮箱，不回显密码与 2FA 密钥', () => {
  const malformed = [
    'not-an-email---pw-secret-123!---JBSWY3DPEHPK3PXP',
    'example.7@invalid----pw-secret-456!----KRSXG5CTMVRXEZLU',
    'dup@example.com---pw-first---2FA：JBSWY3DPEHPK3PXP----dup@example.com---pw-second---2FA：KRSXG5CTMVRXEZLU',
  ].join('\n');
  const { errors } = core.parseAccountsText(malformed);
  assert.deepEqual(
    errors.map((e) => e.line),
    [1, 2, 3],
  );
  const dump = JSON.stringify(errors);
  for (const sensitive of ['pw-secret-123!', 'pw-secret-456!', 'pw-first', 'pw-second', 'JBSWY3DPEHPK3PXP', 'KRSXG5CTMVRXEZLU']) {
    assert.equal(dump.includes(sensitive), false, `错误提示不应包含 ${sensitive}`);
  }
  assert.deepEqual(
    errors.map((e) => e.text),
    ['', '', 'dup@example.com'],
  );
});

test('一行里用 ---- 连着的多个账号能拆开，各种分隔写法都认', () => {
  const shape = (parsed) => parsed.accounts.map((a) => [a.email, a.password, a.secret]);
  const KEY_A = 'JBSWY3DPEHPK3PXP';
  const KEY_B = 'KRSXG5CTMVRXEZLU';

  // 发货格式：段内 ---，账号之间 ----
  const joined = core.parseAccountsText(`a@example.com---pw-a---2FA：${KEY_A}----b@example.com---pw-b---2fa:${KEY_B}----c@example.com---pw-c`);
  assert.deepEqual(joined.errors, []);
  assert.deepEqual(shape(joined), [
    ['a@example.com', 'pw-a', KEY_A],
    ['b@example.com', 'pw-b', KEY_B],
    ['c@example.com', 'pw-c', null],
  ]);

  // 段内和账号之间都是 ----（密钥不带 2FA 标记）
  const uniform4 = core.parseAccountsText(`a@example.com----pw-a----${KEY_A}----b@example.com----pw-b----2FA：${KEY_B}`);
  assert.deepEqual(shape(uniform4), [
    ['a@example.com', 'pw-a', KEY_A],
    ['b@example.com', 'pw-b', KEY_B],
  ]);

  // 段内和账号之间都是 ---
  const uniform3 = core.parseAccountsText(`a@example.com---pw-a---2FA：${KEY_A}---b@example.com---pw-b---${KEY_B}`);
  assert.deepEqual(shape(uniform3), [
    ['a@example.com', 'pw-a', KEY_A],
    ['b@example.com', 'pw-b', KEY_B],
  ]);

  // 只有两段的账号连在一起，以及前面有账号带密钥、后面不带
  const twoField = core.parseAccountsText('a@example.com---pw-a----b@example.com---pw-b----c@example.com----pw-c');
  assert.deepEqual(shape(twoField), [
    ['a@example.com', 'pw-a', null],
    ['b@example.com', 'pw-b', null],
    ['c@example.com', 'pw-c', null],
  ]);
  const uneven = core.parseAccountsText(`a@example.com---pw-a---2FA：${KEY_A}---b@example.com---pw-b`);
  assert.deepEqual(shape(uneven), [
    ['a@example.com', 'pw-a', KEY_A],
    ['b@example.com', 'pw-b', null],
  ]);

  // 换行和 ---- 混用；密码里含 ---；另一行是 | 分隔的写法
  const mixed = core.parseAccountsText(
    [`d@example.com---pa---ss---2FA：${KEY_A}`, 'e@example.com---pw-e----f@example.com---pw-f', `g@example.com|pw-g|2FA：${KEY_B}`].join('\r\n'),
  );
  assert.deepEqual(mixed.errors, []);
  assert.deepEqual(shape(mixed), [
    ['d@example.com', 'pa---ss', KEY_A],
    ['e@example.com', 'pw-e', null],
    ['f@example.com', 'pw-f', null],
    ['g@example.com', 'pw-g', KEY_B],
  ]);

  // 带字段标签
  const labeled = core.parseAccountsText(`邮箱账号：h@example.com---密码：pw-h---2FA：${KEY_A}----账号:i@example.com----密码：pw-i`);
  assert.deepEqual(shape(labeled), [
    ['h@example.com', 'pw-h', KEY_A],
    ['i@example.com', 'pw-i', null],
  ]);

  // 密码本身长得像邮箱：不会被当成新账号
  const tricky = core.parseAccountsText(`j@example.com---Pass@123.com---2FA：${KEY_A}`);
  assert.deepEqual(shape(tricky), [['j@example.com', 'Pass@123.com', KEY_A]]);

  // 同一行里邮箱重复会指出来
  const duplicated = core.parseAccountsText('k@example.com---pw-k----k@example.com---pw-k2');
  assert.equal(duplicated.accounts.length, 1);
  assert.match(duplicated.errors[0].error, /重复/);
});

test('识别发货卡密：邮箱----密码----密钥 三段各归各位（密钥不带 2FA 标记）', () => {
  const KEY = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
  // 最常见的贴法：只贴账号这一行，没有标题
  const line = core.parseAccountsText(`user_6@example.com----TestPass123!----${KEY}`);
  assert.deepEqual(line.errors, []);
  assert.equal(line.accounts.length, 1);
  assert.deepEqual([line.accounts[0].email, line.accounts[0].password, line.accounts[0].secret], ['user_6@example.com', 'TestPass123!', KEY]);
  assert.equal(KEY.length, 32);
  assert.equal(core.base32ToBuffer(KEY).length, 20);
  assert.equal(line.accounts[0].secretWarning, null);
  assert.match(core.totpCode(core.base32ToBuffer(KEY), 1766100000), /^\d{6}$/);

  // 连标题一起贴也行：标题行跳过
  const card = ['=== 卡密内容 ===', `user_6@example.com----TestPass123!----${KEY}`].join('\r\n');
  const parsed = core.parseAccountsText(card);
  assert.deepEqual(parsed.errors, []);
  assert.equal(parsed.accounts.length, 1);
  assert.deepEqual([parsed.accounts[0].email, parsed.accounts[0].password], ['user_6@example.com', 'TestPass123!']);

  // 密钥长度不是 8 的倍数时也照样解出来（和验证器 App 一致）
  const oddLength = core.parseAccountsText('user_6@example.com----TestPass123!----MFRGGZDFMZTW');
  assert.equal(oddLength.accounts[0].secret, 'MFRGGZDFMZTW');
  assert.equal(oddLength.accounts[0].password, 'TestPass123!');

  // 两张卡连着贴，每张都带标题
  const two = core.parseAccountsText(
    ['=== 卡密内容 ===', 'a@example.com----pw-a!----JBSWY3DPEHPK3PXP', '', '=== 卡密内容 ===', 'b@example.com----pw-b#----KRSXG5CTMVRXEZLU'].join('\n'),
  );
  assert.deepEqual(two.errors, []);
  assert.deepEqual(
    two.accounts.map((a) => [a.email, a.password, a.secret]),
    [
      ['a@example.com', 'pw-a!', 'JBSWY3DPEHPK3PXP'],
      ['b@example.com', 'pw-b#', 'KRSXG5CTMVRXEZLU'],
    ],
  );

  // 标题和账号挤在同一行
  const inline = core.parseAccountsText('=== 卡密内容 === user_6@example.com----TestPass123!----MFRGGZDFMZTW');
  assert.deepEqual(inline.errors, []);
  assert.deepEqual([inline.accounts[0].email, inline.accounts[0].password], ['user_6@example.com', 'TestPass123!']);

  // 密码本身长得像邮箱：邮箱后面那一段永远是密码
  const emailLike = core.parseAccountsText('user_6@example.com----Pass@word.com----MFRGGZDFMZTW');
  assert.deepEqual(emailLike.errors, []);
  assert.deepEqual([emailLike.accounts[0].password, emailLike.accounts[0].secret], ['Pass@word.com', 'MFRGGZDFMZTW']);

  // 装饰行跳过；像账号但邮箱写坏了的行照样报错
  const decorated = core.parseAccountsText(
    ['==========', '---------- 账号 ----------', 'user_6@example.com----TestPass123!----MFRGGZDFMZTW', 'example.7@invalid----pw'].join('\n'),
  );
  assert.equal(decorated.accounts.length, 1);
  assert.deepEqual(
    decorated.errors.map((e) => e.line),
    [4],
  );

  // 第三段不像密钥（含 0/1/8/9 或符号）时，算密码的一部分
  const notKey = core.parseAccountsText('user_6@example.com----TestPass123!----abcd12345678');
  assert.deepEqual([notKey.accounts[0].password, notKey.accounts[0].secret], ['TestPass123!----abcd12345678', null]);
});

// ---------------------------------------------------------------------------
// OAuth
// ---------------------------------------------------------------------------

test('PKCE 挑战值与 RFC 7636 附录 B 一致', () => {
  const verifier = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
  assert.equal(crypto.createHash('sha256').update(verifier).digest('base64url'), 'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM');
  const pkce = core.createPkce();
  assert.equal(pkce.verifier.length, 43);
  assert.equal(pkce.challenge.length, 43);
});

test('授权链接带齐 Cockpit Tools / Codex 使用的参数', () => {
  const url = new URL(
    core.buildAuthUrl({
      authorizeUrl: 'https://auth.openai.com/oauth/authorize',
      clientId: 'app_EMoamEEZ73f0CkXaXp7hrann',
      redirectUri: 'http://localhost:1455/auth/callback',
      scope: 'openid profile email offline_access api.connectors.read api.connectors.invoke',
      challenge: 'CH',
      state: 'ST',
      originator: 'Codex Desktop',
    }),
  );
  assert.equal(url.origin + url.pathname, 'https://auth.openai.com/oauth/authorize');
  const params = url.searchParams;
  assert.equal(params.get('response_type'), 'code');
  assert.equal(params.get('client_id'), 'app_EMoamEEZ73f0CkXaXp7hrann');
  assert.equal(params.get('redirect_uri'), 'http://localhost:1455/auth/callback');
  assert.equal(params.get('scope'), 'openid profile email offline_access api.connectors.read api.connectors.invoke');
  assert.equal(params.get('code_challenge'), 'CH');
  assert.equal(params.get('code_challenge_method'), 'S256');
  assert.equal(params.get('state'), 'ST');
  assert.equal(params.get('originator'), 'Codex Desktop');
  assert.equal(params.get('id_token_add_organizations'), 'true');
  assert.equal(params.get('codex_cli_simplified_flow'), 'true');
  assert.ok(url.search.includes('originator=Codex%20Desktop'));
});

test('回调链接解析：校验 state、提取 code', () => {
  assert.equal(core.parseCallbackUrl('http://localhost:1455/auth/callback?code=abc&state=xyz', 'xyz'), 'abc');
  assert.equal(core.parseCallbackUrl('/auth/callback?state=xyz&code=abc', 'xyz'), 'abc');
  assert.equal(core.parseCallbackUrl('code=abc&state=xyz', 'xyz'), 'abc');
  assert.throws(() => core.parseCallbackUrl('http://localhost:1455/auth/callback?code=abc&state=other', 'xyz'), /state/);
  assert.throws(() => core.parseCallbackUrl('http://localhost:1455/auth/callback?error=access_denied', 'xyz'), /拒绝/);
  assert.throws(() => core.parseCallbackUrl('http://localhost:1455/auth/callback?state=xyz', 'xyz'), /code/);
  assert.throws(() => core.parseCallbackUrl('   ', 'xyz'), /为空/);
});

test('从令牌里取邮箱 / 套餐 / 账号 ID，并生成 auth.json 格式', () => {
  const tokens = {
    id_token: jwt({ email: 'A@Example.com', sub: 'user-1', 'https://api.openai.com/auth': { chatgpt_user_id: 'user-1', chatgpt_plan_type: 'plus' } }),
    access_token: jwt({ exp: 1900000000, 'https://api.openai.com/auth': { chatgpt_account_id: 'acct-1', organization_id: 'org-9' } }),
    refresh_token: 'rt',
  };
  const summary = core.summarizeTokens(tokens);
  assert.equal(summary.email, 'A@Example.com');
  assert.equal(summary.accountId, 'acct-1');
  assert.equal(summary.organizationId, 'org-9');
  assert.equal(summary.planType, 'plus');
  assert.equal(summary.userId, 'user-1');
  assert.equal(summary.accessTokenExpiresAt, 1900000000000);

  assert.deepEqual(core.buildAuthFile(tokens, summary, new Date('2026-12-19T00:00:00Z')), {
    auth_mode: 'chatgpt',
    OPENAI_API_KEY: null,
    tokens: { id_token: tokens.id_token, access_token: tokens.access_token, refresh_token: 'rt', account_id: 'acct-1' },
    last_refresh: '2026-12-19T00:00:00.000Z',
  });
  const noRefresh = core.buildAuthFile({ id_token: 'a', access_token: 'b' }, { accountId: null });
  assert.equal('refresh_token' in noRefresh.tokens, false);
  assert.equal('account_id' in noRefresh.tokens, false);
  assert.equal(core.summarizeTokens({ id_token: 'garbage', access_token: '' }).email, '');
  assert.equal(core.safeFileName('bad name+tag@example.com'), 'bad_name+tag@example.com');
});

test('读取 Cockpit 账号库时只认 OAuth 账号文件，且不带回令牌', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cl-unit-'));
  try {
    const accounts = path.join(dir, 'codex_accounts');
    fs.mkdirSync(accounts);
    fs.writeFileSync(
      path.join(accounts, `codex_${'a'.repeat(32)}.json`),
      JSON.stringify({ id: 'x', email: 'Someone@Example.com', plan_type: 'plus', tokens: { access_token: 'secret-value' } }),
    );
    fs.writeFileSync(path.join(accounts, 'codex_apikey_abc.json'), JSON.stringify({ email: 'k@x.com' }));
    fs.writeFileSync(path.join(accounts, `codex_${'b'.repeat(32)}.json`), '{broken');
    const list = core.readCockpitAccounts(dir);
    assert.deepEqual(
      list.map((a) => a.email),
      ['Someone@Example.com'],
    );
    assert.equal(JSON.stringify(list).includes('secret-value'), false);
    assert.deepEqual(core.readCockpitAccounts(path.join(dir, 'missing')), []);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// HTTP 客户端（直连 / HTTP 代理 / SOCKS5 代理）
// ---------------------------------------------------------------------------

async function startOrigin() {
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    if (url.pathname === '/json') {
      const body = JSON.stringify({ method: req.method, body: Buffer.concat(chunks).toString(), contentType: req.headers['content-type'] });
      res.writeHead(200, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
      return res.end(body);
    }
    if (url.pathname === '/chunked') {
      res.writeHead(200, { 'content-type': 'text/plain', 'transfer-encoding': 'chunked' });
      res.write('hello ');
      setTimeout(() => {
        res.write('world');
        res.end('!');
      }, 20);
      return;
    }
    if (url.pathname === '/eof') {
      res.writeHead(200, { 'content-type': 'text/plain' });
      return res.end('no length header');
    }
    if (url.pathname === '/big') {
      const body = Buffer.alloc(200 * 1024, 0x61);
      res.writeHead(200, { 'content-type': 'text/plain', 'content-length': body.length });
      return res.end(body);
    }
    if (url.pathname === '/delay') {
      return setTimeout(() => res.end('late'), 1500);
    }
    if (url.pathname === '/status/403') {
      res.writeHead(403, { 'content-type': 'application/json' });
      return res.end('{"error":{"code":"unsupported_country_region_territory"}}');
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    port,
    url: (p) => `http://127.0.0.1:${port}${p}`,
    close: () =>
      new Promise((resolve) => {
        server.closeAllConnections();
        server.close(resolve);
      }),
  };
}

function startConnectProxy({ requireAuth = false, reject = false } = {}) {
  const proxy = { connections: 0, server: net.createServer() };
  proxy.destroyConnections = trackConnections(proxy.server);
  proxy.server.on('connection', (client) => {
    proxy.connections += 1;
    let buffer = Buffer.alloc(0);
    const onData = (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      const end = buffer.indexOf('\r\n\r\n');
      if (end === -1) return;
      client.removeListener('data', onData);
      const head = buffer.subarray(0, end).toString();
      const match = head.match(/^CONNECT ([^:\s]+):(\d+) HTTP\/1\.1/);
      const authLine = head.match(/proxy-authorization: basic (.+)$/im);
      const authOk = !requireAuth || (Boolean(authLine) && Buffer.from(authLine[1].trim(), 'base64').toString() === 'u:p');
      if (!match || reject || !authOk) {
        const status = reject ? '403 Forbidden' : !authOk ? '407 Proxy Authentication Required' : '400 Bad Request';
        client.end(`HTTP/1.1 ${status}\r\nContent-Length: 0\r\n\r\n`);
        return;
      }
      const upstream = net.connect(Number(match[2]), match[1], () => {
        client.write('HTTP/1.1 200 Connection established\r\n\r\n');
        if (buffer.length > end + 4) upstream.write(buffer.subarray(end + 4));
        upstream.pipe(client);
        client.pipe(upstream);
      });
      upstream.on('error', () => client.destroy());
      client.on('error', () => upstream.destroy());
    };
    client.on('data', onData);
  });
  return new Promise((resolve) => proxy.server.listen(0, '127.0.0.1', () => {
    proxy.port = proxy.server.address().port;
    resolve(proxy);
  }));
}

function startSocks5Proxy() {
  const proxy = { connections: 0, server: net.createServer() };
  proxy.destroyConnections = trackConnections(proxy.server);
  proxy.server.on('connection', (client) => {
    proxy.connections += 1;
    let stage = 0;
    let buffer = Buffer.alloc(0);
    const onData = (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (stage === 0) {
        // 打招呼：VER + NMETHODS + METHODS...
        if (buffer.length < 2) return;
        const greetingLength = 2 + buffer[1];
        if (buffer.length < greetingLength) return;
        client.write(Buffer.from([5, 0]));
        buffer = buffer.subarray(greetingLength);
        stage = 1;
      }
      if (stage === 1) {
        if (buffer.length < 5) return;
        const atyp = buffer[3];
        const addressLength = atyp === 1 ? 4 : atyp === 4 ? 16 : buffer[4];
        const total = atyp === 3 ? 5 + addressLength + 2 : atyp === 1 ? 10 : 22;
        if (buffer.length < total) return;
        const host = atyp === 1 ? Array.from(buffer.subarray(4, 8)).join('.') : buffer.subarray(5, 5 + addressLength).toString();
        const port = buffer.readUInt16BE(atyp === 3 ? 5 + addressLength : atyp === 1 ? 8 : 20);
        client.removeListener('data', onData);
        const upstream = net.connect(port, host, () => {
          client.write(Buffer.from([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]));
          upstream.pipe(client);
          client.pipe(upstream);
        });
        upstream.on('error', () => client.destroy());
        client.on('error', () => upstream.destroy());
      }
    };
    client.on('data', onData);
  });
  return new Promise((resolve) => proxy.server.listen(0, '127.0.0.1', () => {
    proxy.port = proxy.server.address().port;
    resolve(proxy);
  }));
}

// 测试用的代理：记录所有连接，关闭时一并断开，避免残留连接让测试进程不退出
function trackConnections(server) {
  const sockets = new Set();
  server.on('connection', (socket) => {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  return () => {
    for (const socket of sockets) socket.destroy();
  };
}

const closeProxy = (proxy) =>
  new Promise((resolve) => {
    proxy.destroyConnections();
    proxy.server.close(() => resolve());
  });

test('httpRequest 直连：Content-Length、分块、无长度和大响应都能读完整', async () => {
  const origin = await startOrigin();
  try {
    const post = await httpRequest({ method: 'POST', url: origin.url('/json'), headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: 'a=1&b=2' });
    assert.equal(post.status, 200);
    assert.deepEqual(JSON.parse(post.text), { method: 'POST', body: 'a=1&b=2', contentType: 'application/x-www-form-urlencoded' });

    const chunked = await httpRequest({ url: origin.url('/chunked') });
    assert.equal(chunked.text, 'hello world!');

    const eof = await httpRequest({ url: origin.url('/eof') });
    assert.equal(eof.text, 'no length header');

    const big = await httpRequest({ url: origin.url('/big') });
    assert.equal(big.body.length, 200 * 1024);

    const forbidden = await httpRequest({ url: origin.url('/status/403') });
    assert.equal(forbidden.status, 403);
    assert.equal(JSON.parse(forbidden.text).error.code, 'unsupported_country_region_territory');

    await assert.rejects(httpRequest({ url: origin.url('/delay'), timeoutMs: 400 }), /超时/);
    await assert.rejects(httpRequest({ url: 'ftp://127.0.0.1/x' }), /协议/);
  } finally {
    await origin.close();
  }
});

test('httpRequest 经 HTTP CONNECT 代理转发', async () => {
  const origin = await startOrigin();
  const proxy = await startConnectProxy();
  try {
    const response = await httpRequest({ method: 'POST', url: origin.url('/json'), body: 'x=1', proxy: `http://127.0.0.1:${proxy.port}` });
    assert.equal(response.status, 200);
    assert.equal(JSON.parse(response.text).body, 'x=1');
    assert.equal(proxy.connections, 1);
  } finally {
    await closeProxy(proxy);
    await origin.close();
  }
});

test('HTTP 代理需要账号密码时会带上凭据，被拒绝时报错清楚', async () => {
  const origin = await startOrigin();
  const authed = await startConnectProxy({ requireAuth: true });
  const rejecting = await startConnectProxy({ reject: true });
  try {
    const ok = await httpRequest({ url: origin.url('/eof'), proxy: `http://u:p@127.0.0.1:${authed.port}` });
    assert.equal(ok.text, 'no length header');
    await assert.rejects(httpRequest({ url: origin.url('/eof'), proxy: `http://127.0.0.1:${authed.port}` }), /407|代理/);
    await assert.rejects(httpRequest({ url: origin.url('/eof'), proxy: `http://127.0.0.1:${rejecting.port}` }), /403/);
  } finally {
    await closeProxy(authed);
    await closeProxy(rejecting);
    await origin.close();
  }
});

test('httpRequest 经 SOCKS5 代理转发', async () => {
  const origin = await startOrigin();
  const proxy = await startSocks5Proxy();
  try {
    const response = await httpRequest({ method: 'POST', url: origin.url('/json'), body: 's=1', proxy: `socks5://127.0.0.1:${proxy.port}` });
    assert.equal(JSON.parse(response.text).body, 's=1');
    assert.equal(proxy.connections, 1);
  } finally {
    await closeProxy(proxy);
    await origin.close();
  }
});

test('代理地址解析兼容常见写法，支持 https 代理并隐藏账号密码', () => {
  assert.deepEqual(parseProxy('127.0.0.1:7890'), { type: 'http', secure: false, host: '127.0.0.1', port: 7890, username: null, password: null });
  assert.equal(parseProxy('socks5h://127.0.0.1:1080').type, 'socks5');
  assert.equal(parseProxy('socks5://127.0.0.1').port, 1080);
  assert.deepEqual(parseProxy('https://u:p%40x@proxy.example'), {
    type: 'http',
    secure: true,
    host: 'proxy.example',
    port: 443,
    username: 'u',
    password: 'p@x',
  });
  assert.equal(maskProxy('http://u:p@127.0.0.1:7890'), 'http://***@127.0.0.1:7890');
  assert.equal(maskProxy('socks5://user:pass@127.0.0.1:1080'), 'socks5://***@127.0.0.1:1080');
  assert.equal(maskProxy('http://user:p@ss@127.0.0.1:7890'), 'http://***@127.0.0.1:7890');
  assert.equal(maskProxy('http://127.0.0.1:7890'), 'http://127.0.0.1:7890');
  assert.equal(maskProxy(null), null);
  assert.throws(() => parseProxy('ftp://x'), /不支持/);
  assert.throws(() => parseProxy('http://'), /格式/);
  assert.throws(() => parseProxy('http://user:secret@'), (err) => /格式/.test(err.message) && !err.message.includes('secret'));
});

test('系统代理检测优先读环境变量', () => {
  process.env.HTTPS_PROXY = 'http://127.0.0.1:7890';
  try {
    assert.equal(sysproxy.detectSystemProxy(), 'http://127.0.0.1:7890');
  } finally {
    delete process.env.HTTPS_PROXY;
  }
});

// ---------------------------------------------------------------------------
// 回调服务
// ---------------------------------------------------------------------------

test('回调服务校验 state，端口被占用时自动换端口，并尽量同时监听 IPv6 回环', async () => {
  const blocker = http.createServer();
  await new Promise((resolve) => blocker.listen(0, '127.0.0.1', resolve));
  const busyPort = blocker.address().port;

  const callback = await startCallbackServer({ preferredPort: busyPort, state: 's1' });
  const results = [];
  callback.onResult((result) => results.push(result));
  try {
    assert.notEqual(callback.port, busyPort);
    assert.equal(callback.redirectUri, `http://localhost:${callback.port}/auth/callback`);

    const wrong = await fetch(`${callback.redirectUri}?code=c1&state=wrong`);
    assert.equal(wrong.status, 200);
    assert.match(await wrong.text(), /授权未完成/);
    assert.deepEqual(results, [], 'state 不对的请求不应通知监听方');

    const denied = await fetch(`${callback.redirectUri}?error=access_denied&error_description=user+cancelled`);
    assert.match(await denied.text(), /授权未完成/);

    const right = await fetch(`${callback.redirectUri}?code=c1&state=s1`);
    assert.match(await right.text(), /授权成功/);

    assert.equal((await fetch(`http://localhost:${callback.port}/elsewhere`)).status, 404);

    const ipv6Available = await new Promise((resolve) => {
      const probe = net.createServer();
      probe.once('error', () => resolve(false));
      probe.listen(0, '::1', () => probe.close(() => resolve(true)));
    });
    if (ipv6Available) {
      const viaV6 = await fetch(`http://[::1]:${callback.port}/auth/callback?code=c2&state=wrong`);
      assert.equal(viaV6.status, 200);
      assert.match(await viaV6.text(), /授权未完成/);
    }

    assert.deepEqual(results, [
      { ok: false, error: '授权被拒绝：access_denied（user cancelled）' },
      { ok: true, code: 'c1' },
    ]);
  } finally {
    await callback.close();
    await new Promise((resolve) => blocker.close(resolve));
  }
});

// ---------------------------------------------------------------------------
// 队列调度（用桩替代浏览器与网络）
// ---------------------------------------------------------------------------

function makeStubDeps(overrides = {}) {
  const calls = { exchange: [], write: [], launch: 0 };
  const settings = {
    browserMode: 'manual',
    autofill: false,
    callbackPort: 0,
    timeoutMinutes: 5,
    skipIfInCockpit: false,
    allowedHosts: [],
    ...(overrides.settings || {}),
  };
  const deps = {
    settings,
    constants: { authorizeUrl: 'http://example.invalid/authorize', clientId: 'cid', scope: 'scopeA', originator: 'origin' },
    log: overrides.log || (() => {}),
    startCallback: (opts) => startCallbackServer({ ...opts, preferredPort: 0 }),
    launchBrowser: async () => {
      calls.launch += 1;
      if (overrides.browser) return overrides.browser();
      throw new Error('桩环境没有浏览器');
    },
    closeBrowser: async (session) => {
      if (overrides.closeBrowser) return overrides.closeBrowser(session);
    },
    startAutofill: () => () => {},
    exchange: async (input) => {
      calls.exchange.push(input);
      if (overrides.exchangeError) throw new Error(overrides.exchangeError);
      return overrides.tokens || { id_token: jwt({ email: 'a@x.com' }), access_token: jwt({}), refresh_token: 'rt' };
    },
    writeResult: (input) => {
      calls.write.push(input);
      return {
        mismatch: !overrides.unverified && Boolean(overrides.mismatch),
        unverified: Boolean(overrides.unverified),
        authorizedEmail: overrides.unverified ? '（令牌里没有邮箱信息）' : overrides.mismatch ? 'other@x.com' : 'a@x.com',
        planType: 'plus',
        file: 'a.json',
        combinedFile: 'all.json',
      };
    },
    cockpitEmails: () => new Set(overrides.inCockpit || []),
  };
  return { deps, calls, settings };
}

function parsedAccounts(...emails) {
  return emails.map((email, index) => ({ email, password: `pw-${index}`, secret: null, secretWarning: null, line: index + 1 }));
}

test('粘贴回调后完成登录：state 校验、换取令牌、写结果', async () => {
  const { deps, calls } = makeStubDeps();
  const runner = new Runner(deps);
  runner.addAccounts(parsedAccounts('a@x.com'));
  assert.equal((await runner.start()).ok, true);
  await waitFor(() => runner.current);
  const current = runner.current;
  assert.match(current.account.authUrl, /^http:\/\/example\.invalid\/authorize\?/);
  assert.ok(current.account.authUrl.includes(`redirect_uri=${encodeURIComponent(current.redirectUri)}`));
  assert.equal(runner.submitCallback('code=abc&state=nope').ok, false);
  assert.equal(runner.current, current);
  assert.equal(runner.submitCallback(`code=abc&state=${current.state}`).ok, true);
  await waitFor(() => !runner.running);
  const account = runner.accounts[0];
  assert.equal(account.status, 'success');
  assert.equal(calls.exchange.length, 1);
  assert.equal(calls.exchange[0].code, 'abc');
  assert.equal(calls.exchange[0].codeVerifier.length, 43);
  assert.equal(calls.exchange[0].redirectUri, current.redirectUri);
  assert.equal(calls.write.length, 1);
  assert.equal(runner.current, null);
  const snapshot = runner.snapshot();
  assert.equal('password' in snapshot[0], false);
  assert.equal(snapshot[0].authUrl, null);
});

test('换取令牌失败或授权被拒绝都会标记失败', async () => {
  const failing = makeStubDeps({ exchangeError: '令牌接口返回 HTTP 401' });
  const runner = new Runner(failing.deps);
  runner.addAccounts(parsedAccounts('a@x.com'));
  await runner.start();
  await waitFor(() => runner.current);
  runner.submitCallback(`code=abc&state=${runner.current.state}`);
  await waitFor(() => !runner.running);
  assert.equal(runner.accounts[0].status, 'failed');
  assert.match(runner.accounts[0].error, /换取令牌失败.*401/);

  const denied = makeStubDeps();
  const second = new Runner(denied.deps);
  second.addAccounts(parsedAccounts('b@x.com'));
  await second.start();
  await waitFor(() => second.current);
  second.signal(second.current.token, 'callbackError', { ok: false, error: '授权被拒绝：access_denied' });
  await waitFor(() => !second.running);
  assert.equal(second.accounts[0].status, 'failed');
  assert.match(second.accounts[0].error, /access_denied/);
});

test('授权回来的邮箱和队列不一致时标记“账号不符”', async () => {
  const { deps } = makeStubDeps({ mismatch: true });
  const runner = new Runner(deps);
  runner.addAccounts(parsedAccounts('a@x.com'));
  await runner.start();
  await waitFor(() => runner.current);
  runner.submitCallback(`code=abc&state=${runner.current.state}`);
  await waitFor(() => !runner.running);
  assert.equal(runner.accounts[0].status, 'mismatch');
  assert.match(runner.accounts[0].error, /other@x\.com/);
});

test('令牌里没有邮箱时标记“无法核对”，不按成功处理', async () => {
  const { deps } = makeStubDeps({ unverified: true });
  const runner = new Runner(deps);
  runner.addAccounts(parsedAccounts('a@x.com'));
  await runner.start();
  await waitFor(() => runner.current);
  runner.submitCallback(`code=abc&state=${runner.current.state}`);
  await waitFor(() => !runner.running);
  assert.equal(runner.accounts[0].status, 'unverified');
  assert.match(runner.accounts[0].error, /没有邮箱信息/);
  assert.equal(runner.accounts[0].inCockpit, false);
});

test('已在 Cockpit 中的账号默认跳过，关掉开关后照常上号', async () => {
  const skipping = makeStubDeps({ inCockpit: ['a@x.com'] });
  skipping.settings.skipIfInCockpit = true;
  const runner = new Runner(skipping.deps);
  runner.addAccounts(parsedAccounts('a@x.com'));
  assert.equal((await runner.start()).ok, false);
  assert.equal(runner.accounts[0].status, 'skipped');
  assert.equal(runner.accounts[0].inCockpit, true);

  const forcing = makeStubDeps({ inCockpit: ['a@x.com'] });
  const second = new Runner(forcing.deps);
  second.addAccounts(parsedAccounts('a@x.com'));
  assert.equal((await second.start()).ok, true);
  await waitFor(() => second.current);
  second.requestStop();
  await waitFor(() => !second.running);
});

test('已结束的账号再贴一次卡密会按新卡密重新排队，排队中或进行中的不重复加入', async () => {
  const { deps } = makeStubDeps();
  const runner = new Runner(deps);
  runner.addAccounts(parsedAccounts('a@x.com'));
  assert.equal(runner.addAccounts(parsedAccounts('a@x.com')), 0); // 排队中不重复加入
  await runner.start();
  await waitFor(() => runner.current);
  // 正在上号时不重复加入
  assert.equal(runner.addAccounts([{ email: 'a@x.com', password: 'pw-new', secret: null, secretWarning: null, line: 2 }]), 0);
  runner.submitCallback(`code=abc&state=${runner.current.state}`);
  await waitFor(() => !runner.running);
  assert.equal(runner.accounts[0].status, 'success');

  // 例如授权异常要重新登录：再贴一次卡密，按新卡密重新排队
  assert.equal(runner.addAccounts([{ email: 'A@x.com', password: 'pw-new', secret: null, secretWarning: null, line: 3 }]), 1);
  assert.equal(runner.accounts.length, 1);
  assert.equal(runner.accounts[0].status, 'pending');
  assert.equal(runner.accounts[0].password, 'pw-new');
  assert.equal(runner.accounts[0].error, null);

  assert.equal((await runner.start()).ok, true);
  await waitFor(() => runner.current);
  runner.submitCallback(`code=abc&state=${runner.current.state}`);
  await waitFor(() => !runner.running);
  assert.equal(runner.accounts[0].status, 'success');
});

test('立即停止会取消当前账号；超时记为失败', async () => {
  const stopped = makeStubDeps();
  const runner = new Runner(stopped.deps);
  runner.addAccounts(parsedAccounts('a@x.com', 'b@x.com'));
  await runner.start();
  await waitFor(() => runner.current);
  runner.requestStop();
  await waitFor(() => !runner.running);
  assert.equal(runner.accounts[0].status, 'cancelled');
  assert.equal(runner.accounts[1].status, 'pending');
  assert.equal(runner.retryAccount(runner.accounts[0].id), true);
  assert.equal(runner.accounts[0].status, 'pending');

  const timingOut = makeStubDeps({ settings: { timeoutMinutes: 0.01 } });
  const second = new Runner(timingOut.deps);
  second.addAccounts(parsedAccounts('c@x.com'));
  await second.start();
  await waitFor(() => !second.running, 4000);
  assert.equal(second.accounts[0].status, 'failed');
  assert.match(second.accounts[0].error, /没有完成授权/);
});

test('浏览器窗口提前关闭：短时间内回调仍算数，否则记为取消', async () => {
  const graceful = makeStubDeps({
    settings: { browserMode: 'auto' },
    browser: () => ({ debuggingPort: 0, profileDir: 'x', exited: sleep(100) }),
  });
  const runner = new Runner(graceful.deps);
  runner.addAccounts(parsedAccounts('a@x.com'));
  await runner.start();
  await waitFor(() => runner.current);
  await sleep(350); // 此时“浏览器已关闭”，进入 1.5 秒宽限
  runner.submitCallback(`code=abc&state=${runner.current.state}`);
  await waitFor(() => !runner.running);
  assert.equal(runner.accounts[0].status, 'success');
  assert.equal(graceful.calls.launch, 1);

  const abandoned = makeStubDeps({
    settings: { browserMode: 'auto' },
    browser: () => ({ debuggingPort: 0, profileDir: 'x', exited: sleep(100) }),
  });
  const second = new Runner(abandoned.deps);
  second.addAccounts(parsedAccounts('b@x.com'));
  await second.start();
  await waitFor(() => !second.running, 6000);
  assert.equal(second.accounts[0].status, 'cancelled');
  assert.match(second.accounts[0].error, /浏览器窗口/);
});

test('浏览器启动失败时降级为手动链接，不中断队列', async () => {
  const { deps } = makeStubDeps({ settings: { browserMode: 'auto' } });
  const runner = new Runner(deps);
  runner.addAccounts(parsedAccounts('a@x.com'));
  await runner.start();
  await waitFor(() => runner.current);
  await waitFor(() => /浏览器没能自动打开/.test(runner.accounts[0].note));
  runner.submitCallback(`code=abc&state=${runner.current.state}`);
  await waitFor(() => !runner.running);
  assert.equal(runner.accounts[0].status, 'success');
});

test('浏览器启动失败时把临时配置目录清掉，页面选择优先匹配登录域名', async () => {
  assert.ok(Array.isArray(browserLib.detectBrowsers()));
  assert.equal(browserLib.hostAllowed('auth.openai.com', ['*.openai.com']), true);
  assert.equal(browserLib.hostAllowed('evilopenai.com', ['*.openai.com']), false);
  const picked = browserLib.pickPage(
    [{ url: 'chrome://newtab/' }, { url: 'https://auth.openai.com/log-in' }, { url: 'https://example.invalid/' }],
    ['*.openai.com'],
  );
  assert.equal(picked.url, 'https://auth.openai.com/log-in');

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cl-browser-'));
  try {
    await browserLib.closeBrowser({
      proc: { exitCode: 0, signalCode: null, kill: () => {} },
      debuggingPort: 1,
      profileDir: path.join(dir, 'profile-x'),
      exited: Promise.resolve({ code: 0 }),
    });
    assert.equal(fs.existsSync(path.join(dir, 'profile-x')), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('关闭浏览器失败不会中断队列里的下一个账号', async () => {
  const logs = [];
  const { deps } = makeStubDeps({
    settings: { browserMode: 'auto' },
    log: (message) => logs.push(message),
    browser: () => ({ debuggingPort: 0, profileDir: 'x', exited: new Promise(() => {}) }),
    closeBrowser: async () => {
      throw new Error('临时目录被占用');
    },
  });
  const runner = new Runner(deps);
  runner.addAccounts(parsedAccounts('a@x.com', 'b@x.com'));
  assert.equal((await runner.start()).ok, true);
  await waitFor(() => runner.current);
  runner.submitCallback(`code=abc&state=${runner.current.state}`);
  await waitFor(() => runner.accounts[0].status === 'success' && runner.current && runner.current.account.email === 'b@x.com');
  runner.submitCallback(`code=abc&state=${runner.current.state}`);
  await waitFor(() => !runner.running);
  assert.deepEqual(
    runner.accounts.map((a) => a.status),
    ['success', 'success'],
  );
  assert.ok(logs.some((line) => /关闭浏览器失败.*临时目录被占用/.test(line)));
});

// ---------------------------------------------------------------------------
// 日志增量核对、代理动态检测、数据目录与配置校验
// ---------------------------------------------------------------------------

test('按新增内容核对 Cockpit 日志：推送前的旧记录不算，分块追加和跨天新文件都能数到', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cl-log-tail-'));
  try {
    const logs = path.join(dir, 'logs');
    fs.mkdirSync(logs);
    const stamp = (second) => `2026-12-19T23:59:${second}.000000+08:00  INFO Codex 账号已保存: email=a***@x.com, account_id=Some("x")`;
    const file1 = path.join(logs, 'app.log.2026-12-19');
    fs.writeFileSync(file1, `${stamp('00')}\n`, 'utf8');
    const tail = cockpitLib.createSavedLogTail(dir);
    assert.deepEqual(tail.readNew(), []);

    // 分块追加：恰好把“账号”两个字从 UTF-8 字节中间切开，换行前不计数
    const bytes = Buffer.from(`${stamp('01')}\n`, 'utf8');
    const cut = bytes.indexOf(Buffer.from('账号', 'utf8')) + 1;
    fs.appendFileSync(file1, bytes.subarray(0, cut));
    assert.deepEqual(tail.readNew(), []);
    fs.appendFileSync(file1, bytes.subarray(cut));
    assert.deepEqual(tail.readNew(), ['2026-12-19T23:59:01']);

    fs.appendFileSync(file1, `${stamp('02')}\r\n`, 'utf8');
    const file2 = path.join(logs, 'app.log.2026-12-20');
    fs.writeFileSync(
      file2,
      '2026-12-20T00:00:05.000000+08:00  INFO Codex 账号已保存: email=b***@x.com, account_id=Some("y")\r\n',
      'utf8',
    );
    assert.deepEqual(tail.readNew(), ['2026-12-19T23:59:02', '2026-12-20T00:00:05']);
    assert.deepEqual(tail.readNew(), []);

    // 只认 app.log.YYYY-MM-DD
    fs.appendFileSync(
      path.join(logs, 'codex-api.log.2026-12-20'),
      '2026-12-20T00:00:06.000000+08:00  INFO Codex 账号已保存: email=c***@x.com\n',
      'utf8',
    );
    assert.deepEqual(tail.readNew(), []);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('数据目录：环境变量优先，程序目录不可写时回退到用户目录', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cl-datadir-'));
  try {
    const envDir = path.join(root, 'env-data');
    const explicit = resolveDataDir({ preferred: path.join(root, 'unused'), env: { COCKPIT_LOADER_DATA_DIR: envDir }, fallback: path.join(root, 'fallback') });
    assert.equal(explicit.dir, path.resolve(envDir));
    assert.equal(explicit.notice, '');
    assert.equal(fs.existsSync(envDir), true);

    const preferred = path.join(root, 'preferred');
    const normal = resolveDataDir({ preferred, env: {}, fallback: path.join(root, 'fallback') });
    assert.equal(normal.dir, path.resolve(preferred));
    assert.equal(normal.notice, '');
    assert.equal(fs.existsSync(preferred), true);

    const blocker = path.join(root, 'not-a-dir');
    fs.writeFileSync(blocker, 'x');
    const fallback = path.join(root, 'fallback');
    const moved = resolveDataDir({ preferred: path.join(blocker, 'sub'), env: {}, fallback });
    assert.equal(moved.dir, path.resolve(fallback));
    assert.match(moved.notice, /程序目录不可写/);
    assert.equal(fs.existsSync(fallback), true);

    assert.throws(
      () => resolveDataDir({ preferred: path.join(root, 'p'), env: { COCKPIT_LOADER_DATA_DIR: path.join(blocker, 'sub') }, fallback }),
      /不可写/,
    );
    assert.throws(
      () => resolveDataDir({ preferred: path.join(blocker, 'pref'), env: {}, fallback: path.join(blocker, 'sub') }),
      /回退目录也不可用/,
    );
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('启动时只清理超过 24 小时的旧浏览器临时配置', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cl-profiles-'));
  try {
    const oldDir = path.join(root, 'profile-old');
    const freshDir = path.join(root, 'profile-fresh');
    const otherDir = path.join(root, 'keep-old');
    for (const dir of [oldDir, freshDir, otherDir]) fs.mkdirSync(path.join(dir, 'Default'), { recursive: true });
    const old = new Date(Date.now() - 2 * 24 * 60 * 60 * 1000);
    fs.utimesSync(oldDir, old, old);
    fs.utimesSync(otherDir, old, old);
    assert.equal(await browserLib.cleanupStaleProfiles({ profileRoot: root, maxAgeMs: 24 * 60 * 60 * 1000 }), 1);
    assert.equal(fs.existsSync(oldDir), false);
    assert.equal(fs.existsSync(freshDir), true);
    assert.equal(fs.existsSync(otherDir), true);
    assert.equal(await browserLib.cleanupStaleProfiles({ profileRoot: path.join(root, 'missing') }), 0);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('换取令牌失败重试时会重新检测系统代理，连接检查也强制刷新', { timeout: 30000 }, async () => {
  let hits = 0;
  const tokenServer = http.createServer((req, res) => {
    hits += 1;
    req.resume();
    req.on('end', () => {
      if (hits === 1) {
        res.writeHead(503, { 'content-type': 'application/json' });
        res.end('{"error":{"message":"temporary"}}');
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ id_token: 'id', access_token: 'access', refresh_token: 'refresh' }));
    });
  });
  await new Promise((resolve) => tokenServer.listen(0, '127.0.0.1', resolve));
  const previous = process.env.COCKPIT_LOADER_TOKEN_URL;
  process.env.COCKPIT_LOADER_TOKEN_URL = `http://127.0.0.1:${tokenServer.address().port}/oauth/token`;
  delete require.cache[require.resolve('../server')];
  const fresh = require('../server');
  const toolDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cl-proxy-'));
  try {
    const refreshes = [];
    const tokens = await fresh.exchangeTokens(
      { code: 'c', codeVerifier: 'v', redirectUri: 'http://localhost/cb' },
      {
        getProxy: (refresh) => {
          refreshes.push(Boolean(refresh));
          return null;
        },
        log: () => {},
      },
    );
    assert.equal(tokens.id_token, 'id');
    assert.deepEqual(refreshes, [false, true]);
    assert.equal(hits, 2);

    const app = fresh.createApp({ toolDir, skipSettingsFile: true, skipCockpitLookup: true, settings: { proxyMode: 'system' } });
    let calls = 0;
    app.refreshDetectedProxy = () => {
      calls += 1;
      app.detectedProxy = `http://127.0.0.1:${7900 + calls}`;
      app.detectedProxyAt = Date.now();
      return app.detectedProxy;
    };
    app.detectedProxyAt = Date.now();
    assert.equal(app.proxyForToken(false), app.detectedProxy);
    assert.equal(calls, 0);
    app.detectedProxyAt = Date.now() - 6000;
    assert.equal(app.proxyForToken(false), 'http://127.0.0.1:7901');
    assert.equal(calls, 1);
    assert.equal(app.proxyForToken(true), 'http://127.0.0.1:7902');
    assert.equal(calls, 2);
    app.settings.proxyMode = 'none';
    assert.equal(app.proxyForToken(false), null);
    assert.equal(calls, 2);

    app.settings.proxyMode = 'system';
    app.refreshDetectedProxy = () => {
      calls += 1;
      app.detectedProxy = 'http://user:secret@127.0.0.1:7890';
      app.detectedProxyAt = Date.now();
      return app.detectedProxy;
    };
    app.refreshDetectedProxy();
    const ui = await fresh.startServer(app, { port: 0 });
    try {
      const headers = { authorization: `Bearer ${app.apiToken}`, 'content-type': 'application/json' };
      const state = await fetch(`http://127.0.0.1:${ui.port}/api/state`, { headers }).then((r) => r.json());
      assert.equal(state.proxy.effective, 'http://***@127.0.0.1:7890');
      assert.equal(JSON.stringify(state.proxy).includes('secret'), false);

      // 连接检查走一次强制刷新（这里让它返回直连，避免真的去连本机 7890 端口）
      app.refreshDetectedProxy = () => {
        calls += 1;
        app.detectedProxy = null;
        app.detectedProxyAt = Date.now();
        return null;
      };
      const before = calls;
      const check = await fetch(`http://127.0.0.1:${ui.port}/api/check-connection`, { method: 'POST', headers, body: '{}' }).then((r) => r.json());
      assert.equal(calls, before + 1);
      assert.match(check.message, /经 直连/);
      assert.equal(check.message.includes('secret'), false);
    } finally {
      await ui.close();
    }
  } finally {
    fs.rmSync(toolDir, { recursive: true, force: true });
    await new Promise((resolve) => tokenServer.close(resolve));
    if (previous === undefined) delete process.env.COCKPIT_LOADER_TOKEN_URL;
    else process.env.COCKPIT_LOADER_TOKEN_URL = previous;
    delete require.cache[require.resolve('../server')];
  }
});

test('设置参数校验：非法值拒绝且不改动设置，损坏的配置文件按默认值兜底', async () => {
  const toolDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cl-settings-'));
  try {
    fs.writeFileSync(
      path.join(toolDir, 'settings.json'),
      JSON.stringify({
        browserId: 'chrome',
        browserMode: 'weird',
        autofill: 'yes',
        timeoutMinutes: 999,
        proxyMode: 'custom',
        proxyUrl: 'ftp://bad',
      }),
    );
    const broken = createApp({ toolDir, skipCockpitLookup: true });
    assert.equal(broken.settings.browserMode, DEFAULT_SETTINGS.browserMode);
    assert.equal(broken.settings.autofill, DEFAULT_SETTINGS.autofill);
    assert.equal(broken.settings.timeoutMinutes, DEFAULT_SETTINGS.timeoutMinutes);
    assert.equal(broken.settings.proxyMode, 'system');
    assert.equal(broken.settings.proxyUrl, '');

    fs.writeFileSync(
      path.join(toolDir, 'settings.json'),
      JSON.stringify({ timeoutMinutes: 12, browserMode: 'manual', proxyMode: 'custom', proxyUrl: 'http://127.0.0.1:7890' }),
    );
    const app = createApp({ toolDir, skipCockpitLookup: true });
    assert.equal(app.settings.timeoutMinutes, 12);
    assert.equal(app.settings.browserMode, 'manual');
    assert.equal(app.settings.proxyMode, 'custom');
    assert.equal(app.settings.proxyUrl, 'http://127.0.0.1:7890');

    const ui = await startServer(app, { port: 0 });
    const base = `http://127.0.0.1:${ui.port}`;
    const post = (pathname, body) =>
      fetch(`${base}${pathname}`, {
        method: 'POST',
        headers: { authorization: `Bearer ${app.apiToken}`, 'content-type': 'application/json' },
        body: JSON.stringify(body),
      });
    try {
      const invalidCases = [
        [{ timeoutMinutes: 0 }, /1–60/],
        [{ timeoutMinutes: 61 }, /1–60/],
        [{ timeoutMinutes: true }, /1–60/],
        [{ browserMode: 'phone' }, /auto 或 manual/],
        [{ proxyMode: 'pac' }, /system、none 或 custom/],
        [{ proxyMode: 'custom', proxyUrl: '' }, /请填写代理地址/],
        [{ proxyMode: 'custom', proxyUrl: 'ftp://127.0.0.1:21' }, /不支持/],
        [{ autofill: 'yes' }, /true 或 false/],
        [{ proxyUrl: { url: 'http://127.0.0.1:7890' } }, /文本/],
      ];
      for (const [body, expected] of invalidCases) {
        const res = await post('/api/settings', body);
        assert.equal(res.status, 400, JSON.stringify(body));
        const data = await res.json();
        assert.match(data.error, expected);
      }
      assert.equal(app.settings.timeoutMinutes, 12);
      assert.equal(app.settings.browserMode, 'manual');
      assert.equal(app.settings.proxyMode, 'custom');

      const saved = await post('/api/settings', {
        autoStartOnPaste: false,
        timeoutMinutes: 8,
        proxyMode: 'custom',
        proxyUrl: ' http://u:p@127.0.0.1:7890 ',
      });
      assert.equal(saved.status, 200);
      const savedData = await saved.json();
      assert.equal(savedData.settings.autoStartOnPaste, false);
      assert.equal(savedData.settings.timeoutMinutes, 8);
      assert.equal(savedData.settings.proxyUrl, 'http://u:p@127.0.0.1:7890');

      const state = await fetch(`${base}/api/state`, { headers: { authorization: `Bearer ${app.apiToken}` } }).then((r) => r.json());
      assert.equal(state.dataDir, toolDir);
      assert.equal(state.proxy.effective, 'http://***@127.0.0.1:7890');
      assert.equal(JSON.stringify(state.proxy).includes('u:p'), false);
    } finally {
      await ui.close();
    }
  } finally {
    fs.rmSync(toolDir, { recursive: true, force: true });
  }
});

test('推送取包地址使用一次性令牌：取走后失效，固定访问令牌不能取包', async () => {
  const toolDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cl-bundle-token-'));
  let ui = null;
  let pushPromise = null;
  try {
    const app = createApp({
      toolDir,
      skipSettingsFile: true,
      skipCockpitLookup: true,
      cockpitDataDir: path.join(toolDir, 'cockpit'),
      settings: { browserMode: 'manual', autofill: false, proxyMode: 'none', callbackPort: 0 },
      pushTimeouts: { fetchMs: 3000, confirmMs: 150 },
    });
    const runDir = path.join(toolDir, 'output', 'run-test');
    fs.mkdirSync(runDir, { recursive: true });
    const bundleContent = JSON.stringify([{ auth_mode: 'chatgpt', tokens: { account_id: 'acct-test' } }]);
    fs.writeFileSync(path.join(runDir, 'cockpit-import-all.json'), bundleContent);
    app.state.runDir = runDir;
    app.state.imported = [{ auth_mode: 'chatgpt', tokens: { account_id: 'acct-test' } }];
    ui = await startServer(app, { port: 0 });

    let importUrl = '';
    pushPromise = pushToCockpit(app, {
      reason: 'manual',
      send: async ({ link }) => {
        importUrl = new URL(link).searchParams.get('import_url');
      },
    });
    await waitFor(() => Boolean(importUrl));
    const url = new URL(importUrl);
    assert.equal(url.origin, `http://127.0.0.1:${ui.port}`);
    assert.equal(url.pathname, '/api/import/bundle');
    assert.ok(url.searchParams.get('v'));
    assert.ok(url.searchParams.get('t'));
    assert.notEqual(url.searchParams.get('t'), app.apiToken);
    assert.equal(importUrl.includes(app.apiToken), false);

    // 错误令牌和固定访问令牌都取不到，也不会消耗掉导入包
    const wrongToken = new URL(importUrl);
    wrongToken.searchParams.set('t', 'not-the-token');
    assert.equal((await fetch(wrongToken)).status, 401);
    const fixedToken = new URL(importUrl);
    fixedToken.searchParams.set('t', app.apiToken);
    assert.equal((await fetch(fixedToken)).status, 401);

    const first = await fetch(importUrl);
    assert.equal(first.status, 200);
    assert.equal(await first.text(), bundleContent);
    assert.equal((await fetch(importUrl)).status, 404, '取走后的链接应失效');

    const result = await pushPromise;
    assert.equal(result.status, 'fetched');
  } finally {
    if (pushPromise) await pushPromise.catch(() => {});
    if (ui) await ui.close();
    fs.rmSync(toolDir, { recursive: true, force: true });
  }
});

test('单实例锁：已有实例运行时返回其地址，过期或损坏的锁会被接管', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cl-lock-'));
  try {
    const lockFile = path.join(root, '.cockpit-loader.lock');
    const uiUrl = 'http://127.0.0.1:45678/#t=abc_-XYZ';
    const first = acquireInstanceLock(lockFile, { pid: process.ppid, url: uiUrl });
    assert.equal(first.acquired, true);
    assert.deepEqual(JSON.parse(fs.readFileSync(lockFile, 'utf8')), { pid: process.ppid, url: uiUrl });

    const blocked = acquireInstanceLock(lockFile, { pid: process.pid, url: 'http://127.0.0.1:1/#t=other' });
    assert.equal(blocked.acquired, false);
    assert.equal(blocked.existing.pid, process.ppid);
    assert.equal(blocked.existing.url, uiUrl);
    assert.deepEqual(JSON.parse(fs.readFileSync(lockFile, 'utf8')), { pid: process.ppid, url: uiUrl });

    first.release();
    assert.equal(fs.existsSync(lockFile), false);

    // 残留的死进程锁会被清理后重新获取
    fs.writeFileSync(lockFile, JSON.stringify({ pid: -1, url: 'http://127.0.0.1:1/#t=old' }));
    const second = acquireInstanceLock(lockFile, { pid: process.pid, url: 'http://127.0.0.1:2/#t=new' });
    assert.equal(second.acquired, true);
    assert.equal(JSON.parse(fs.readFileSync(lockFile, 'utf8')).url, 'http://127.0.0.1:2/#t=new');
    second.release();
    assert.equal(fs.existsSync(lockFile), false);

    // 损坏的锁文件也按残留处理
    fs.writeFileSync(lockFile, 'not-json');
    const third = acquireInstanceLock(lockFile, { pid: process.pid, url: 'http://127.0.0.1:3/#t=three' });
    assert.equal(third.acquired, true);
    third.release();
    assert.equal(fs.existsSync(lockFile), false);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('package.json 的 bin 入口带 shebang，前端脚本语法正确', () => {
  const root = path.join(__dirname, '..');
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  const binPath = typeof pkg.bin === 'string' ? pkg.bin : pkg.bin && pkg.bin['cockpit-loader'];
  assert.ok(binPath, '应声明 bin 入口');
  const firstLine = fs.readFileSync(path.join(root, binPath), 'utf8').split(/\r?\n/)[0];
  assert.equal(firstLine, '#!/usr/bin/env node');

  const html = fs.readFileSync(path.join(root, 'public', 'index.html'), 'utf8');
  const match = html.match(/<script>([\s\S]*?)<\/script>/);
  assert.ok(match, '应包含前端脚本');
  assert.doesNotThrow(() => new vm.Script(match[1]));
});
