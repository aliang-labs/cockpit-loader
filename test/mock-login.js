'use strict';

// 测试用的模拟登录站 + 令牌接口桩：三步表单（邮箱 → 密码 → 动态码），都通过后 302 风格地跳回工具的回调地址。
// 表单用 JS 保存输入值（模拟 React 受控输入），直接改 input.value 而不触发 input 事件是过不了校验的。

const http = require('node:http');
const crypto = require('node:crypto');

const ACCOUNTS = {
  'alice@example.com': { password: 'pw-alice-123!', secret: 'JBSWY3DPEHPK3PXP', tokenEmail: 'alice@example.com', plan: 'plus', accountId: 'acct-alice', userId: 'user-alice' },
  'bob@example.com': { password: 'pw-bob-456', secret: 'KRSXG5CTMVRXEZLU', tokenEmail: 'carol@example.com', plan: 'pro', accountId: 'acct-carol', userId: 'user-carol' },
  'dave@example.com': { password: 'pw-dave-789', secret: 'MFRGGZDFMZTWQ2LK', tokenEmail: 'dave@example.com', plan: 'plus', accountId: 'acct-dave', userId: 'user-dave' },
  // 令牌里故意不带 email，用来测“无法核对”
  'erin@example.com': { password: 'pw-erin-000', secret: 'GEZDGNBVGY3TQOJQ', tokenEmail: 'erin@example.com', plan: 'plus', accountId: 'acct-erin', userId: 'user-erin', omitEmail: true },
};

// 独立写的 TOTP，只用来校验工具算出来的动态码
function base32Decode(text) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let acc = 0;
  const out = [];
  for (const ch of text.toUpperCase().replace(/=+$/, '')) {
    acc = (acc << 5) | alphabet.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
  }
  return Buffer.from(out);
}

function totp(secret, unixSeconds) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.floor(unixSeconds / 30)));
  const h = crypto.createHmac('sha1', base32Decode(secret)).update(msg).digest();
  const o = h[19] & 15;
  return String(((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]).slice(-6).padStart(6, '0');
}

function b64url(value) {
  return Buffer.from(JSON.stringify(value)).toString('base64url');
}

function makeTokens(issued) {
  const now = Math.floor(Date.now() / 1000);
  const auth = { chatgpt_user_id: issued.userId, chatgpt_plan_type: issued.plan, chatgpt_account_id: issued.accountId };
  const idClaims = { sub: issued.userId, 'https://api.openai.com/auth': auth, exp: now + 3600 };
  if (!issued.omitEmail) idClaims.email = issued.email;
  return {
    id_token: `${b64url({ alg: 'none', typ: 'JWT' })}.${b64url(idClaims)}.sig`,
    access_token: `${b64url({ alg: 'none', typ: 'JWT' })}.${b64url({ 'https://api.openai.com/auth': auth, exp: now + 3600 })}.sig`,
    refresh_token: `rt-${crypto.randomBytes(12).toString('hex')}`,
  };
}

function page(step, sid) {
  const fields = {
    email: '<input id="email-input" type="email" name="email" autocomplete="username">',
    password: '<input id="password-input" type="password" name="password" autocomplete="current-password">',
    otp: '<input name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6">',
  };
  return `<!doctype html><html><head><meta charset="utf-8"><title>mock login</title></head><body>
<form id="f"><h3>${step}</h3>${fields[step] || ''}<button type="submit">Continue</button><span id="err"></span></form>
<script>
var value = '';
var input = document.querySelector('input');
if (input) input.addEventListener('input', function (e) { value = e.target.value; });
document.getElementById('f').addEventListener('submit', function (e) {
  e.preventDefault();
  fetch('/api/step', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ sid: ${JSON.stringify(sid)}, step: ${JSON.stringify(step)}, value: value }) })
    .then(function (r) { return r.json(); })
    .then(function (r) {
      if (r.error) { document.getElementById('err').textContent = r.error; return; }
      location.href = r.next === 'done' ? r.redirect : '/step/' + r.next + '?sid=${sid}';
    });
});
</script></body></html>`;
}

async function readBody(req) {
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

async function startMockLogin() {
  const sessions = new Map();
  const codes = new Map();
  const hits = { authorize: [], steps: [], completed: [], wrongOtp: [], wrongPassword: [], tokenRequests: [] };

  const issueCode = (email, challenge) => {
    const account = Object.values(ACCOUNTS).find((a) => a.tokenEmail === email);
    if (!account) throw new Error(`mock: unknown token email ${email}`);
    const code = `mock-code-${crypto.randomBytes(8).toString('hex')}`;
    codes.set(code, { ...account, email, challenge: challenge || null, used: false });
    return code;
  };

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, 'http://127.0.0.1');
    const send = (status, type, body) => {
      res.writeHead(status, { 'content-type': type, 'content-length': Buffer.byteLength(body) });
      res.end(body);
    };
    const json = (status, value) => send(status, 'application/json', JSON.stringify(value));

    try {
      if (url.pathname === '/authorize') {
        const sid = crypto.randomBytes(8).toString('hex');
        sessions.set(sid, {
          state: url.searchParams.get('state'),
          redirectUri: url.searchParams.get('redirect_uri'),
          challenge: url.searchParams.get('code_challenge'),
        });
        hits.authorize.push(Object.fromEntries(url.searchParams));
        return send(200, 'text/html; charset=utf-8', page('email', sid));
      }
      if (url.pathname.startsWith('/step/')) {
        const sid = url.searchParams.get('sid');
        if (!sessions.has(sid)) return send(404, 'text/plain', 'no session');
        return send(200, 'text/html; charset=utf-8', page(url.pathname.split('/')[2], sid));
      }
      if (url.pathname === '/api/step' && req.method === 'POST') {
        const body = JSON.parse(await readBody(req));
        const session = sessions.get(body.sid);
        if (!session) return json(404, { error: 'no session' });
        hits.steps.push({ step: body.step, value: String(body.value), at: Date.now() });
        if (body.step === 'email') {
          const account = ACCOUNTS[String(body.value).trim().toLowerCase()];
          if (!account) return json(200, { error: 'unknown email' });
          session.account = account;
          session.loginEmail = String(body.value).trim().toLowerCase();
          return json(200, { next: 'password' });
        }
        const account = session.account;
        if (body.step === 'password') {
          if (body.value !== account.password) {
            hits.wrongPassword.push(String(body.value));
            return json(200, { error: 'bad password' });
          }
          return json(200, { next: 'otp' });
        }
        if (body.step === 'otp') {
          const expected = totp(account.secret, Date.now() / 1000);
          if (String(body.value) !== expected) {
            hits.wrongOtp.push({ got: String(body.value), expected });
            return json(200, { error: 'bad code' });
          }
          const code = issueCode(account.tokenEmail, session.challenge);
          const target = new URL(session.redirectUri);
          target.searchParams.set('code', code);
          target.searchParams.set('state', session.state);
          hits.completed.push({ loginEmail: session.loginEmail, at: Date.now() });
          return json(200, { next: 'done', redirect: target.toString() });
        }
        return json(400, { error: 'unknown step' });
      }
      if (url.pathname === '/oauth/token' && req.method === 'POST') {
        const form = new URLSearchParams(await readBody(req));
        const issued = codes.get(form.get('code'));
        const verifierOk =
          Boolean(issued) &&
          (issued.challenge === null ||
            crypto.createHash('sha256').update(form.get('code_verifier') || '').digest('base64url') === issued.challenge);
        hits.tokenRequests.push({
          grantType: form.get('grant_type'),
          code: form.get('code'),
          redirectUri: form.get('redirect_uri'),
          clientId: form.get('client_id'),
          verifierOk,
        });
        if (!issued || issued.used || !verifierOk) {
          return json(400, { error: { message: 'Could not validate your token.', type: 'invalid_request_error', code: 'token_expired' } });
        }
        issued.used = true;
        return json(200, makeTokens(issued));
      }
      return send(404, 'text/plain', 'not found');
    } catch (err) {
      return json(500, { error: err.message });
    }
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    port,
    authorizeUrl: `http://127.0.0.1:${port}/authorize`,
    tokenUrl: `http://127.0.0.1:${port}/oauth/token`,
    hits,
    issueCode,
    close: () =>
      new Promise((resolve) => {
        if (server.closeAllConnections) server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

module.exports = { startMockLogin, ACCOUNTS, totp };
