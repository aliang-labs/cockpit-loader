'use strict';

// 自动填充循环的时序测试：用一个“假页面”代替真实浏览器，演练各种正常和异常情况。
// 页面里的实际选择器与填写脚本由端到端测试（真实 Chrome + 模拟登录站）覆盖。

const test = require('node:test');
const assert = require('node:assert');

const core = require('../lib/core');
const browserLib = require('../lib/browser');

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

const FAST = { settleMs: 1200, pollMs: 40 };
const SECRET = core.base32ToBuffer('JBSWY3DPEHPK3PXP');

// phases：页面依次呈现的步骤。每步可带：
//   fillFailures：前几次填写返回失败；submitThrows：点提交时页面立刻跳走（调用报错）；
//   stuck：提交后页面不前进；holdDetects：停留若干次探测后自动进入下一步；detectThrows：探测时连接断开
function createFakePage(phases) {
  const state = { index: 0, detects: 0, fills: [], submits: [], enters: 0, finished: false, connections: 0 };
  const phase = () => phases[Math.min(state.index, phases.length - 1)];
  const hrefOf = (index, current) => `https://auth.openai.com/p${index}/${current.step}`;

  function advanceAfterSubmit() {
    const current = phase();
    if (current.stuck) return;
    if (state.index >= phases.length - 1) {
      state.finished = true;
      return;
    }
    state.index += 1;
  }

  function makeClient() {
    const client = {
      closed: false,
      async evaluate(fn, ...args) {
        const source = fn.toString();
        let current = phase();
        if (/step = 'unknown'/.test(source)) {
          state.detects += 1;
          if (current.detectThrows > 0) {
            current.detectThrows -= 1;
            client.closed = true;
            throw new Error('Target closed');
          }
          if (current.holdDetects > 0) {
            current.holdDetects -= 1;
            if (current.holdDetects === 0) state.index += 1;
            return { step: current.step, host: current.host || 'auth.openai.com', href: hrefOf(state.index, current) };
          }
          if (state.finished) return { step: 'unknown', host: 'localhost', href: 'http://localhost:1455/auth/callback' };
          return { step: current.step, host: current.host || 'auth.openai.com', href: hrefOf(state.index, current) };
        }
        if (/kind === 'password'/.test(source)) {
          state.fills.push({ step: args[0], value: args[1], at: Date.now() });
          if (current.fillFailures > 0) {
            current.fillFailures -= 1;
            return { ok: false, reason: 'not-found' };
          }
          return { ok: true };
        }
        state.submits.push(current.step);
        advanceAfterSubmit();
        if (current.submitThrows) throw new Error('Execution context was destroyed');
        return { ok: true };
      },
      async pressEnter() {
        state.enters += 1;
      },
      close() {
        client.closed = true;
      },
    };
    return client;
  }

  return {
    state,
    isFinished: () => state.finished,
    connect: async () => {
      state.connections += 1;
      return makeClient();
    },
  };
}

function runAutofill(page, account = { email: 'a@x.com', password: 'pw-secret', secretBuffer: SECRET }) {
  const notes = [];
  const stop = browserLib.startAutofill({
    account,
    allowedHosts: ['*.openai.com'],
    isFinished: page.isFinished,
    report: (note) => notes.push(note),
    connect: page.connect,
    ...FAST,
  });
  return { notes, stop };
}

async function waitUntil(condition, ms = 15000) {
  const deadline = Date.now() + ms;
  while (Date.now() < deadline) {
    if (condition()) return;
    await sleep(20);
  }
  throw new Error('等待条件超时');
}

const submitted = (notes) => notes.filter((n) => /并提交$/.test(n));

test('正常流程：邮箱 → 密码 → 动态码 各填写并提交一次', async () => {
  const page = createFakePage([{ step: 'email' }, { step: 'password' }, { step: 'otp' }]);
  const { notes, stop } = runAutofill(page);
  try {
    await waitUntil(() => page.isFinished());
    await sleep(60);
    assert.deepEqual(
      page.state.fills.map((f) => f.step),
      ['email', 'password', 'otp'],
    );
    assert.equal(page.state.fills[0].value, 'a@x.com');
    assert.equal(page.state.fills[1].value, 'pw-secret');
    const otp = page.state.fills[2];
    assert.equal(otp.value, core.totpCode(SECRET, Math.floor(otp.at / 1000)), '填入的应是当时的动态码');
    assert.deepEqual(page.state.submits, ['email', 'password', 'otp']);
    assert.deepEqual(submitted(notes), ['已自动填写邮箱并提交', '已自动填写密码并提交', '已自动填写动态码并提交']);
    assert.equal(page.state.enters, 0);
  } finally {
    stop();
  }
});

test('填写偶尔失败一次、提交时页面立刻跳走，都不影响继续', async () => {
  const page = createFakePage([
    { step: 'email', fillFailures: 2 },
    { step: 'password', submitThrows: true },
    { step: 'otp', submitThrows: true },
  ]);
  const { notes, stop } = runAutofill(page);
  try {
    await waitUntil(() => page.isFinished());
    await sleep(60);
    assert.deepEqual(page.state.submits, ['email', 'password', 'otp']);
    assert.equal(page.state.fills.filter((f) => f.step === 'email').length, 3, '填写失败后应重试');
    assert.deepEqual(submitted(notes), ['已自动填写邮箱并提交', '已自动填写密码并提交', '已自动填写动态码并提交']);
    assert.equal(notes.some((n) => /没能自动填写|页面没有前进/.test(n)), false);
    assert.equal(page.state.enters, 2, '提交调用报错时补一次回车');
  } finally {
    stop();
  }
});

test('连接中途断开会自动重连并接着做', async () => {
  const page = createFakePage([{ step: 'email', detectThrows: 1 }, { step: 'password' }, { step: 'otp' }]);
  const { notes, stop } = runAutofill(page);
  try {
    await waitUntil(() => page.isFinished());
    await sleep(60);
    assert.equal(page.state.connections, 2);
    assert.deepEqual(page.state.submits, ['email', 'password', 'otp']);
    assert.ok(notes.some((n) => /自动填充暂停/.test(n)));
  } finally {
    stop();
  }
});

test('先停在人机验证页：只提示、不填写，进入登录页后才开始', async () => {
  const page = createFakePage([
    { step: 'unknown', host: 'challenges.cloudflare.com', holdDetects: 4 },
    { step: 'unknown', host: 'auth.openai.com', holdDetects: 2 },
    { step: 'email' },
    { step: 'password' },
  ]);
  const { notes, stop } = runAutofill(page);
  try {
    await waitUntil(() => page.isFinished());
    await sleep(60);
    const firstFill = page.state.fills[0].at;
    assert.ok(notes.some((n) => /challenges\.cloudflare\.com/.test(n)));
    assert.ok(notes.some((n) => /未识别到登录表单/.test(n)));
    assert.deepEqual(page.state.submits, ['email', 'password']);
    assert.ok(notes.indexOf('未识别到登录表单：若页面有人机验证，请在浏览器窗口手动点一下') < notes.findIndex((n) => /并提交/.test(n)));
  } finally {
    stop();
  }
});

test('密码错导致页面不前进：只提交一次，然后交给用户', async () => {
  const page = createFakePage([{ step: 'email' }, { step: 'password', stuck: true }]);
  const { notes, stop } = runAutofill(page);
  try {
    await waitUntil(() => notes.some((n) => /密码这一步页面没有前进/.test(n)));
    await sleep(FAST.settleMs * 2.5);
    assert.deepEqual(page.state.submits, ['email', 'password'], '密码不应被反复提交');
    assert.equal(page.state.fills.filter((f) => f.step === 'password').length, 1);
    assert.equal(notes.filter((n) => /页面没有前进/.test(n)).length, 1, '提示只出一次');
  } finally {
    stop();
  }
});

test('动态码一直不对：最多换三次新码后放弃', async () => {
  const page = createFakePage([{ step: 'otp', stuck: true }]);
  const { notes, stop } = runAutofill(page);
  try {
    await waitUntil(() => notes.some((n) => /动态码这一步页面没有前进/.test(n)));
    await sleep(FAST.settleMs * 1.5);
    const otpFills = page.state.fills.filter((f) => f.step === 'otp');
    assert.equal(otpFills.length, 3);
    for (const fill of otpFills) assert.match(fill.value, /^\d{6}$/);
  } finally {
    stop();
  }
});

test('动态码临近刷新时等下一组再填', async () => {
  const realNow = Date.now.bind(Date);
  // 把时钟拨到只剩 2 秒的位置
  const offset = (28 - (Math.floor(realNow() / 1000) % 30)) * 1000;
  Date.now = () => realNow() + offset;
  const page = createFakePage([{ step: 'otp' }]);
  const { notes, stop } = runAutofill(page);
  try {
    const startedAt = realNow();
    await waitUntil(() => page.isFinished());
    await sleep(60);
    const fill = page.state.fills[0];
    assert.ok(notes.some((n) => /等待新的动态码/.test(n)));
    assert.ok(realNow() - startedAt >= 1700, '应当等到刷新之后才填写');
    assert.equal(Math.floor(fill.at / 1000) % 30 <= 27, true, '填写时应已进入新的 30 秒窗口');
    assert.equal(fill.value, core.totpCode(SECRET, Math.floor(fill.at / 1000)));
  } finally {
    stop();
    Date.now = realNow;
  }
});

test('输入框一直填不进去：五次后放弃并提示，不提交', async () => {
  const page = createFakePage([{ step: 'password', fillFailures: 99, stuck: true }]);
  const { notes, stop } = runAutofill(page);
  try {
    await waitUntil(() => notes.some((n) => /没能自动填写密码/.test(n)));
    await sleep(300);
    assert.equal(page.state.fills.length, 5);
    assert.deepEqual(page.state.submits, []);
  } finally {
    stop();
  }
});

test('账号没有 2FA 密钥时，到动态码这一步直接提示手动输入', async () => {
  const page = createFakePage([{ step: 'otp', stuck: true }]);
  const { notes, stop } = runAutofill(page, { email: 'a@x.com', password: 'pw', secretBuffer: null });
  try {
    await waitUntil(() => notes.some((n) => /没有可用的 2FA 密钥/.test(n)));
    await sleep(300);
    assert.deepEqual(page.state.fills, []);
  } finally {
    stop();
  }
});
