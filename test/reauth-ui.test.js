'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const flush = () => new Promise((resolve) => setImmediate(resolve));

// 执行真实页面脚本，只替换浏览器事件、网络和时钟。
async function loadPage(t, open) {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  class Element extends EventTarget {
    children = [];
    style = {};
    classList = { add() {}, remove() {} };
    set textContent(value) { this.text = value; this.children = []; }
    get textContent() { return this.text; }
    appendChild(node) { this.children.push(node); }
    click() { if (!this.disabled) this.dispatchEvent(new Event('click')); }
  }
  const nodes = {};
  const get = (selector) => nodes[selector] ||= new Element();
  const window = new EventTarget();
  let focused = true;
  const document = Object.assign(new EventTarget(), {
    querySelector: get, querySelectorAll: () => [], createElement: () => new Element(),
    hidden: false, hasFocus: () => focused,
  });
  const health = { result: { total: 3, revoked: ['one@example.com'], unknown: [
    { email: 'two@example.com', reason: '额度查询失败' }, { email: '账号 #3', reason: '暂无数据' },
  ] } };
  const calls = [];
  const fetch = async (url, options) => {
    const reply = (data) => ({ ok: true, text: async () => JSON.stringify(data) });
    if (url === '/api/state') return reply({ health, settings: {}, accounts: [], cockpitExe: 'mock.exe' });
    calls.push([url, JSON.parse(options.body)]);
    if (url === '/api/open' && open) await open();
    return reply({ ok: true, health });
  };
  const html = fs.readFileSync(path.join(__dirname, '..', 'public', 'index.html'), 'utf8');
  vm.runInNewContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], {
    window, document, fetch, setTimeout, clearTimeout, URLSearchParams,
    location: { hash: '' }, sessionStorage: { getItem() {} },
  });
  await flush();
  const buttons = () => get('#health-list').children.flatMap((row) => row.children).filter((el) => el.textContent === '去重新授权');
  const focus = () => { focused = true; window.dispatchEvent(new Event('focus')); };
  const blur = () => { focused = false; window.dispatchEvent(new Event('blur')); };
  const visible = (value) => { document.hidden = !value; document.dispatchEvent(new Event('visibilitychange')); };
  const wait = async () => { t.mock.timers.tick(2000); await flush(); };
  return { buttons, calls, get, health, focus, blur, visible, wait };
}

test('只为有邮箱的行提供入口，拉起窗口先于接口返回也能复查一次', async (t) => {
  let finish;
  const ui = await loadPage(t, () => new Promise((resolve) => { finish = resolve; }));
  assert.equal(ui.buttons().length, 2);
  ui.buttons()[1].click();
  ui.buttons()[0].click();
  ui.blur();
  ui.visible(false);
  ui.visible(true);
  ui.focus();
  await ui.wait();
  assert.deepEqual(ui.calls, [['/api/open', { target: 'cockpit-reauth', email: 'two@example.com' }]]);
  finish();
  await flush();
  assert.match(ui.get('#health-handoff').textContent, /two@example\.com/);
  await ui.wait();
  ui.blur();
  ui.focus();
  await ui.wait();
  assert.deepEqual(ui.calls.slice(1), [['/api/account-health', {}]]);
});

test('切回时若定时检查还在进行，等它结束再复查，焦点闪过时不抢跑', async (t) => {
  const ui = await loadPage(t);
  ui.buttons()[0].click();
  await flush();
  ui.blur();
  ui.focus();
  ui.blur();
  await ui.wait();
  ui.health.checking = true;
  await ui.wait();
  ui.focus();
  await ui.wait();
  assert.equal(ui.calls.length, 1);
  ui.health.checking = false;
  await ui.wait();
  await ui.wait();
  assert.deepEqual(ui.calls.slice(1), [['/api/account-health', {}]]);
});

test('焦点未离开或页面仍隐藏时不复查，手动检查会取消待执行的复查', async (t) => {
  const ui = await loadPage(t);
  ui.buttons()[0].click();
  await flush();
  ui.focus();
  await ui.wait();
  ui.visible(false);
  ui.focus();
  await ui.wait();
  assert.equal(ui.calls.length, 1);
  ui.visible(true);
  ui.get('#health-check').click();
  await flush();
  await ui.wait();
  assert.deepEqual(ui.calls.slice(1), [['/api/account-health', {}]]);
});

test('启动失败不会触发复查，重试后切回窗口才检查', async (t) => {
  let failed = true;
  const ui = await loadPage(t, async () => { if (failed) throw new Error('无法打开 Cockpit'); });
  ui.buttons()[0].click();
  await flush();
  ui.blur();
  ui.focus();
  await ui.wait();
  assert.equal(ui.calls.length, 1);
  assert.match(ui.get('#toast').textContent, /无法打开 Cockpit/);
  failed = false;
  ui.buttons()[0].click();
  await flush();
  ui.blur();
  ui.focus();
  ui.focus();
  await ui.wait();
  assert.deepEqual(ui.calls.map(([url]) => url), ['/api/open', '/api/open', '/api/account-health']);
});
