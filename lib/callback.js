'use strict';

// 本地回调服务：浏览器授权完成后跳回 http://localhost:<端口>/auth/callback?code=...&state=...

const http = require('node:http');

const SUCCESS_HTML = `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>授权成功</title>
<style>body{font-family:system-ui,"Microsoft YaHei",sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;background:#f4f6f8;color:#1a1f26}
.box{background:#fff;padding:36px 44px;border-radius:14px;box-shadow:0 6px 24px rgba(0,0,0,.08);text-align:center;max-width:420px}
h1{font-size:20px;margin:0 0 10px}.ok{width:52px;height:52px;border-radius:50%;background:#e3f6e8;color:#1c8b4a;font-size:30px;line-height:52px;margin:0 auto 14px}
p{color:#5b6673;font-size:14px;line-height:1.7;margin:0}</style></head>
<body><div class="box"><div class="ok">✓</div><h1>授权成功</h1><p>上号器已收到授权，正在换取登录令牌。<br>这个窗口会自动关闭，可以不用管它。</p></div>
<script>setTimeout(function(){window.close();},1500);</script></body></html>`;

const FAIL_HTML = (message) => `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>授权未完成</title>
<style>body{font-family:system-ui,"Microsoft YaHei",sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;margin:0;background:#f4f6f8;color:#1a1f26}
.box{background:#fff;padding:36px 44px;border-radius:14px;box-shadow:0 6px 24px rgba(0,0,0,.08);text-align:center;max-width:460px}
h1{font-size:20px;margin:0 0 10px}.bad{width:52px;height:52px;border-radius:50%;background:#fde8e8;color:#c0392b;font-size:30px;line-height:52px;margin:0 auto 14px}
p{color:#5b6673;font-size:14px;line-height:1.7;margin:0}</style></head>
<body><div class="box"><div class="bad">✕</div><h1>授权未完成</h1><p>${String(message).replace(/[<>&]/g, (c) => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;' }[c]))}</p></div></body></html>`;

/**
 * 启动回调监听。优先用 preferredPort（Codex 官方默认 1455），被占用时自动换随机端口。
 * @returns {Promise<{port:number, redirectUri:string, onResult:Function, close:Function}>}
 */
function startCallbackServer({ preferredPort = 1455, state }) {
  return new Promise((resolve, reject) => {
    let onResult = () => {};
    let fellBackToRandom = false;

    const server = http.createServer((req, res) => {
      const url = new URL(req.url, 'http://localhost');
      if (url.pathname !== '/auth/callback') {
        res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
        res.end('Not found');
        return;
      }
      const code = url.searchParams.get('code');
      const errorCode = url.searchParams.get('error');
      let ok = false;
      let message = '';
      if (errorCode) {
        const description = url.searchParams.get('error_description');
        message = `授权被拒绝：${errorCode}${description ? `（${description}）` : ''}`;
      } else if (!code) {
        message = '回调里没有 code 参数';
      } else if (url.searchParams.get('state') !== state) {
        message = 'state 校验失败：这个回调不属于当前的登录会话';
      } else {
        ok = true;
      }

      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache': 'no-store' });
      res.end(ok ? SUCCESS_HTML : FAIL_HTML(message));
      // state 对不上的请求只提示、不通知：多半是误打到这个端口的无关请求，不该中断当前登录
      if (ok) onResult({ ok: true, code });
      else if (errorCode) onResult({ ok: false, error: message });
    });

    const onListenError = (err) => {
      if (err && err.code === 'EADDRINUSE' && preferredPort && !fellBackToRandom) {
        fellBackToRandom = true;
        server.listen(0, '127.0.0.1');
        return;
      }
      reject(new Error(`回调端口 ${preferredPort} 无法监听：${err && err.message ? err.message : err}`));
    };
    server.once('error', onListenError);
    server.listen(preferredPort || 0, '127.0.0.1', () => {
      server.removeListener('error', onListenError);
      server.on('error', (err) => onResult({ ok: false, error: `回调服务出错：${err.message}` }));
      const { port } = server.address();
      resolve({
        port,
        preferredPort,
        redirectUri: `http://localhost:${port}/auth/callback`,
        onResult: (fn) => {
          onResult = fn;
        },
        close: () =>
          new Promise((done) => {
            if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
            server.close(() => done());
          }),
      });
    });
  });
}

module.exports = { startCallbackServer };
