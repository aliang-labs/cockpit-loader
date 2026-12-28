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
    const servers = [];

    const handler = (req, res) => {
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
    };

    const listen = (server, port, host) =>
      new Promise((res, rej) => {
        const onError = (err) => {
          server.removeListener('listening', onListening);
          rej(err);
        };
        const onListening = () => {
          server.removeListener('error', onError);
          res();
        };
        server.once('error', onError);
        server.once('listening', onListening);
        server.listen(port, host);
      });

    (async () => {
      const v4 = http.createServer(handler);
      try {
        await listen(v4, preferredPort || 0, '127.0.0.1');
      } catch (err) {
        if (err && err.code === 'EADDRINUSE' && preferredPort) {
          await listen(v4, 0, '127.0.0.1');
        } else {
          throw new Error(`回调端口 ${preferredPort} 无法监听：${err && err.message ? err.message : err}`);
        }
      }
      servers.push(v4);
      v4.on('error', (err) => onResult({ ok: false, error: `回调服务出错：${err.message}` }));
      const { port } = v4.address();

      // localhost 在部分系统上会优先解析到 IPv6 ::1，尽量同时监听 IPv6 回环；
      // 系统没有 IPv6 或 IPv6 端口被占用时退回只有 IPv4，不影响依靠浏览器自动回退的登录
      const v6 = http.createServer(handler);
      try {
        await listen(v6, port, '::1');
        servers.push(v6);
        v6.on('error', () => {});
      } catch {
        // 忽略：IPv4 回环已可用
      }

      resolve({
        port,
        preferredPort,
        redirectUri: `http://localhost:${port}/auth/callback`,
        onResult: (fn) => {
          onResult = fn;
        },
        close: () =>
          new Promise((done) => {
            const active = servers.filter((server) => server.listening);
            if (!active.length) return done();
            let remaining = active.length;
            const finish = () => {
              remaining -= 1;
              if (remaining <= 0) done();
            };
            for (const server of active) {
              if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
              server.close(finish);
            }
          }),
      });
    })().catch(reject);
  });
}

module.exports = { startCallbackServer };
