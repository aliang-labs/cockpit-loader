'use strict';

// 读取 Windows 系统代理（即浏览器“使用代理服务器”那一项）和少量注册表项。

const { execFileSync } = require('node:child_process');

const INTERNET_SETTINGS = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings';

function queryReg(key, value) {
  if (process.platform !== 'win32') return null;
  try {
    const output = execFileSync('reg', ['query', key, '/v', value], { encoding: 'utf8', windowsHide: true, timeout: 5000 });
    const match = output.match(new RegExp(`^\\s*${value}\\s+REG_\\w+\\s+(.*)$`, 'mi'));
    return match ? match[1].trim() : null;
  } catch {
    return null;
  }
}

// 环境变量优先，其次系统代理开关；PAC 自动配置脚本无法在本地求值，需手填
function detectSystemProxy() {
  const fromEnv =
    process.env.HTTPS_PROXY || process.env.https_proxy || process.env.ALL_PROXY || process.env.all_proxy ||
    process.env.HTTP_PROXY || process.env.http_proxy;
  if (fromEnv) return fromEnv;

  if (queryReg(INTERNET_SETTINGS, 'ProxyEnable') !== '0x1') return null;
  const server = queryReg(INTERNET_SETTINGS, 'ProxyServer');
  if (!server) return null;

  if (server.includes('=')) {
    const byProtocol = {};
    for (const part of server.split(';')) {
      const [protocol, address] = part.split('=');
      if (protocol && address) byProtocol[protocol.trim().toLowerCase()] = address.trim();
    }
    if (byProtocol.https || byProtocol.http) return `http://${byProtocol.https || byProtocol.http}`;
    if (byProtocol.socks) return `socks5://${byProtocol.socks}`;
    return null;
  }
  return `http://${server}`;
}

module.exports = { detectSystemProxy, queryReg, INTERNET_SETTINGS };
