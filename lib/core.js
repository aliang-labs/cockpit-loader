'use strict';

// 纯计算部分：TOTP、账号行解析、PKCE/授权链接、回调解析、JWT 字段提取、导入文件生成。
// 不碰网络、不碰浏览器，方便单独测试。

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const AUTH_CLAIM = 'https://api.openai.com/auth';
const PROFILE_CLAIM = 'https://api.openai.com/profile';
const TOTP_STEP_SECONDS = 30;

// ---------------------------------------------------------------------------
// 2FA 动态码（RFC 6238，SHA-1，30 秒，6 位）
// ---------------------------------------------------------------------------

function normalizeSecret(input) {
  return String(input || '').toUpperCase().replace(/[^A-Z2-7]/g, '');
}

function base32ToBuffer(input) {
  const clean = normalizeSecret(input);
  // 不卡长度是否为 8 的倍数：验证器 App 对非标准长度的密钥也是按位解码、丢掉多余位，这里保持一致
  if (clean.length < 8) {
    throw new Error('2FA 密钥太短，不是合法的 Base32（常见为 16 或 32 位字母数字）');
  }
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    value = ((value << 5) | BASE32_ALPHABET.indexOf(ch)) & 0xffff;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >>> bits) & 0xff);
    }
  }
  return Buffer.from(out);
}

function totpCode(secretBuffer, unixSeconds, step = TOTP_STEP_SECONDS, digits = 6) {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(unixSeconds / step)));
  const digest = crypto.createHmac('sha1', secretBuffer).update(counter).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    (digest[offset + 1] << 16) |
    (digest[offset + 2] << 8) |
    digest[offset + 3];
  return String(binary % 10 ** digits).padStart(digits, '0');
}

function totpStatus(secretBuffer, nowMs = Date.now()) {
  if (!secretBuffer) return null;
  const unix = Math.floor(nowMs / 1000);
  return {
    code: totpCode(secretBuffer, unix),
    secondsLeft: TOTP_STEP_SECONDS - (unix % TOTP_STEP_SECONDS),
  };
}

// ---------------------------------------------------------------------------
// 账号行解析：邮箱---密码---2FA：密钥
// ---------------------------------------------------------------------------

// 返回 {secret}、{error} 或 null（这一段不像 2FA 密钥）
function extractSecret(field) {
  const text = String(field || '').trim();
  if (!text) return null;
  const fromUri = text.match(/[?&]secret=([A-Za-z2-7]+)/i);
  const marked = text.match(/(?:2\s*fa|totp|otp|mfa|密钥|动态码|验证码)\s*[:：=]\s*(.+)$/i);
  let candidate = null;
  let hasMarker = false;
  if (fromUri) {
    candidate = fromUri[1];
    hasMarker = true;
  } else if (marked) {
    candidate = marked[1].trim();
    hasMarker = true;
  } else {
    // 不带标记的第三段：整段都是 Base32 字母数字（8 位以上）就当密钥，和验证器 App 的判断一致
    const compact = text.replace(/[\s-]/g, '');
    if (/^[A-Za-z2-7]{8,}$/.test(compact)) candidate = text;
  }
  if (!candidate) return null;

  const secret = normalizeSecret(candidate);
  if (secret.length < 8) {
    return hasMarker ? { error: '2FA 密钥格式不正确，需要手动输入动态码' } : null;
  }
  return { secret };
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const EMAIL_LABEL_RE = /^(?:邮箱(?:账号|地址|账户)?|账号|account|email|e-mail|mail|user(?:name)?)\s*[:：=]\s*/i;
const PASSWORD_LABEL_RE = /^(?:登录密码|密码|password|passwd|pwd)\s*[:：=]\s*/i;

const EMAIL_IN_TEXT_RE = /[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)+/g;

// 去掉“邮箱账号：”这类前缀后，看这一段像不像邮箱；段里混进了标题等文字时取其中最后一个邮箱
function asEmail(token) {
  const text = token.replace(EMAIL_LABEL_RE, '').trim();
  if (EMAIL_RE.test(text)) return text;
  const matches = text.match(EMAIL_IN_TEXT_RE);
  return matches ? matches[matches.length - 1] : null;
}

// 错误提示只带邮箱或行号，不回显密码、2FA 密钥等敏感内容，避免截图或日志泄露
function safePreview(line) {
  const firstField = String(line || '').trim().split(/-{3,}|[|｜\t]/)[0];
  return asEmail(firstField) || '';
}

// 按 3 个以上的连续减号切段，记下每段前面那串减号的长度（行首那一段记 0）
function tokenizeByHyphens(line) {
  const tokens = [];
  let pendingSep = 0;
  line.split(/(-{3,})/).forEach((part, index) => {
    if (index % 2 === 1) {
      pendingSep = Math.max(pendingSep, part.length);
      return;
    }
    const text = part.trim();
    if (text) {
      tokens.push({ text, sepLen: pendingSep });
      pendingSep = 0;
    }
  });
  return tokens;
}

function tokenizeByOtherSeparators(line) {
  return line
    .split(/[|｜\t]+/)
    .map((text) => text.trim())
    .filter(Boolean)
    .map((text, index) => ({ text, sepLen: index === 0 ? 0 : 3 }));
}

// 密码里本来就含分隔符时，按原样拼回去
function joinFields(fields) {
  return fields.map((field, index) => (index === 0 ? '' : '-'.repeat(field.sepLen || 3)) + field.text).join('');
}

// 把切好的段按邮箱分组：一个邮箱起一个账号，后面跟密码（可能本身含分隔符）和可选的 2FA 密钥。
// 这样一行里连着的多个账号也能拆开。邮箱后面紧跟的那一段永远算密码，
// 所以密码本身长得像邮箱也不会被拆走。
function groupTokens(tokens) {
  // 本行最短的分隔串视为字段分隔符，比它更长的才是账号与账号之间的分界
  const fieldSeparatorLength = Math.min(...tokens.slice(1).map((token) => token.sepLen));
  const groups = [];
  let current = null;
  for (const token of tokens) {
    const email = asEmail(token.text);
    const fieldCount = current ? current.fields.length : 0;
    const startsNewAccount =
      email !== null &&
      (current === null ||
        token.sepLen > fieldSeparatorLength || // 前面是更长的分隔串：账号与账号之间
        fieldCount >= 2); // 已经有密码和第三段，下一个邮箱必然是新账号
    if (startsNewAccount) {
      current = { email, fields: [] };
      groups.push(current);
    } else if (current) {
      current.fields.push(token);
    } else {
      return null; // 第一段就不是邮箱
    }
  }
  return groups;
}

function buildAccount(group) {
  const fields = group.fields;
  if (!fields.length) return { ok: false, error: `${group.email} 后面缺少密码` };
  let passwordFields = fields;
  let secret = null;
  let secretWarning = null;
  if (fields.length >= 2) {
    // 最后一段若是 2FA 密钥就摘出来；否则整段都算密码（密码里含 --- 的情况）
    const extracted = extractSecret(fields[fields.length - 1].text);
    if (extracted) {
      if (extracted.error) secretWarning = extracted.error;
      else secret = extracted.secret;
      passwordFields = fields.slice(0, -1);
    }
  }
  const password = joinFields(passwordFields).replace(PASSWORD_LABEL_RE, '');
  if (!password) return { ok: false, error: `${group.email} 缺少密码` };
  return { ok: true, account: { email: group.email, password, secret, secretWarning } };
}

// 一行可能是一个账号，也可能是多个账号用 ---- 连在一起
function parseAccountLine(rawLine) {
  const line = String(rawLine || '').trim();
  if (!line) return { ok: false, ignore: true };
  if (line.startsWith('#') || line.startsWith('//')) return { ok: false, ignore: true };

  let tokens = tokenizeByHyphens(line);
  if (tokens.length < 2) tokens = tokenizeByOtherSeparators(line);
  if (tokens.length < 2) {
    // “=== 卡密内容 ===”、说明文字这类不含邮箱的行不是账号，直接跳过
    if (!line.includes('@')) return { ok: false, ignore: true };
    return { ok: false, error: '识别不到分隔符（应为 邮箱----密码----2FA 密钥）' };
  }

  const groups = groupTokens(tokens);
  if (!groups || !groups.length) {
    // “---------- 账号 ----------”这类只有一段文字的装饰行跳过；像账号但邮箱写错了的仍然报错
    const looksLikeAccount = tokens.filter((token) => /[A-Za-z0-9]/.test(token.text)).length >= 2;
    if (!line.includes('@') && !looksLikeAccount) return { ok: false, ignore: true };
    return { ok: false, error: '第一段不是邮箱地址' };
  }
  return { ok: true, results: groups.map(buildAccount) };
}

function parseAccountsText(text) {
  const accounts = [];
  const errors = [];
  const seen = new Map();
  String(text || '')
    .split(/\r?\n/)
    .forEach((line, idx) => {
      if (!line.trim()) return;
      const parsed = parseAccountLine(line);
      const preview = safePreview(line);
      if (!parsed.ok) {
        if (parsed.ignore) return;
        errors.push({ line: idx + 1, text: preview, error: parsed.error });
        return;
      }
      for (const result of parsed.results) {
        if (!result.ok) {
          errors.push({ line: idx + 1, text: preview, error: result.error });
          continue;
        }
        const key = result.account.email.toLowerCase();
        if (seen.has(key)) {
          errors.push({ line: idx + 1, text: preview, error: `邮箱重复：${result.account.email}（第 ${seen.get(key)} 行已出现）` });
          continue;
        }
        seen.set(key, idx + 1);
        accounts.push({ line: idx + 1, ...result.account });
      }
    });
  return { accounts, errors };
}

// ---------------------------------------------------------------------------
// OAuth（与 Cockpit Tools / Codex CLI 相同的授权方式）
// ---------------------------------------------------------------------------

function randomToken(nBytes = 32) {
  return crypto.randomBytes(nBytes).toString('base64url');
}

function createPkce() {
  const verifier = randomToken(32);
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

function buildQuery(params) {
  return Object.entries(params)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&');
}

function buildAuthUrl({ authorizeUrl, clientId, redirectUri, scope, challenge, state, originator }) {
  const query = buildQuery({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: redirectUri,
    scope,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    id_token_add_organizations: 'true',
    codex_cli_simplified_flow: 'true',
    state,
    originator,
  });
  return `${authorizeUrl}?${query}`;
}

// 接受完整回调链接、/auth/callback?... 或纯查询串
function parseCallbackUrl(input, expectedState) {
  let text = String(input || '').trim();
  if (!text) throw new Error('回调链接为空');
  if (!/^https?:\/\//i.test(text)) {
    text = text.startsWith('/')
      ? `http://localhost${text}`
      : `http://localhost/auth/callback?${text.replace(/^\?/, '')}`;
  }
  let url;
  try {
    url = new URL(text);
  } catch {
    throw new Error('回调链接格式无法识别');
  }
  const params = url.searchParams;
  const errorCode = params.get('error');
  if (errorCode) {
    const desc = params.get('error_description');
    throw new Error(`授权被拒绝：${errorCode}${desc ? `（${desc}）` : ''}`);
  }
  const code = params.get('code');
  if (!code) throw new Error('回调链接里没有 code 参数');
  if (expectedState && params.get('state') !== expectedState) {
    throw new Error('state 校验失败：这个回调不属于当前账号的登录会话');
  }
  return code;
}

// ---------------------------------------------------------------------------
// 令牌字段
// ---------------------------------------------------------------------------

function decodeJwtPayload(token) {
  try {
    const parts = String(token || '').split('.');
    if (parts.length < 2) return null;
    const padded = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const json = Buffer.from(padded, 'base64').toString('utf8');
    const payload = JSON.parse(json);
    return payload && typeof payload === 'object' ? payload : null;
  } catch {
    return null;
  }
}

function nonEmptyString(value) {
  return typeof value === 'string' && value.trim() ? value : null;
}

function claimObject(payload, name) {
  const value = payload ? payload[name] : null;
  return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
}

function pickOrganizationId(auth) {
  for (const key of ['organization_id', 'chatgpt_organization_id', 'chatgpt_org_id', 'org_id', 'poid', 'POID']) {
    const value = nonEmptyString(auth[key]);
    if (value) return value;
  }
  if (Array.isArray(auth.organizations)) {
    const preferred = auth.organizations.find((org) => org && org.is_default === true) || auth.organizations[0];
    return nonEmptyString(preferred && preferred.id);
  }
  return null;
}

function summarizeTokens(tokens) {
  const idPayload = decodeJwtPayload(tokens.id_token) || {};
  const accessPayload = decodeJwtPayload(tokens.access_token) || {};
  const idAuth = claimObject(idPayload, AUTH_CLAIM);
  const accessAuth = claimObject(accessPayload, AUTH_CLAIM);
  const idProfile = claimObject(idPayload, PROFILE_CLAIM);
  const accessProfile = claimObject(accessPayload, PROFILE_CLAIM);

  const email =
    nonEmptyString(idPayload.email) ||
    nonEmptyString(idProfile.email) ||
    nonEmptyString(accessPayload.email) ||
    nonEmptyString(accessProfile.email) ||
    '';
  const accountId =
    nonEmptyString(accessAuth.chatgpt_account_id) ||
    nonEmptyString(accessAuth.account_id) ||
    nonEmptyString(idAuth.chatgpt_account_id) ||
    null;
  const organizationId = pickOrganizationId(accessAuth) || pickOrganizationId(idAuth);
  const planType = nonEmptyString(idAuth.chatgpt_plan_type) || nonEmptyString(accessAuth.chatgpt_plan_type);
  const userId = nonEmptyString(idAuth.chatgpt_user_id) || nonEmptyString(idAuth.user_id) || nonEmptyString(idPayload.sub);
  const accessTokenExpiresAt = Number.isFinite(accessPayload.exp) ? accessPayload.exp * 1000 : null;

  return { email, accountId, organizationId, planType, userId, accessTokenExpiresAt };
}

// Cockpit Tools 直接识别的 Codex 官方 auth.json 格式
function buildAuthFile(tokens, summary, now = new Date()) {
  const file = {
    auth_mode: 'chatgpt',
    OPENAI_API_KEY: null,
    tokens: {
      id_token: tokens.id_token,
      access_token: tokens.access_token,
    },
    last_refresh: now.toISOString(),
  };
  if (tokens.refresh_token) file.tokens.refresh_token = tokens.refresh_token;
  if (summary && summary.accountId) file.tokens.account_id = summary.accountId;
  return file;
}

function safeFileName(name) {
  const cleaned = String(name || 'account').replace(/[\\/:*?"<>|\s]+/g, '_').slice(0, 120);
  return cleaned || 'account';
}

// ---------------------------------------------------------------------------
// Cockpit Tools 账号库（只读，用于标记“已在库中”）
// ---------------------------------------------------------------------------

function readCockpitAccounts(dataDir = path.join(os.homedir(), '.cockpit_tools')) {
  const dir = path.join(dataDir, 'codex_accounts');
  const result = [];
  let names;
  try {
    names = fs.readdirSync(dir);
  } catch {
    return result;
  }
  for (const name of names) {
    if (!/^codex_[0-9a-f]{32}\.json$/.test(name)) continue;
    try {
      // 只取邮箱/套餐字段，不读令牌
      const data = JSON.parse(fs.readFileSync(path.join(dir, name), 'utf8'));
      result.push({
        id: typeof data.id === 'string' ? data.id : name.replace(/\.json$/, ''),
        email: typeof data.email === 'string' ? data.email : '',
        planType: nonEmptyString(data.plan_type),
      });
    } catch {
      // 单个文件损坏不影响其余账号
    }
  }
  return result;
}

module.exports = {
  TOTP_STEP_SECONDS,
  normalizeSecret,
  base32ToBuffer,
  totpCode,
  totpStatus,
  extractSecret,
  parseAccountLine,
  parseAccountsText,
  randomToken,
  createPkce,
  buildQuery,
  buildAuthUrl,
  parseCallbackUrl,
  decodeJwtPayload,
  summarizeTokens,
  buildAuthFile,
  safeFileName,
  readCockpitAccounts,
};
