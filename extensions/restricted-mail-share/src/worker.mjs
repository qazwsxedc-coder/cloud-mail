import { HTML } from './ui.mjs';
import { creationSettings, sharedAccess, createSharedMailbox } from './self-service.mjs';

const encoder = new TextEncoder();
const COOKIE = '__Host-claude-share';
const SESSION_SECONDS = 12 * 60 * 60;
const PAGE_SIZE = 20;
const SCAN_SIZE = 200;
const OFFICIAL = ['anthropic.com', 'claude.com', 'claude.ai'];
const PARTNER = ['goodstack.org', 'goodstack.io'];
const META = 'e.email_id,e.account_id,e.user_id,e.send_email,e.name,e.subject,e.type,e.to_email,e.recipient,e.create_time,e.is_del';
// Both routes use the same database scope, followed by the same message policy.
const SCOPE = `FROM email e JOIN account a ON a.account_id=e.account_id
 WHERE e.account_id=?1 AND e.user_id=?2 AND a.user_id=?2 AND a.is_del=0
 AND a.status=0 AND lower(a.email)=?3 AND e.is_del=0 AND e.type IN (0,1)`;

export function normalizeSubject(value) {
  return String(value || '').normalize('NFKC').replace(/^(?:(?:re|fw|fwd)\s*:\s*)+/gi, '').trim().toLowerCase();
}

function address(value) {
  const normalized = String(value || '').trim().toLowerCase();
  return /^[^\s<>@]+@(?:[a-z0-9-]+\.)+[a-z]{2,}$/.test(normalized) ? normalized : '';
}

function onDomain(value, domains) {
  const domain = address(value).split('@')[1];
  return Boolean(domain && domains.some(root => domain === root || domain.endsWith('.' + root)));
}

function recipients(value) {
  try {
    const list = JSON.parse(value || '[]');
    if (!Array.isArray(list) || !list.length) return [];
    const emails = list.map(item => address(item?.address));
    return emails.every(Boolean) ? emails : [];
  } catch { return []; }
}

export function isAllowedMessage(row, policy) {
  if (!row || row.account_id !== policy.accountId || row.user_id !== policy.ownerId || row.is_del !== 0) return false;
  const topic = String(row.subject || '') + ' ' + String(row.name || '');
  const branded = /\b(?:claude|anthropic)\b/i.test(topic) && !/\b(?:openai|chatgpt|adobe)\b/i.test(topic);
  const approvedThread = policy.threadSubjects.includes(normalizeSubject(row.subject));
  if (row.type === 0) {
    if (address(row.to_email) !== policy.mailbox) return false;
    return onDomain(row.send_email, OFFICIAL) || (onDomain(row.send_email, PARTNER) && (branded || approvedThread));
  }
  if (row.type === 1 && address(row.send_email) === policy.mailbox) {
    const to = recipients(row.recipient);
    if (!to.length || !to.every(email => onDomain(email, OFFICIAL) || onDomain(email, PARTNER))) return false;
    return to.every(email => onDomain(email, OFFICIAL)) || branded || approvedThread;
  }
  return false;
}

function policiesFrom(env) {
  const config = JSON.parse(env.SHARE_POLICY || '{}');
  const entries = Object.hasOwn(config, 'mailboxes') ? config.mailboxes : [config];
  if (!Array.isArray(entries) || entries.length < 1 || entries.length > 20) throw new Error('Invalid shared mailboxes');
  const ids = new Set();
  const emails = new Set();
  return entries.map(entry => {
    if (!entry || !Number.isSafeInteger(entry.accountId) || entry.accountId < 1 || !Number.isSafeInteger(entry.ownerId) || entry.ownerId < 1 || !address(entry.mailbox)) throw new Error('Invalid share policy');
    const mailbox = address(entry.mailbox);
    if (ids.has(entry.accountId) || emails.has(mailbox)) throw new Error('Duplicate shared mailbox');
    ids.add(entry.accountId); emails.add(mailbox);
    if (entry.threadSubjects !== undefined && (!Array.isArray(entry.threadSubjects) || entry.threadSubjects.some(s => typeof s !== 'string' || !s.trim()))) throw new Error('Invalid approved threads');
    return { accountId: entry.accountId, ownerId: entry.ownerId, mailbox, threadSubjects: (entry.threadSubjects || []).map(normalizeSubject) };
  });
}

function selectedPolicy(url, policies) {
  const selected = url.searchParams.get('mailbox');
  if (selected === null) return policies[0];
  return policies.find(policy => String(policy.accountId) === selected);
}

function validParameters(url, allowed) {
  const keys = [...url.searchParams.keys()];
  if (new Set(keys).size !== keys.length || keys.some(key => !allowed.includes(key))) return false;
  const mailbox = url.searchParams.get('mailbox');
  if (mailbox !== null && (!/^[1-9]\d{0,14}$/.test(mailbox) || !Number.isSafeInteger(Number(mailbox)))) {
    return false;
  }
  return true;
}

function b64(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function unb64(value) {
  return Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), char => char.charCodeAt(0));
}

async function hmacKey(secret) {
  return crypto.subtle.importKey('raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

async function equalSecret(actual, expected, key) {
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(expected));
  return crypto.subtle.verify('HMAC', key, signature, encoder.encode(actual));
}

async function policyScope(env) {
  const scope = env.SHARE_CREATION_POLICY ? JSON.stringify([env.SHARE_POLICY, env.SHARE_CREATION_POLICY]) : env.SHARE_POLICY;
  return b64(await crypto.subtle.digest('SHA-256', encoder.encode(scope)));
}

async function issueSession(env, origin) {
  const now = Math.floor(Date.now() / 1000);
  const payload = b64(encoder.encode(JSON.stringify({ scope: await policyScope(env), origin, iat: now, exp: now + SESSION_SECONDS })));
  const signature = await crypto.subtle.sign('HMAC', await hmacKey(env.SHARE_SESSION_KEY), encoder.encode(payload));
  return payload + '.' + b64(signature);
}

async function hasSession(request, env) {
  try {
    const tokens = (request.headers.get('Cookie') || '').split(';').map(s => s.trim()).filter(s => s.startsWith(COOKIE + '='));
    if (tokens.length !== 1) return false;
    const token = tokens[0].slice(COOKIE.length + 1);
    if (token.length > 2048 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(token)) return false;
    const [payload, signature] = token.split('.');
    if (!await crypto.subtle.verify('HMAC', await hmacKey(env.SHARE_SESSION_KEY), unb64(signature), encoder.encode(payload))) return false;
    const claims = JSON.parse(new TextDecoder().decode(unb64(payload)));
    const now = Math.floor(Date.now() / 1000);
    return claims.origin === new URL(request.url).origin && claims.scope === await policyScope(env)
      && Number.isInteger(claims.exp) && Number.isInteger(claims.iat)
      && claims.iat <= now + 60 && claims.exp > now && claims.exp - claims.iat === SESSION_SECONDS;
  } catch { return false; }
}

function reply(body, status = 200, extra = {}, isHtml = false) {
  return new Response(isHtml ? body : JSON.stringify(body), { status, headers: {
    'Content-Type': isHtml ? 'text/html; charset=utf-8' : 'application/json; charset=utf-8',
    'Cache-Control': 'no-store, private', 'Pragma': 'no-cache',
    'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer', 'X-Robots-Tag': 'noindex, nofollow, noarchive',
    'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
    ...extra
  } });
}

async function smallJson(request) {
  const reader = request.body?.getReader();
  if (!reader) throw new Error('Empty body');
  const chunks = [];
  let size = 0;
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > 4096) { await reader.cancel(); throw new Error('Body too large'); }
    chunks.push(value);
  }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
  return JSON.parse(new TextDecoder().decode(bytes));
}

function scopeParams(policy) { return [policy.accountId, policy.ownerId, policy.mailbox]; }

function summary(row) {
  return { id: row.email_id, sender: row.send_email, senderName: row.name, subject: row.subject,
    direction: row.type === 1 ? 'sent' : 'received', date: row.create_time,
    to: row.type === 1 ? recipients(row.recipient).join(', ') : row.to_email };
}

async function route(request, env) {
  if (env.SHARE_ENABLED !== 'true') return reply({ error: '共享已关闭' }, 503);
  const mode = env.SHARE_ACCESS_MODE ?? 'password';
  if (mode !== 'password' && mode !== 'public') throw new Error('Invalid share access mode');
  const publicAccess = mode === 'public';
  const fixedLanguage = env.SHARE_LANGUAGE ?? '';
  if (fixedLanguage !== '' && fixedLanguage !== 'zh-CN') throw new Error('Invalid share language');
  if (!publicAccess && (!env.SHARE_PASSWORD || !env.SHARE_SESSION_KEY || env.SHARE_SESSION_KEY.length < 32)) throw new Error('Missing share credentials');
  const url = new URL(request.url);
  const policies = policiesFrom(env);
  const creation = creationSettings(env, policies);
  const path = url.pathname;
  if (path === '/' && (request.method === 'GET' || request.method === 'HEAD')) {
    const nonce = b64(crypto.getRandomValues(new Uint8Array(18)));
    const csp = `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; frame-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`;
    return reply(request.method === 'HEAD' ? '' : HTML.replaceAll('__CSP_NONCE__', nonce).replaceAll('__SHARE_ACCESS__', mode).replaceAll('__SHARE_LANGUAGE__', fixedLanguage), 200, { 'Content-Security-Policy': csp }, true);
  }
  if (path === '/api/session' || path === '/api/logout') {
    if (request.method !== 'POST') return reply({ error: '不支持此操作' }, 405, { Allow: 'POST' });
    if (request.headers.get('Origin') !== url.origin) return reply({ error: '请求来源不匹配' }, 403);
    if (url.search) return reply({ error: '请求参数无效' }, 400);
    if (path === '/api/logout') return reply({ ok: true }, 200, { 'Set-Cookie': `${COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Strict` });
    // Older password-page tabs can enter public sharing without issuing a cookie.
    if (publicAccess) return reply({ ok: true, access: 'public' });
    if (!(request.headers.get('Content-Type') || '').toLowerCase().startsWith('application/json')) return reply({ error: '请求格式无效' }, 415);
    let data;
    try { data = await smallJson(request); } catch { return reply({ error: '请求格式无效' }, 400); }
    if (!data || typeof data.password !== 'string' || data.password.length > 256 || Object.keys(data).some(k => k !== 'password')) return reply({ error: '请求格式无效' }, 400);
    if (!await equalSecret(data.password, env.SHARE_PASSWORD, await hmacKey(env.SHARE_SESSION_KEY))) return reply({ error: '访问密码不正确' }, 401);
    return reply({ ok: true }, 200, { 'Set-Cookie': `${COOKIE}=${await issueSession(env, url.origin)}; Path=/; Max-Age=${SESSION_SECONDS}; HttpOnly; Secure; SameSite=Strict` });
  }
  if (path === '/api/mailboxes') {
    if (request.method !== 'POST') return reply({ error: '不支持此操作' }, 405, { Allow: 'POST' });
    if (!publicAccess && !await hasSession(request, env)) return reply({ error: '请先输入访问密码' }, 401);
    if (request.headers.get('Origin') !== url.origin) return reply({ error: '请求来源不匹配' }, 403);
    if (url.search) return reply({ error: '请求参数无效' }, 400);
    if (!creation?.enabled) return reply({ error: '当前共享未开放新增邮箱' }, 403);
    if (!(request.headers.get('Content-Type') || '').toLowerCase().startsWith('application/json')) return reply({ error: '请求格式无效' }, 415);
    let data;
    try { data = await smallJson(request); } catch { return reply({ error: '请求格式无效' }, 400); }
    if (!data || typeof data.prefix !== 'string' || Object.keys(data).some(k => k !== 'prefix')) return reply({ error: '请求格式无效' }, 400);
    const result = await createSharedMailbox(env.MAIL_DB, creation, data.prefix);
    if (result.error) return reply({ error: result.error }, result.status);
    const access = await sharedAccess(env.MAIL_DB, policies, creation);
    return reply({ mailbox: result.mailbox, mailboxes: access.policies.map(p => ({ id: p.accountId, email: p.mailbox })), creation: access.creation }, 201);
  }
  if (path === '/api/messages' || /^\/api\/messages\/\d+$/.test(path)) {
    if (request.method !== 'GET') return reply({ error: '共享邮箱仅支持查看' }, 405, { Allow: 'GET' });
    if (!publicAccess && !await hasSession(request, env)) return reply({ error: '请先输入访问密码' }, 401);
    const access = await sharedAccess(env.MAIL_DB, policies, creation);
    if (path === '/api/messages') {
      if (!validParameters(url, ['before', 'mailbox'])) return reply({ error: '请求参数无效' }, 400);
      const policy = selectedPolicy(url, access.policies);
      if (!policy) return reply({ error: '邮箱不可访问' }, 404);
      const raw = url.searchParams.get('before');
      if (raw !== null && (!/^[1-9]\d{0,14}$/.test(raw) || !Number.isSafeInteger(Number(raw)))) return reply({ error: '请求参数无效' }, 400);
      const cursor = raw === null ? Number.MAX_SAFE_INTEGER : Number(raw);
      const { results } = await env.MAIL_DB.prepare(`SELECT ${META} ${SCOPE} AND e.email_id<?4 ORDER BY e.email_id DESC LIMIT ?5`).bind(...scopeParams(policy), cursor, SCAN_SIZE + 1).all();
      const scanned = results.slice(0, SCAN_SIZE);
      const messages = [];
      let last;
      let examined = 0;
      for (const row of scanned) {
        last = row.email_id; examined++;
        if (isAllowedMessage(row, policy)) messages.push(summary(row));
        if (messages.length === PAGE_SIZE) break;
      }
      const hasMore = examined < results.length;
      return reply({ mailbox: policy.mailbox, mailboxId: policy.accountId,
        mailboxes: access.policies.map(p => ({ id: p.accountId, email: p.mailbox })), creation: access.creation,
        messages, nextCursor: hasMore ? last : null });
    }
    if (!validParameters(url, ['mailbox'])) return reply({ error: '请求参数无效' }, 400);
    const policy = selectedPolicy(url, access.policies);
    if (!policy) return reply({ error: '邮箱不可访问' }, 404);
    const id = Number(path.split('/').at(-1));
    if (!Number.isSafeInteger(id) || id < 1) return reply({ error: '邮件不存在' }, 404);
    const row = await env.MAIL_DB.prepare(`SELECT ${META},e.content,e.text ${SCOPE} AND e.email_id=?4`).bind(...scopeParams(policy), id).first();
    if (!isAllowedMessage(row, policy)) return reply({ error: '邮件不存在' }, 404);
    return reply({ message: { ...summary(row), html: row.content || '', text: row.text || '' } });
  }
  return reply({ error: '页面不存在' }, 404);
}

export default {
  async fetch(request, env) {
    try { return await route(request, env); }
    catch {
      // Do not log credentials, cookies, subjects, bodies, or database responses.
      console.error(JSON.stringify({ event: 'share_request_failed', method: request.method }));
      return reply({ error: '暂时无法处理请求，请稍后再试' }, 503);
    }
  }
};
