export const SHARE_PREFIX = '/__mail_share/';

class ShareError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

function reply(data, status = 200, message = '') {
  return Response.json({ code: status, data, message }, { status, headers: {
    'Cache-Control': 'no-store, private', 'Pragma': 'no-cache',
    'Referrer-Policy': 'no-referrer', 'X-Content-Type-Options': 'nosniff',
    'X-Robots-Tag': 'noindex, nofollow, noarchive', 'X-Frame-Options': 'DENY'
  } });
}

function id(value) {
  if (!/^[1-9]\d{0,14}$/.test(String(value)) || !Number.isSafeInteger(Number(value))) throw new ShareError(400, '请求参数无效');
  return Number(value);
}

function email(value) {
  if (typeof value !== 'string') throw new ShareError(400, '请输入完整的邮箱地址');
  const result = value.trim().toLowerCase();
  if (result.length > 254 || !/^[^\s<>@]+@(?:[a-z0-9-]+\.)+[a-z]{2,}$/.test(result)) throw new ShareError(400, '请输入完整的邮箱地址');
  return result;
}

function parameters(url, allowed = []) {
  const keys = [...url.searchParams.keys()];
  if (new Set(keys).size !== keys.length || keys.some(key => !allowed.includes(key))) throw new ShareError(400, '请求参数无效');
}

function sameOrigin(request) {
  if (request.headers.get('Origin') !== new URL(request.url).origin) throw new ShareError(403, '请求来源不匹配');
}

async function smallJson(request) {
  if (!(request.headers.get('Content-Type') || '').toLowerCase().startsWith('application/json')) throw new ShareError(415, '请求格式无效');
  const reader = request.body?.getReader();
  if (!reader) throw new ShareError(400, '请求格式无效');
  let text = '', size = 0;
  const decoder = new TextDecoder();
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > 4096) { await reader.cancel(); throw new ShareError(400, '请求过长'); }
    text += decoder.decode(value, { stream: true });
  }
  try { return JSON.parse(text + decoder.decode()); }
  catch { throw new ShareError(400, '请求格式无效'); }
}

async function identity(request, db, upstream) {
  const token = request.headers.get('Authorization');
  if (!token || token === 'null' || token.length > 8192) throw new ShareError(401, '请先登录邮箱账号');
  const url = new URL('/api/my/loginUserInfo', request.url);
  const response = await upstream.fetch(new Request(url, { headers: { Authorization: token, Accept: 'application/json', 'accept-language': 'zh' }, redirect: 'manual' }));
  let payload;
  try { payload = await response.json(); } catch { throw new ShareError(503, '暂时无法验证登录状态'); }
  const user = payload?.data;
  if (!response.ok || payload.code !== 200 || !Number.isSafeInteger(user?.userId)) throw new ShareError(401, '请先登录邮箱账号');
  const row = await db.prepare('SELECT user_id,email FROM user WHERE user_id=?1 AND status=0 AND is_del=0').bind(user.userId).first();
  if (!row || String(row.email).toLowerCase() !== String(user.email).toLowerCase()) throw new ShareError(401, '请重新登录邮箱账号');
  return { id: row.user_id, email: row.email, admin: user.type === 0 && Array.isArray(user.permKeys) && user.permKeys.includes('*') };
}

const GRANT_SCOPE = `FROM mailbox_view_grant g
  JOIN account a ON a.account_id=g.account_id
  JOIN user owner ON owner.user_id=g.owner_id
  WHERE g.viewer_id=?1 AND g.active=1 AND a.user_id=g.owner_id
  AND lower(a.email)=lower(g.mailbox) AND a.status=0 AND a.is_del=0
  AND owner.status=0 AND owner.is_del=0`;

async function mailboxList(db, viewer) {
  const { results } = await db.prepare(`SELECT a.account_id AS id,a.email ${GRANT_SCOPE} ORDER BY a.email LIMIT 500`).bind(viewer).all();
  return results;
}

async function grantFor(db, viewer, account) {
  const row = await db.prepare(`SELECT g.account_id,g.owner_id,a.email ${GRANT_SCOPE} AND g.account_id=?2`).bind(viewer, account).first();
  if (!row) throw new ShareError(404, '邮箱未授权或授权已撤销');
  return row;
}

function adminOnly(user) {
  if (!user.admin) throw new ShareError(403, '仅管理员可以管理邮箱授权');
}

const MESSAGE_SCOPE = `FROM email e JOIN account a ON a.account_id=e.account_id
  JOIN mailbox_view_grant g ON g.account_id=a.account_id
  JOIN user owner ON owner.user_id=g.owner_id
  WHERE g.viewer_id=?1 AND g.active=1 AND g.account_id=?2
  AND a.user_id=g.owner_id AND e.user_id=g.owner_id AND lower(a.email)=lower(g.mailbox)
  AND a.status=0 AND a.is_del=0 AND owner.status=0 AND owner.is_del=0 AND e.is_del=0`;
const MESSAGE_META = 'e.email_id,e.account_id,e.send_email,e.name,e.subject,e.type,e.status,e.to_email,e.recipient,e.cc,e.bcc,e.create_time';

function messageSummary(row) {
  return { id: row.email_id, mailboxId: row.account_id, sender: row.send_email, senderName: row.name,
    subject: row.subject, direction: row.type === 1 ? 'sent' : 'received', status: row.status,
    to: row.to_email, recipients: row.recipient, cc: row.cc, bcc: row.bcc, date: row.create_time };
}

async function route(request, env, upstream, sanitizeHtml) {
  const db = env.MAIL_DB;
  if (env.MAILBOX_SHARE_ENABLED !== 'true' || !db) throw new ShareError(503, '邮箱授权功能尚未启用');
  const url = new URL(request.url), path = url.pathname.slice(SHARE_PREFIX.length);
  // No session-token decoder is duplicated here: the existing application
  // verifies the signature, expiry, revocation and current logged-in session.
  const user = await identity(request, db, upstream);
  if (path === 'session' && request.method === 'GET') {
    parameters(url);
    return reply({ user: { id: user.id, email: user.email }, admin: user.admin, mailboxes: await mailboxList(db, user.id) });
  }
  if (path === 'grants' && request.method === 'GET') {
    adminOnly(user); parameters(url, ['offset']);
    const offset = url.searchParams.has('offset') ? Number(url.searchParams.get('offset')) : 0;
    if (!Number.isSafeInteger(offset) || offset < 0 || offset > 100000) throw new ShareError(400, '请求参数无效');
    const { results } = await db.prepare(`SELECT g.grant_id AS id,g.account_id,g.mailbox,g.active,g.created_at,u.email AS viewer
      FROM mailbox_view_grant g JOIN user u ON u.user_id=g.viewer_id
      ORDER BY g.updated_at DESC,g.grant_id LIMIT 101 OFFSET ?1`).bind(offset).all();
    return reply({ grants: results.slice(0,100), nextOffset: results.length > 100 ? offset + 100 : null });
  }
  if (path === 'grants' && request.method === 'POST') {
    adminOnly(user); sameOrigin(request); parameters(url);
    const data = await smallJson(request);
    if (!data || Object.keys(data).some(key => !['mailbox','viewer'].includes(key))) throw new ShareError(400, '请求参数无效');
    const mailbox = email(data.mailbox), viewer = email(data.viewer);
    const account = await db.prepare('SELECT account_id,user_id,email FROM account WHERE lower(email)=?1 AND status=0 AND is_del=0').bind(mailbox).first();
    const target = await db.prepare('SELECT user_id FROM user WHERE lower(email)=?1 AND status=0 AND is_del=0').bind(viewer).first();
    if (!account) throw new ShareError(404, '找不到正常使用的邮箱');
    if (!target) throw new ShareError(404, '找不到正常使用的用户，请先添加该用户');
    if (target.user_id === account.user_id) throw new ShareError(409, '该用户已经是此邮箱的所有者');
    await db.prepare(`INSERT INTO mailbox_view_grant(grant_id,account_id,owner_id,viewer_id,mailbox,granted_by)
      SELECT ?1,a.account_id,a.user_id,u.user_id,a.email,?2 FROM account a
      JOIN user owner ON owner.user_id=a.user_id JOIN user u ON u.user_id=?3
      WHERE a.account_id=?4 AND a.user_id=?5 AND lower(a.email)=?6 AND a.status=0 AND a.is_del=0
      AND owner.status=0 AND owner.is_del=0 AND u.status=0 AND u.is_del=0
      ON CONFLICT(account_id,viewer_id) DO UPDATE SET owner_id=excluded.owner_id,mailbox=excluded.mailbox,
        active=1,granted_by=excluded.granted_by,updated_at=CURRENT_TIMESTAMP`).bind(crypto.randomUUID(),user.id,target.user_id,account.account_id,account.user_id,mailbox).run();
    const grant = await db.prepare('SELECT grant_id AS id,mailbox,active FROM mailbox_view_grant WHERE account_id=?1 AND viewer_id=?2 AND active=1').bind(account.account_id,target.user_id).first();
    if (!grant) throw new ShareError(409, '邮箱或用户状态已变化，请刷新后重试');
    return reply({ grant }, 201);
  }
  if (/^grants\/[0-9a-f-]{36}$/.test(path) && request.method === 'DELETE') {
    adminOnly(user); sameOrigin(request); parameters(url);
    const result = await db.prepare('UPDATE mailbox_view_grant SET active=0,updated_at=CURRENT_TIMESTAMP WHERE grant_id=?1').bind(path.split('/')[1]).run();
    if (!result.meta?.changes) throw new ShareError(404, '授权不存在');
    return reply({ revoked: true });
  }
  if (/^attachments\/[1-9]\d*$/.test(path) && request.method === 'GET') {
    parameters(url, ['mailbox','message']);
    const accountId = id(url.searchParams.get('mailbox')), messageId = id(url.searchParams.get('message'));
    const attachmentId = id(path.split('/')[1]);
    const scope = MESSAGE_SCOPE.replace('FROM email e', 'FROM attachments att JOIN email e ON e.email_id=att.email_id');
    const file = await db.prepare(`SELECT att.key,att.filename ${scope}
      AND e.email_id=?3 AND att.att_id=?4 AND att.account_id=g.account_id AND att.user_id=g.owner_id
      AND att.type=0 AND att.status=0 AND att.content_id IS NULL`).bind(user.id,accountId,messageId,attachmentId).first();
    if (!file) throw new ShareError(404, '附件不存在或未授权');
    if (!/^attachments\/[a-zA-Z0-9._/-]+$/.test(file.key) || file.key.split('/').some(part => !part || part === '.' || part === '..')) throw new ShareError(503, '无法安全读取附件');
    const source = new URL('/api/oss/' + file.key.split('/').map(encodeURIComponent).join('/'), request.url);
    const response = await upstream.fetch(new Request(source, { headers: { Authorization: request.headers.get('Authorization') }, redirect: 'manual' }));
    if (!response.ok) throw new ShareError(503, '暂时无法读取附件');
    return new Response(response.body, { headers: {
      'Content-Type': 'application/octet-stream',
      'Content-Disposition': "attachment; filename*=UTF-8''" + encodeURIComponent(file.filename || 'attachment'),
      'Cache-Control': 'no-store, private', 'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; sandbox", 'Referrer-Policy': 'no-referrer'
    } });
  }
  if ((path === 'messages' || /^messages\/[1-9]\d*$/.test(path)) && request.method === 'GET') {
    parameters(url, path === 'messages' ? ['mailbox','before'] : ['mailbox']);
    const accountId = id(url.searchParams.get('mailbox'));
    const grant = await grantFor(db, user.id, accountId);
    if (path === 'messages') {
      const before = url.searchParams.has('before') ? id(url.searchParams.get('before')) : Number.MAX_SAFE_INTEGER;
      const { results } = await db.prepare(`SELECT ${MESSAGE_META} ${MESSAGE_SCOPE} AND e.email_id<?3 ORDER BY e.email_id DESC LIMIT 31`).bind(user.id,accountId,before).all();
      const messages = results.slice(0,30).map(messageSummary);
      return reply({ mailbox: grant.email, messages, nextCursor: results.length > 30 ? messages.at(-1).id : null });
    }
    const messageId = id(path.split('/')[1]);
    const row = await db.prepare(`SELECT ${MESSAGE_META},e.content,e.text ${MESSAGE_SCOPE} AND e.email_id=?3`).bind(user.id,accountId,messageId).first();
    if (!row) throw new ShareError(404, '邮件不存在或未授权');
    const attachments = await db.prepare(`SELECT att.att_id AS id,att.filename,att.size,att.mime_type AS mimeType
      FROM attachments att JOIN email e ON e.email_id=att.email_id
      WHERE att.email_id=?1 AND att.account_id=?2 AND att.user_id=?3 AND att.type=0
      AND att.status=0 AND att.content_id IS NULL AND e.account_id=?2 AND e.user_id=?3 AND e.is_del=0`).bind(messageId,accountId,grant.owner_id).all();
    return reply({ message: { ...messageSummary(row), html: row.content ? await sanitizeHtml(row.content) : '', text: row.text || '', attachments: attachments.results } });
  }
  if (/^(?:session|grants(?:\/.*)?|messages(?:\/.*)?|attachments(?:\/.*)?)$/.test(path)) throw new ShareError(405, '共享邮箱仅允许查看，授权管理仅限管理员');
  throw new ShareError(404, '页面不存在');
}

export async function handleMailboxShare(request, env, upstream, sanitizeHtml) {
  try { return await route(request, env, upstream, sanitizeHtml); }
  catch (error) {
    if (error instanceof ShareError) return reply(null, error.status, error.message);
    console.error(JSON.stringify({ event: 'mailbox_share_failed', method: request.method }));
    return reply(null, 503, '邮箱授权服务暂时不可用，请稍后重试');
  }
}
