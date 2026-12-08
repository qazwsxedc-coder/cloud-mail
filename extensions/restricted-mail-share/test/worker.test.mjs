import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import worker, { isAllowedMessage, normalizeSubject } from '../src/worker.mjs';
import { HTML } from '../src/ui.mjs';
import vm from 'node:vm';

const origin = 'https://share.example.test';
const policy = { accountId: 7, ownerId: 3, mailbox: 'info@example.org', threadSubjects: ['verified claude support thread'] };
const row = (id, values = {}) => ({ email_id: id, account_id: 7, user_id: 3, send_email: 'support@mail.anthropic.com', name: 'Anthropic', subject: 'Claude notification', type: 0, to_email: 'info@example.org', recipient: '[]', create_time: '2026-11-30 12:00:00', is_del: 0, content: '<p>Authorized email</p>', text: 'Authorized email', ...values });

function setup(rows = []) {
  const database = new DatabaseSync(':memory:');
  database.exec(`CREATE TABLE account(account_id INTEGER, user_id INTEGER, email TEXT, status INTEGER, is_del INTEGER);
    INSERT INTO account VALUES(7,3,'info@example.org',0,0),(8,3,'private@example.org',0,0);
    CREATE TABLE email(email_id INTEGER PRIMARY KEY,account_id INTEGER,user_id INTEGER,send_email TEXT,name TEXT,subject TEXT,type INTEGER,to_email TEXT,recipient TEXT,create_time TEXT,is_del INTEGER,content TEXT,text TEXT);`);
  const insert = database.prepare('INSERT INTO email VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)');
  for (const item of rows) insert.run(...Object.values(item));
  const statements = [];
  const env = { SHARE_ENABLED: 'true', SHARE_PASSWORD: 'Test-only-independent-password!', SHARE_SESSION_KEY: 'test-signing-secret-with-at-least-32-characters', SHARE_POLICY: JSON.stringify(policy), MAIL_DB: {
    prepare(sql) {
      assert.match(sql, /^SELECT /);
      statements.push(sql);
      return { bind(...args) { return {
        async all() { return { results: database.prepare(sql).all(...args) }; },
        async first() { return database.prepare(sql).get(...args) ?? null; }
      }; } };
    }
  } };
  return { env, database, statements };
}

function request(path, options = {}) {
  return new Request(origin + path, options);
}

async function login(env, password = env.SHARE_PASSWORD) {
  return worker.fetch(request('/api/session', { method: 'POST', headers: { Origin: origin, 'Content-Type': 'application/json' }, body: JSON.stringify({ password }) }), env);
}

async function cookie(env) {
  const result = await login(env);
  assert.equal(result.status, 200);
  return result.headers.get('Set-Cookie').split(';')[0];
}

test('message policy isolates mailbox, owner, deletion, and supported direction', () => {
  assert.equal(isAllowedMessage(row(1), policy), true);
  for (const bad of [{ account_id: 8 }, { user_id: 2 }, { is_del: 1 }, { type: 4 }, { to_email: 'other@example.org' }]) {
    assert.equal(isAllowedMessage(row(1, bad), policy), false);
  }
});

test('domain checks reject lookalikes, fake display addresses, and suffix tricks', () => {
  for (const sender of ['a@anthropic.com.evil.test', 'a@evilanthropic.com', 'Anthropic <a@mail.anthropic.com>', 'a@anthropic.com@evil.test']) {
    assert.equal(isAllowedMessage(row(1, { send_email: sender }), policy), false, sender);
  }
  for (const sender of ['a@anthropic.com', 'a@mail.anthropic.com', 'a@email.claude.com', 'a@claude.ai']) {
    assert.equal(isAllowedMessage(row(1, { send_email: sender }), policy), true, sender);
  }
});

test('partner requires message branding or an approved thread, never a body keyword alone', () => {
  const partner = { send_email: 'verifications@mail.goodstack.org' };
  assert.equal(isAllowedMessage(row(1, { ...partner, name: 'Anthropic x Goodstack', subject: 'Upload documentation' }), policy), true);
  assert.equal(isAllowedMessage(row(2, { ...partner, name: 'Adobe x Goodstack', subject: 'Adobe verification', text: 'Try Claude, too' }), policy), false);
  assert.equal(isAllowedMessage(row(3, { ...partner, name: 'Goodstack', subject: 'Welcome to Goodstack', text: 'Claude benefit' }), policy), false);
  assert.equal(isAllowedMessage(row(4, { ...partner, name: 'Goodstack', subject: 'Re: Verified Claude Support Thread' }), policy), true);
  assert.equal(isAllowedMessage(row(5, { ...partner, name: 'Goodstack', subject: 'Other project' }), policy), false);
  assert.equal(isAllowedMessage(row(6, { ...partner, name: 'Goodstack', subject: 'Claude and OpenAI applications' }), policy), false);
});

test('outgoing correspondence permits only the fixed mailbox and allowed recipients', () => {
  const sent = row(1, { type: 1, send_email: policy.mailbox, to_email: '', recipient: JSON.stringify([{ address: 'hello@goodstack.org' }]), name: 'info', subject: 'Re: verified claude support thread' });
  assert.equal(isAllowedMessage(sent, policy), true);
  for (const bad of [{ send_email: 'someone@example.org' }, { recipient: '[]' }, { recipient: 'malformed' }, { recipient: '[{"address":"hello@goodstack.org"},{"address":"other@example.net"}]' }, { subject: 'Adobe account', name: 'info' }]) {
    assert.equal(isAllowedMessage({ ...sent, ...bad }, policy), false);
  }
});

test('HTML and client script parse; rich mail stays in a sandbox', () => {
  const scripts = [...HTML.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/g)];
  assert.equal(scripts.length, 1);
  assert.doesNotThrow(() => new vm.Script(scripts[0][1]));
  assert.match(HTML, /allow-popups allow-popups-to-escape-sandbox/);
  assert.doesNotMatch(HTML, /allow-same-origin|allow-scripts/);
  assert.match(HTML, /template\.innerHTML=html/);
  assert.equal(normalizeSubject('Re: Fwd: Test'), 'test');
});

test('unauthenticated requests and wrong passwords never access the database', async () => {
  const { env, statements } = setup();
  assert.equal((await worker.fetch(request('/api/messages'), env)).status, 401);
  assert.equal((await worker.fetch(request('/api/messages/1'), env)).status, 401);
  assert.equal((await login(env, 'wrong')).status, 401);
  assert.equal(statements.length, 0);
});

test('session cookie attributes and HTML security headers', async () => {
  const { env } = setup();
  const response = await login(env);
  assert.match(response.headers.get('Set-Cookie'), /^__Host-claude-share=.*; Path=\/; Max-Age=43200; HttpOnly; Secure; SameSite=Strict$/);
  const home = await worker.fetch(request('/'), env);
  assert.equal(home.status, 200);
  assert.match(home.headers.get('Content-Security-Policy'), /script-src 'nonce-/);
  assert.match(home.headers.get('Cache-Control'), /no-store/);
  assert.equal(home.headers.get('Referrer-Policy'), 'no-referrer');
  assert.equal(home.headers.get('X-Frame-Options'), 'DENY');
  assert.doesNotMatch(await home.text(), /__CSP_NONCE__/);
});

test('list and detail share actual SQL scope; unrelated and cross-mailbox IDs stay inaccessible', async () => {
  const { env } = setup([row(1), row(2, { send_email: 'noreply@tm.openai.com', name: 'OpenAI', subject: 'OpenAI code' }), row(3, { account_id: 8, to_email: 'private@example.org' }), row(4, { is_del: 1 }), row(5, { user_id: 99 })]);
  const auth = await cookie(env);
  const list = await worker.fetch(request('/api/messages', { headers: { Cookie: auth } }), env);
  const data = await list.json();
  assert.deepEqual(data.messages.map(m => m.id), [1]);
  assert.equal(data.nextCursor, null);
  assert.equal((await worker.fetch(request('/api/messages/1', { headers: { Cookie: auth } }), env)).status, 200);
  for (const id of [2, 3, 4, 5, 999]) assert.equal((await worker.fetch(request('/api/messages/' + id, { headers: { Cookie: auth } }), env)).status, 404);
});

test('changed account ownership immediately removes access to old mail', async () => {
  const { env, database } = setup([row(1)]);
  const auth = await cookie(env);
  database.exec('UPDATE account SET user_id=99 WHERE account_id=7');
  const list = await worker.fetch(request('/api/messages', { headers: { Cookie: auth } }), env);
  assert.deepEqual((await list.json()).messages, []);
  assert.equal((await worker.fetch(request('/api/messages/1', { headers: { Cookie: auth } }), env)).status, 404);
});

test('parameter overrides, SQL injection, and write operations cannot expand access', async () => {
  const { env, statements } = setup([row(1)]);
  const auth = await cookie(env);
  for (const path of ['/api/messages?accountId=8', '/api/messages?toEmail=%25', '/api/messages?before=1%20OR%201=1', '/api/messages?before=1&before=2', '/api/messages/1?mailbox=private']) {
    assert.equal((await worker.fetch(request(path, { headers: { Cookie: auth } }), env)).status, 400);
  }
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
    assert.equal((await worker.fetch(request('/api/messages/1', { method, headers: { Cookie: auth } }), env)).status, 405);
  }
  assert.equal((await worker.fetch(request('/api/public/emailList', { method: 'POST', headers: { Cookie: auth } }), env)).status, 404);
  assert.equal(statements.length, 0);
});

test('signed sessions reject forgery, policy changes, disablement, and signing-key rotation', async () => {
  const { env, statements } = setup([row(1)]);
  const auth = await cookie(env);
  const forged = auth.slice(0, -8) + 'abcdefgh';
  assert.equal((await worker.fetch(request('/api/messages', { headers: { Cookie: forged } }), env)).status, 401);
  assert.equal((await worker.fetch(request('/api/messages', { headers: { Cookie: auth + '; ' + auth } }), env)).status, 401);
  for (const overrides of [{ SHARE_POLICY: JSON.stringify({ ...policy, mailbox: 'other@example.org' }) }, { SHARE_SESSION_KEY: 'a-different-session-signing-key-of-sufficient-length' }]) {
    assert.equal((await worker.fetch(request('/api/messages', { headers: { Cookie: auth } }), { ...env, ...overrides })).status, 401);
  }
  assert.equal((await worker.fetch(request('/api/messages', { headers: { Cookie: auth } }), { ...env, SHARE_ENABLED: 'false' })).status, 503);
  assert.equal(statements.length, 0);
});

test('login rejects cross-origin, unsupported formats, extra fields, and unbounded input', async () => {
  const { env } = setup();
  for (const badOrigin of ['https://evil.example', 'null', '']) {
    assert.equal((await worker.fetch(request('/api/session', { method: 'POST', headers: { Origin: badOrigin, 'Content-Type': 'application/json' }, body: '{"password":"x"}' }), env)).status, 403);
  }
  for (const body of ['{', 'null', JSON.stringify({ password: 'x', mailbox: 'other' }), JSON.stringify({ password: 'x'.repeat(5000) })]) {
    assert.equal((await worker.fetch(request('/api/session', { method: 'POST', headers: { Origin: origin, 'Content-Type': 'application/json' }, body }), env)).status, 400);
  }
});

test('pagination neither skips allowed rows nor exposes forbidden metadata', async () => {
  const rows = Array.from({ length: 47 }, (_, i) => row(i + 1, i % 3 === 0 ? { send_email: 'other@example.net', subject: 'PRIVATE SUBJECT' } : {}));
  const { env } = setup(rows);
  const auth = await cookie(env);
  const ids = [];
  let before = null;
  do {
    const response = await worker.fetch(request('/api/messages' + (before ? '?before=' + before : ''), { headers: { Cookie: auth } }), env);
    const text = await response.text();
    assert.doesNotMatch(text, /PRIVATE SUBJECT/);
    const data = JSON.parse(text);
    ids.push(...data.messages.map(m => m.id));
    before = data.nextCursor;
  } while (before);
  assert.deepEqual(ids, rows.filter(r => isAllowedMessage(r, policy)).map(r => r.email_id).reverse());
});

test('an empty scan still supplies a cursor for older matching messages', async () => {
  const rows = [row(1), ...Array.from({ length: 205 }, (_, i) => row(i + 2, { send_email: 'other@example.net' }))];
  const { env } = setup(rows);
  const auth = await cookie(env);
  const first = await (await worker.fetch(request('/api/messages', { headers: { Cookie: auth } }), env)).json();
  assert.deepEqual(first.messages, []);
  assert.ok(first.nextCursor);
  const second = await (await worker.fetch(request('/api/messages?before=' + first.nextCursor, { headers: { Cookie: auth } }), env)).json();
  assert.deepEqual(second.messages.map(m => m.id), [1]);
});

const secondPolicy = { accountId: 9, ownerId: 3, mailbox: 'dalian@example.org', threadSubjects: [] };
function setupMultiple(rows = []) {
  const fixture = setup(rows);
  fixture.database.exec("INSERT INTO account VALUES(9,3,'dalian@example.org',0,0)");
  fixture.env.SHARE_POLICY = JSON.stringify({ mailboxes: [policy, secondPolicy] });
  return fixture;
}

test('shared mailbox selection is limited to explicitly authorized mailboxes', async () => {
  const { env } = setupMultiple([
    row(1),
    row(2, { account_id: 9, to_email: 'dalian@example.org' }),
    row(3, { account_id: 9, to_email: 'dalian@example.org', send_email: 'noreply@tm.openai.com', name: 'OpenAI', subject: 'OpenAI code' }),
    row(4, { account_id: 8, to_email: 'private@example.org' })
  ]);
  const auth = await cookie(env);
  const headers = { Cookie: auth };
  const first = await (await worker.fetch(request('/api/messages', { headers }), env)).json();
  assert.equal(first.mailboxId, 7);
  assert.deepEqual(first.messages.map(m => m.id), [1]);
  assert.deepEqual(first.mailboxes, [{ id: 7, email: 'info@example.org' }, { id: 9, email: 'dalian@example.org' }]);
  const second = await (await worker.fetch(request('/api/messages?mailbox=9', { headers }), env)).json();
  assert.equal(second.mailbox, 'dalian@example.org');
  assert.deepEqual(second.messages.map(m => m.id), [2]);
  assert.equal((await worker.fetch(request('/api/messages/2?mailbox=9', { headers }), env)).status, 200);
  for (const path of ['/api/messages?mailbox=8', '/api/messages/4?mailbox=8', '/api/messages/1?mailbox=9', '/api/messages/2?mailbox=7', '/api/messages/3?mailbox=9']) {
    assert.equal((await worker.fetch(request(path, { headers }), env)).status, 404, path);
  }
  for (const path of ['/api/messages?mailbox=9&mailbox=7', '/api/messages/2?mailbox=9&mailbox=7', '/api/messages?mailbox=9%20OR%201=1']) {
    assert.equal((await worker.fetch(request(path, { headers }), env)).status, 400, path);
  }
});

test('an authorized empty mailbox remains selectable without exposing another mailbox', async () => {
  const { env } = setupMultiple([row(1)]);
  const auth = await cookie(env);
  const response = await worker.fetch(request('/api/messages?mailbox=9', { headers: { Cookie: auth } }), env);
  assert.equal(response.status, 200);
  const data = await response.json();
  assert.equal(data.mailboxId, 9);
  assert.deepEqual(data.messages, []);
  assert.equal(data.nextCursor, null);
});

test('expanding the policy requires a fresh session with the unchanged shared password', async () => {
  const { env, database } = setup([row(1)]);
  const previous = await cookie(env);
  database.exec("INSERT INTO account VALUES(9,3,'dalian@example.org',0,0)");
  env.SHARE_POLICY = JSON.stringify({ mailboxes: [policy, secondPolicy] });
  assert.equal((await worker.fetch(request('/api/messages', { headers: { Cookie: previous } }), env)).status, 401);
  const fresh = await cookie(env);
  assert.equal((await worker.fetch(request('/api/messages?mailbox=9', { headers: { Cookie: fresh } }), env)).status, 200);
});

test('mailbox ownership remains enforced for every shared selection', async () => {
  const { env, database } = setupMultiple([row(2, { account_id: 9, to_email: 'dalian@example.org' })]);
  const auth = await cookie(env);
  database.exec('UPDATE account SET user_id=99 WHERE account_id=9');
  const headers = { Cookie: auth };
  const result = await (await worker.fetch(request('/api/messages?mailbox=9', { headers }), env)).json();
  assert.deepEqual(result.messages, []);
  assert.equal((await worker.fetch(request('/api/messages/2?mailbox=9', { headers }), env)).status, 404);
});

test('public sharing requires no password or cookie and preserves every mailbox and message restriction', async () => {
  const { env, database } = setupMultiple([
    row(1),
    row(2, { send_email: 'other@example.net', subject: 'PRIVATE SUBJECT' }),
    row(3, { account_id: 8, to_email: 'private@example.org', subject: 'PRIVATE MAILBOX' }),
    row(4, { account_id: 9, to_email: 'dalian@example.org' })
  ]);
  env.SHARE_ACCESS_MODE = 'public';
  delete env.SHARE_PASSWORD;
  delete env.SHARE_SESSION_KEY;
  const page = await worker.fetch(request('/'), env);
  assert.equal(page.status, 200);
  const html = await page.text();
  assert.match(html, /data-access="public"/);
  assert.doesNotMatch(html, /__SHARE_ACCESS__/);
  assert.equal(page.headers.get('Set-Cookie'), null);
  const list = await worker.fetch(request('/api/messages'), env);
  assert.equal(list.status, 200);
  assert.deepEqual((await list.json()).messages.map(m => m.id), [1]);
  assert.equal((await worker.fetch(request('/api/messages/1'), env)).status, 200);
  assert.equal((await worker.fetch(request('/api/messages/4?mailbox=9'), env)).status, 200);
  for (const path of ['/api/messages/2', '/api/messages/3?mailbox=8', '/api/messages?mailbox=8', '/api/messages/4?mailbox=7']) {
    assert.equal((await worker.fetch(request(path), env)).status, 404, path);
  }
  assert.equal((await worker.fetch(request('/api/messages?ownerId=99'), env)).status, 400);
  assert.equal((await worker.fetch(request('/api/messages/1', { method: 'DELETE' }), env)).status, 405);
  assert.equal((await worker.fetch(request('/api/public/emailList'), env)).status, 404);
  database.exec('UPDATE account SET user_id=99 WHERE account_id=9');
  assert.equal((await worker.fetch(request('/api/messages/4?mailbox=9'), env)).status, 404);
  assert.equal((await worker.fetch(request('/api/messages'), { ...env, SHARE_ENABLED: 'false' })).status, 503);
});

test('public mode supports stale login-page tabs without issuing an authentication cookie', async () => {
  const { env } = setup();
  env.SHARE_ACCESS_MODE = 'public';
  delete env.SHARE_PASSWORD;
  delete env.SHARE_SESSION_KEY;
  const response = await worker.fetch(request('/api/session', { method: 'POST', headers: { Origin: origin } }), env);
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { ok: true, access: 'public' });
  assert.equal(response.headers.get('Set-Cookie'), null);
  assert.equal((await worker.fetch(request('/api/session', { method: 'POST', headers: { Origin: 'https://evil.test' } }), env)).status, 403);
});

test('password mode remains the default and unknown access modes fail closed', async () => {
  const { env, statements } = setup([row(1)]);
  assert.equal((await worker.fetch(request('/api/messages'), env)).status, 401);
  env.SHARE_ACCESS_MODE = 'unexpected';
  assert.equal((await worker.fetch(request('/api/messages'), env)).status, 503);
  assert.equal(statements.length, 0);
  env.SHARE_ACCESS_MODE = 'public';
  assert.equal((await worker.fetch(request('/api/messages'), env)).status, 200);
  env.SHARE_ACCESS_MODE = 'password';
  assert.equal((await worker.fetch(request('/api/messages'), env)).status, 401);
  const auth = await cookie(env);
  assert.equal((await worker.fetch(request('/api/messages', { headers: { Cookie: auth } }), env)).status, 200);
});

test('a separate public share exposes only its requested mailbox and can enforce Chinese-only UI', async () => {
  const { env, database } = setupMultiple([
    row(1),
    row(2, { account_id: 9, to_email: 'MarcellaTurner@example.org' }),
    row(3, { account_id: 9, to_email: 'MarcellaTurner@example.org', send_email: 'other@example.net' })
  ]);
  database.exec("UPDATE account SET email='MarcellaTurner@example.org' WHERE account_id=9");
  env.SHARE_ACCESS_MODE = 'public';
  env.SHARE_LANGUAGE = 'zh-CN';
  env.SHARE_POLICY = JSON.stringify({ accountId: 9, ownerId: 3, mailbox: 'MarcellaTurner@example.org' });
  const page = await worker.fetch(request('/'), env);
  assert.equal(page.status, 200);
  const html = await page.text();
  assert.match(html, /data-language="zh-CN"/);
  assert.doesNotMatch(html, /__SHARE_LANGUAGE__/);
  const list = await (await worker.fetch(request('/api/messages'), env)).json();
  assert.deepEqual(list.mailboxes, [{ id: 9, email: 'marcellaturner@example.org' }]);
  assert.deepEqual(list.messages.map(m => m.id), [2]);
  assert.equal((await worker.fetch(request('/api/messages/2'), env)).status, 200);
  for (const path of ['/api/messages?mailbox=7', '/api/messages/1?mailbox=7', '/api/messages/3']) {
    assert.equal((await worker.fetch(request(path), env)).status, 404, path);
  }
  assert.equal((await worker.fetch(request('/'), { ...env, SHARE_LANGUAGE: 'unexpected' })).status, 503);
});
