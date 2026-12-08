import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { nativeFixture,origin } from './fixtures/native-sharing.mjs';
import { installMailboxShare } from '../admin-privacy/share-client.mjs';
import { mailPrivacyPolicy } from '../admin-privacy/policy.mjs';

test('native grants preserve ownership and expose the whole chosen mailbox, including future mail',async()=>{
  const f=nativeFixture();const grant=await f.grant();assert.equal(grant.status,201);
  assert.equal(f.database.prepare('SELECT user_id FROM account WHERE account_id=10').get().user_id,1);
  assert.equal(f.database.prepare('SELECT user_id FROM email WHERE email_id=1').get().user_id,1);
  const session=await(await f.call('session')).json();assert.deepEqual(session.data.mailboxes,[{id:10,email:'MarcellaTurner@example.org'}]);assert.equal(session.data.admin,false);
  let list=await(await f.call('messages?mailbox=10')).json();assert.deepEqual(list.data.messages.map(m=>m.id),[2,1]);assert.ok(list.data.messages.some(m=>m.subject==='All-programme mail'));
  f.database.exec("INSERT INTO email(email_id,account_id,user_id,send_email,subject,to_email) VALUES(5,10,1,'new@other.example','Future message','marcellaturner@example.org')");
  list=await(await f.call('messages?mailbox=10')).json();assert.deepEqual(list.data.messages.map(m=>m.id),[5,2,1]);
  assert.equal(f.database.prepare('SELECT SUM(unread) AS n FROM email').get().n,0);
});

test('the existing application verifies tokens and current viewer state is checked in D1',async()=>{
  const f=nativeFixture();await f.grant();
  for(const who of ['', 'null','expired'])assert.equal((await f.call('session',who)).status,401);
  assert.ok(f.calls.every(path=>path==='/api/my/loginUserInfo'));
  f.database.exec('UPDATE user SET status=1 WHERE user_id=3');assert.equal((await f.call('messages?mailbox=10')).status,401);
  f.database.exec('UPDATE user SET status=0,is_del=1 WHERE user_id=3');assert.equal((await f.call('session')).status,401);
  f.database.exec('UPDATE user SET is_del=0 WHERE user_id=3');f.identities.viewer.email='somebody@example.org';assert.equal((await f.call('session')).status,401);
});

test('viewers cannot manage grants, impersonate owners, enumerate private mail or write messages',async()=>{
  const f=nativeFixture();await f.grant();
  for(const [path,method] of [['grants','GET'],['grants','POST']])assert.equal((await f.call(path,'viewer',{method, ...(method==='POST'?{body:'{}'}:{})})).status,403);
  const record=f.database.prepare('SELECT grant_id FROM mailbox_view_grant').get();assert.equal((await f.call('grants/'+record.grant_id,'viewer',{method:'DELETE'})).status,403);
  for(const path of ['messages?mailbox=11','messages/3?mailbox=10','messages/3?mailbox=11','messages?mailbox=12'])assert.equal((await f.call(path)).status,404,path);
  assert.deepEqual((await(await f.call('session','other')).json()).data.mailboxes,[]);
  assert.equal((await f.call('messages?mailbox=10','other')).status,404);
  for(const method of ['POST','PUT','PATCH','DELETE'])assert.equal((await f.call('messages/1?mailbox=10','viewer',{method})).status,405);
  assert.equal((await f.call('messages?mailbox=10&ownerId=1')).status,400);
  assert.equal((await f.call('messages?mailbox=10&mailbox=11')).status,400);
  assert.equal((await f.call('messages?mailbox=10%20OR%201=1')).status,400);
  assert.equal((await f.call('messages?mailbox=10&before=-1')).status,400);
});

test('grant management requires the original superadministrator, exact origin, JSON and fixed fields',async()=>{
  const f=nativeFixture();
  for(const headers of [{Origin:'https://evil.test'},{Origin:''}])assert.equal((await f.call('grants','admin',{method:'POST',body:'{}',headers})).status,403);
  assert.equal((await f.call('grants','admin',{method:'POST',body:'{}',headers:{'Content-Type':'text/plain'}})).status,415);
  assert.equal((await f.call('grants','admin',{method:'POST',body:JSON.stringify({mailbox:'MarcellaTurner@example.org',viewer:'viewer@example.org',ownerId:3})})).status,400);
  assert.equal((await f.call('grants','admin',{method:'POST',body:'x'.repeat(5000)})).status,400);
  assert.equal((await f.grant('absent@example.org')).status,404);assert.equal((await f.grant('viewer@example.org','absent@example.org')).status,404);
  f.identities.admin.permKeys=[];assert.equal((await f.grant()).status,403);
  assert.equal(f.database.prepare('SELECT COUNT(*) AS n FROM mailbox_view_grant').get().n,0);
});

test('list responses never contain bodies; detail sanitizes a display copy without marking read',async()=>{
  const f=nativeFixture();await f.grant();const before=f.database.prepare('SELECT content,text,unread FROM email WHERE email_id=1').get();
  const list=await f.call('messages?mailbox=10');const text=await list.text();assert.doesNotMatch(text,/Original body|Original text|tracker.invalid/);assert.equal(f.sanitized.length,0);
  const detail=await f.call('messages/1?mailbox=10');assert.equal(detail.status,200);const message=(await detail.json()).data.message;assert.equal(message.html,'<p>Sanitized display</p>');assert.equal(message.text,'Original text');assert.equal(message.attachments.length,1);assert.equal(f.sanitized.length,1);
  assert.deepEqual(f.database.prepare('SELECT content,text,unread FROM email WHERE email_id=1').get(),before);
  assert.match(detail.headers.get('Cache-Control'),/no-store/);assert.equal(detail.headers.get('Set-Cookie'),null);
});

test('revocation, disabled mailboxes, renaming, ownership transfer and disabled owners immediately stop access',async()=>{
  for(const change of ["UPDATE mailbox_view_grant SET active=0","UPDATE account SET status=1 WHERE account_id=10","UPDATE account SET is_del=1 WHERE account_id=10","UPDATE account SET email='renamed@example.org' WHERE account_id=10","UPDATE account SET user_id=4 WHERE account_id=10","UPDATE user SET status=1 WHERE user_id=1"]){
    const f=nativeFixture();await f.grant();f.database.exec(change);
    assert.deepEqual((await(await f.call('session')).json()).data.mailboxes,[],change);
    assert.equal((await f.call('messages?mailbox=10')).status,404,change);
    assert.equal((await f.call('messages/1?mailbox=10')).status,404,change);
    assert.equal((await f.call('attachments/1?mailbox=10&message=1')).status,404,change);
  }
});

test('administrators can revoke and regrant without duplicating or moving accounts',async()=>{
  const f=nativeFixture();const first=await f.grant();const second=await f.grant();assert.equal(second.data.grant.id,first.data.grant.id);
  assert.equal(f.database.prepare('SELECT COUNT(*) AS n FROM mailbox_view_grant').get().n,1);
  assert.equal((await f.call('grants/'+first.data.grant.id,'admin',{method:'DELETE',headers:{Origin:'https://evil.test'}})).status,403);
  assert.equal((await f.call('grants/'+first.data.grant.id,'admin',{method:'DELETE'})).status,200);
  assert.equal((await f.call('messages?mailbox=10')).status,404);assert.equal((await f.grant()).status,201);assert.equal((await f.call('messages?mailbox=10')).status,200);
  const list=await(await f.call('grants','admin')).json();assert.equal(list.data.grants.length,1);assert.equal(list.data.grants[0].viewer,'viewer@example.org');
});

test('attachments require the exact granted message and account and are forced to download',async()=>{
  const f=nativeFixture();await f.grant();const response=await f.call('attachments/1?mailbox=10&message=1');assert.equal(response.status,200);assert.equal(await response.text(),'fixture file');assert.match(response.headers.get('Content-Disposition'),/^attachment;/);assert.equal(response.headers.get('Content-Type'),'application/octet-stream');assert.match(response.headers.get('Content-Security-Policy'),/sandbox/);
  for(const path of ['attachments/2?mailbox=10&message=1','attachments/1?mailbox=10&message=2','attachments/2?mailbox=11&message=3'])assert.equal((await f.call(path)).status,404,path);
  f.database.exec("UPDATE attachments SET key='attachments/../private.txt' WHERE att_id=1");assert.equal((await f.call('attachments/1?mailbox=10&message=1')).status,503);
  assert.equal(f.calls.filter(p=>p.startsWith('/api/oss/')).length,1);
});

test('deleting an account or a viewer cascades its grants and does not break normal deletion',async()=>{
  const f=nativeFixture();await f.grant();f.database.exec('DELETE FROM account WHERE account_id=10');assert.equal(f.database.prepare('SELECT COUNT(*) AS n FROM mailbox_view_grant').get().n,0);
  const g=nativeFixture();await g.grant();g.database.exec('DELETE FROM user WHERE user_id=3');assert.equal(g.database.prepare('SELECT COUNT(*) AS n FROM mailbox_view_grant').get().n,0);
});

test('pagination retains every allowed message without exposing another mailbox',async()=>{
  const f=nativeFixture();await f.grant();for(let i=5;i<75;i++)f.database.prepare('INSERT INTO email(email_id,account_id,user_id,subject) VALUES(?,10,1,?)').run(i,'Fixture '+i);
  const ids=[];let before=null;do{const response=await f.call('messages?mailbox=10'+(before?'&before='+before:''));const data=(await response.json()).data;ids.push(...data.messages.map(m=>m.id));before=data.nextCursor;}while(before);
  assert.equal(ids.length,72);assert.equal(new Set(ids).size,72);assert.ok(!ids.includes(3)&&!ids.includes(4));
});

test('client boot parses and keeps HTML in a script-free opaque sandbox',()=>{
  const script='('+installMailboxShare.toString()+')('+mailPrivacyPolicy.toString()+');';assert.doesNotThrow(()=>new vm.Script(script));assert.match(script,/allow-popups allow-popups-to-escape-sandbox/);assert.doesNotMatch(script,/allow-same-origin|allow-scripts/);
});
