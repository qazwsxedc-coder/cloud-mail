import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import worker from '../src/worker.mjs';

const origin='https://share.example.test';
const migration=readFileSync(new URL('../migrations/0001_shared_mailbox_creation.sql',import.meta.url),'utf8');
function setup({limit=100,enabled=true}={}) {
  const database=new DatabaseSync(':memory:');
  database.exec(`PRAGMA foreign_keys=ON;
    CREATE TABLE user(user_id INTEGER PRIMARY KEY,status INTEGER NOT NULL DEFAULT 0,is_del INTEGER NOT NULL DEFAULT 0);
    INSERT INTO user VALUES(3,0,0),(4,0,0);
    CREATE TABLE account(account_id INTEGER PRIMARY KEY AUTOINCREMENT,email TEXT NOT NULL,user_id INTEGER NOT NULL,name TEXT NOT NULL DEFAULT '',status INTEGER NOT NULL DEFAULT 0,is_del INTEGER NOT NULL DEFAULT 0,all_receive INTEGER NOT NULL DEFAULT 0);
    INSERT INTO account(account_id,email,user_id) VALUES(7,'info@example.org',3),(8,'private@example.org',3),(9,'dalian@example.org',3),(10,'other-owner@example.org',4);
    CREATE TABLE email(email_id INTEGER PRIMARY KEY,account_id INTEGER NOT NULL,user_id INTEGER NOT NULL,send_email TEXT NOT NULL DEFAULT '',name TEXT NOT NULL DEFAULT '',subject TEXT NOT NULL DEFAULT '',type INTEGER NOT NULL DEFAULT 0,to_email TEXT NOT NULL DEFAULT '',recipient TEXT NOT NULL DEFAULT '[]',cc TEXT NOT NULL DEFAULT '[]',bcc TEXT NOT NULL DEFAULT '[]',is_del INTEGER NOT NULL DEFAULT 0,content TEXT NOT NULL DEFAULT '',text TEXT NOT NULL DEFAULT '',create_time TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);`);
  database.exec(migration);
  const run=statement=>{
    if(/^\s*SELECT\b/i.test(statement.sql))return{results:database.prepare(statement.sql).all(...statement.args),meta:{changes:0}};
    const result=database.prepare(statement.sql).run(...statement.args);
    return{results:[],meta:{changes:Number(result.changes),last_row_id:Number(result.lastInsertRowid)}};
  };
  const env={SHARE_ENABLED:'true',SHARE_PASSWORD:'self-service-test-password',SHARE_SESSION_KEY:'self-service-session-secret-of-sufficient-length',SHARE_POLICY:JSON.stringify({mailboxes:[{accountId:7,ownerId:3,mailbox:'info@example.org'},{accountId:9,ownerId:3,mailbox:'dalian@example.org'}]}),SHARE_CREATION_POLICY:JSON.stringify({enabled,shareId:'test-share-namespace-001',domain:'example.org',ownerId:3,maxCreated:limit}),MAIL_DB:{
    prepare(sql){return{bind(...args){return{sql,args,async all(){return run({sql,args});},async first(){return database.prepare(sql).get(...args)||null;}};}};},
    async batch(statements){database.exec('BEGIN IMMEDIATE');try{const results=statements.map(run);database.exec('COMMIT');return results;}catch(error){database.exec('ROLLBACK');throw error;}}
  }};
  return{env,database};
}

async function login(env){
  const response=await worker.fetch(new Request(origin+'/api/session',{method:'POST',headers:{Origin:origin,'Content-Type':'application/json'},body:JSON.stringify({password:env.SHARE_PASSWORD})}),env);
  assert.equal(response.status,200);
  return response.headers.get('Set-Cookie').split(';')[0];
}
const create=(env,cookie,data,extra={})=>worker.fetch(new Request(origin+'/api/mailboxes',{method:'POST',headers:{Cookie:cookie,Origin:origin,'Content-Type':'application/json',...(extra.headers||{})},body:JSON.stringify(data)}),env);
const get=(env,cookie,path)=>worker.fetch(new Request(origin+path,{headers:{Cookie:cookie}}),env);

test('authenticated creation makes a fresh administrator-owned mailbox and shares it immediately',async()=>{
  const{env,database}=setup();const cookie=await login(env);
  const response=await create(env,cookie,{prefix:'  New.Person  '});
  assert.equal(response.status,201);
  const result=await response.json();assert.equal(result.mailbox.email,'new.person@example.org');assert.equal(result.creation.remaining,99);
  const account=database.prepare('SELECT * FROM account WHERE account_id=?').get(result.mailbox.id);
  assert.equal(account.user_id,3);assert.equal(account.name,'new.person');assert.equal(account.all_receive,0);
  const list=await(await get(env,cookie,'/api/messages?mailbox='+result.mailbox.id)).json();
  assert.equal(list.mailbox,'new.person@example.org');assert.deepEqual(list.messages,[]);assert.equal(list.mailboxes.length,3);
  assert.equal(database.prepare('SELECT COUNT(*) AS n FROM user').get().n,2);
});

test('existing, private, deleted, and other-owner addresses cannot be pulled into sharing',async()=>{
  const{env,database}=setup();const cookie=await login(env);
  database.exec("INSERT INTO account(email,user_id,is_del) VALUES('deleted@example.org',3,1)");
  for(const prefix of ['info','dalian','private','other-owner','deleted','PRIVATE']){
    const response=await create(env,cookie,{prefix});assert.equal(response.status,409,prefix);
  }
  assert.equal(database.prepare('SELECT COUNT(*) AS n FROM shared_mailbox_created').get().n,0);
  assert.equal(database.prepare('SELECT COUNT(*) AS n FROM account').get().n,5);
  assert.equal((await get(env,cookie,'/api/messages?mailbox=8')).status,404);
});

test('old catch-all mail and sent/cc/bcc history reserve their original addresses',async()=>{
  const{env,database}=setup();const cookie=await login(env);
  const insert=database.prepare('INSERT INTO email(email_id,account_id,user_id,to_email,send_email,recipient,cc,bcc,is_del) VALUES(?,7,3,?,?,?,?,?,?)');
  insert.run(1,'OldCatchall@example.org','sender@elsewhere.test','[]','[]','[]',1);
  insert.run(2,'','oldsent@example.org','[]','[]','[]',0);
  insert.run(3,'info@example.org','sender@elsewhere.test','[{"address":"oldrecipient@example.org"}]','[]','[]',0);
  insert.run(4,'info@example.org','sender@elsewhere.test','[]','["oldcc@example.org"]','[]',0);
  insert.run(5,'info@example.org','sender@elsewhere.test','[]','[]','[{"address":"oldbcc@example.org"}]',0);
  insert.run(6,'info@example.org','sender@elsewhere.test','invalid-json<oldlegacy@example.org>','[]','[]',0);
  for(const prefix of ['oldcatchall','oldsent','oldrecipient','oldcc','oldbcc','oldlegacy'])assert.equal((await create(env,cookie,{prefix})).status,409,prefix);
  assert.equal(database.prepare('SELECT COUNT(*) AS n FROM shared_mailbox_created').get().n,0);
});

test('a recipient substring is not confused with a different historical address',async()=>{
  const{env,database}=setup();const cookie=await login(env);
  database.exec("INSERT INTO email(email_id,account_id,user_id,recipient) VALUES(1,7,3,'[{\"address\":\"cold@example.org\"}]')");
  assert.equal((await create(env,cookie,{prefix:'old'})).status,201);
});

test('address validation and fixed owner/domain reject tampering before a write',async()=>{
  const{env,database}=setup();const cookie=await login(env);
  for(const data of [{prefix:''},{prefix:'a..b'},{prefix:'a@evil.test'},{prefix:'-start'},{prefix:'end-'},{prefix:'x'.repeat(65)},{prefix:'safe',ownerId:4},{prefix:'safe',domain:'evil.test'},{prefix:'safe',accountId:8},{prefix:'safe',shareId:'other'},{prefix:42}])assert.equal((await create(env,cookie,data)).status,400,JSON.stringify(data));
  assert.equal(database.prepare('SELECT COUNT(*) AS n FROM account').get().n,4);
});

test('new mailbox creation requires authentication, same origin, and JSON',async()=>{
  const{env,database}=setup();const cookie=await login(env);
  assert.equal((await create(env,'',{prefix:'nobody'})).status,401);
  assert.equal((await create(env,cookie,{prefix:'cross-origin'},{headers:{Origin:'https://evil.test'}})).status,403);
  assert.equal((await create(env,cookie,{prefix:'form'},{headers:{'Content-Type':'application/x-www-form-urlencoded'}})).status,415);
  assert.equal((await worker.fetch(new Request(origin+'/api/mailboxes',{method:'DELETE',headers:{Cookie:cookie}}),env)).status,405);
  assert.equal(database.prepare('SELECT COUNT(*) AS n FROM shared_mailbox_created').get().n,0);
});

test('concurrent duplicate submissions create exactly one mailbox and never reuse a previous row ID',async()=>{
  const{env,database}=setup();const cookie=await login(env);
  const responses=await Promise.all(Array.from({length:6},()=>create(env,cookie,{prefix:'one-only'})));
  assert.equal(responses.filter(r=>r.status===201).length,1);assert.equal(responses.filter(r=>r.status===409).length,5);
  assert.equal(database.prepare('SELECT COUNT(*) AS n FROM account').get().n,5);
  assert.equal(database.prepare('SELECT COUNT(*) AS n FROM shared_mailbox_created').get().n,1);
  assert.equal((await create(env,cookie,{prefix:'private'})).status,409);
  assert.equal(database.prepare('SELECT COUNT(*) AS n FROM shared_mailbox_created WHERE account_id=8').get().n,0);
});

test('the limit is atomic across different prefixes',async()=>{
  const{env,database}=setup({limit:2});const cookie=await login(env);
  const responses=await Promise.all(['one','two','three','four'].map(prefix=>create(env,cookie,{prefix})));
  assert.equal(responses.filter(r=>r.status===201).length,2);assert.equal(responses.filter(r=>r.status===409).length,2);
  assert.equal(database.prepare('SELECT COUNT(*) AS n FROM account').get().n,6);
  const list=await(await get(env,cookie,'/api/messages')).json();assert.equal(list.creation.remaining,0);
});

test('a failed share registration rolls back the new account',async()=>{
  const{env,database}=setup();const cookie=await login(env);
  database.exec("CREATE TRIGGER fail_share BEFORE INSERT ON shared_mailbox_created BEGIN SELECT RAISE(ABORT,'test rollback'); END");
  assert.equal((await create(env,cookie,{prefix:'must-rollback'})).status,503);
  assert.equal(database.prepare("SELECT COUNT(*) AS n FROM account WHERE email='must-rollback@example.org'").get().n,0);
});

test('created mailboxes retain the Claude-only filter and permit no message writes',async()=>{
  const{env,database}=setup();const cookie=await login(env);
  const created=await(await create(env,cookie,{prefix:'visitor'})).json();const id=created.mailbox.id;
  database.prepare('INSERT INTO email(email_id,account_id,user_id,send_email,name,subject,to_email,content) VALUES(1,?,3,?,?,?,?,?)').run(id,'a@mail.anthropic.com','Anthropic','Claude login','visitor@example.org','<p>Claude mail</p>');
  database.prepare('INSERT INTO email(email_id,account_id,user_id,send_email,name,subject,to_email,content) VALUES(2,?,3,?,?,?,?,?)').run(id,'noreply@tm.openai.com','OpenAI','Other login','visitor@example.org','<p>Private other programme</p>');
  const list=await(await get(env,cookie,'/api/messages?mailbox='+id)).json();assert.deepEqual(list.messages.map(m=>m.id),[1]);
  assert.equal((await get(env,cookie,'/api/messages/1?mailbox='+id)).status,200);
  assert.equal((await get(env,cookie,'/api/messages/2?mailbox='+id)).status,404);
  assert.equal((await worker.fetch(new Request(origin+'/api/messages/1?mailbox='+id,{method:'DELETE',headers:{Cookie:cookie}}),env)).status,405);
});

test('revoked and transferred created mailboxes immediately become inaccessible',async()=>{
  const{env,database}=setup();const cookie=await login(env);
  const one=await(await create(env,cookie,{prefix:'revoked'})).json();
  database.prepare('UPDATE shared_mailbox_created SET active=0 WHERE account_id=?').run(one.mailbox.id);
  assert.equal((await get(env,cookie,'/api/messages?mailbox='+one.mailbox.id)).status,404);
  const two=await(await create(env,cookie,{prefix:'transferred'})).json();
  database.prepare('UPDATE account SET user_id=4 WHERE account_id=?').run(two.mailbox.id);
  assert.equal((await get(env,cookie,'/api/messages?mailbox='+two.mailbox.id)).status,404);
});

test('disabling creation preserves already-created mailbox access after re-login',async()=>{
  const{env}=setup();const cookie=await login(env);
  const created=await(await create(env,cookie,{prefix:'kept'})).json();
  env.SHARE_CREATION_POLICY=JSON.stringify({...JSON.parse(env.SHARE_CREATION_POLICY),enabled:false});
  assert.equal((await get(env,cookie,'/api/messages')).status,401);
  const fresh=await login(env);
  assert.equal((await get(env,fresh,'/api/messages?mailbox='+created.mailbox.id)).status,200);
  assert.equal((await create(env,fresh,{prefix:'disabled'})).status,403);
});

test('normal administrator account deletion cascades only its share registration',async()=>{
  const{env,database}=setup();const cookie=await login(env);
  const created=await(await create(env,cookie,{prefix:'temporary'})).json();
  database.prepare('DELETE FROM account WHERE account_id=?').run(created.mailbox.id);
  assert.equal(database.prepare('SELECT COUNT(*) AS n FROM shared_mailbox_created').get().n,0);
  assert.equal(database.prepare('SELECT COUNT(*) AS n FROM account').get().n,4);
});

test('public visitors can create a fresh mailbox without a cookie while same-origin and private-address guards remain',async()=>{
  const{env,database}=setup();
  env.SHARE_ACCESS_MODE='public';delete env.SHARE_PASSWORD;delete env.SHARE_SESSION_KEY;
  assert.equal((await create(env,'',{prefix:'bad-origin'},{headers:{Origin:'https://evil.test'}})).status,403);
  assert.equal((await create(env,'',{prefix:'missing-origin'},{headers:{Origin:''}})).status,403);
  assert.equal((await create(env,'',{prefix:'private'})).status,409);
  assert.equal((await create(env,'',{prefix:'safe',ownerId:4})).status,400);
  assert.equal((await create(env,'',{prefix:'not-json'},{headers:{'Content-Type':'text/plain'}})).status,415);
  assert.equal(database.prepare('SELECT COUNT(*) AS n FROM shared_mailbox_created').get().n,0);
  const response=await create(env,'',{prefix:'public-visitor'});
  assert.equal(response.status,201);assert.equal(response.headers.get('Set-Cookie'),null);
  const created=await response.json();
  assert.equal(created.mailbox.email,'public-visitor@example.org');
  assert.equal(database.prepare('SELECT user_id FROM account WHERE account_id=?').get(created.mailbox.id).user_id,3);
  const list=await get(env,'','/api/messages?mailbox='+created.mailbox.id);
  assert.equal(list.status,200);assert.deepEqual((await list.json()).messages,[]);
  assert.equal((await get(env,'','/api/messages?mailbox=8')).status,404);
});
