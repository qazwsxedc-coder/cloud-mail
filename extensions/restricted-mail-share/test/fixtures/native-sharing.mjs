import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import { handleMailboxShare } from '../../admin-privacy/mailbox-share.mjs';

export const origin = 'https://mail.example.test';
export function nativeFixture() {
  const database = new DatabaseSync(':memory:');
  database.exec(`PRAGMA foreign_keys=ON;
    CREATE TABLE user(user_id INTEGER PRIMARY KEY,email TEXT,type INTEGER DEFAULT 1,status INTEGER DEFAULT 0,is_del INTEGER DEFAULT 0);
    INSERT INTO user(user_id,email,type) VALUES(1,'admin@example.org',1),(3,'viewer@example.org',1),(4,'other@example.org',1);
    CREATE TABLE account(account_id INTEGER PRIMARY KEY,email TEXT,user_id INTEGER,status INTEGER DEFAULT 0,is_del INTEGER DEFAULT 0);
    INSERT INTO account(account_id,email,user_id) VALUES(10,'MarcellaTurner@example.org',1),(11,'private@example.org',1),(12,'viewer@example.org',3);
    CREATE TABLE email(email_id INTEGER PRIMARY KEY,account_id INTEGER,user_id INTEGER,send_email TEXT DEFAULT '',name TEXT DEFAULT '',subject TEXT DEFAULT '',type INTEGER DEFAULT 0,status INTEGER DEFAULT 0,to_email TEXT DEFAULT '',recipient TEXT DEFAULT '[]',cc TEXT DEFAULT '[]',bcc TEXT DEFAULT '[]',content TEXT DEFAULT '',text TEXT DEFAULT '',unread INTEGER DEFAULT 0,is_del INTEGER DEFAULT 0,create_time TEXT DEFAULT CURRENT_TIMESTAMP);
    INSERT INTO email(email_id,account_id,user_id,send_email,subject,to_email,content,text) VALUES
      (1,10,1,'someone@unrelated.example','All-programme mail','marcellaturner@example.org','<p>Original body</p><img src="https://tracker.invalid/pixel">','Original text'),
      (2,10,1,'hello@anthropic.com','Claude mail','marcellaturner@example.org','<p>Claude body</p>','Claude text'),
      (3,11,1,'private@example.net','PRIVATE mailbox','private@example.org','<p>Private body</p>','Private text'),
      (4,12,3,'own@example.net','Own mailbox','viewer@example.org','<p>Own body</p>','Own text');
    CREATE TABLE attachments(att_id INTEGER PRIMARY KEY,email_id INTEGER,account_id INTEGER,user_id INTEGER,key TEXT,filename TEXT,size INTEGER DEFAULT 10,mime_type TEXT DEFAULT 'text/plain',type INTEGER DEFAULT 0,status INTEGER DEFAULT 0,content_id TEXT);
    INSERT INTO attachments(att_id,email_id,account_id,user_id,key,filename) VALUES
      (1,1,10,1,'attachments/fixture.txt','fixture.txt'),(2,3,11,1,'attachments/private.txt','private.txt');`);
  database.exec(readFileSync(new URL('../../migrations/0002_mailbox_view_grants.sql',import.meta.url),'utf8'));
  const statements = [], calls = [], sanitized = [];
  const db = { prepare(sql) {
    statements.push(sql);
    return { bind(...params) { return {
      async all() { return { results: database.prepare(sql).all(...params) }; },
      async first() { return database.prepare(sql).get(...params) || null; },
      async run() { const r=database.prepare(sql).run(...params);return{meta:{changes:Number(r.changes)}}; }
    }; } };
  } };
  const identities = {
    admin: { userId:1,email:'admin@example.org',type:0,permKeys:['*'] },
    viewer: { userId:3,email:'viewer@example.org',type:1,permKeys:['account:query'] },
    other: { userId:4,email:'other@example.org',type:1,permKeys:['account:query'] }
  };
  const upstream = { async fetch(request) {
    const url=new URL(request.url);calls.push(url.pathname);
    if(url.pathname==='/api/my/loginUserInfo'){
      const user=identities[request.headers.get('Authorization')];
      return Response.json(user?{code:200,data:user}:{code:401,message:'Expired'});
    }
    if(url.pathname==='/api/oss/attachments/fixture.txt')return new Response('fixture file');
    return new Response('Not found',{status:404});
  } };
  const env={MAIL_DB:db,MAILBOX_SHARE_ENABLED:'true'};
  const sanitize=async html=>{sanitized.push(html);return '<p>Sanitized display</p>';};
  const call=(path,who='viewer',options={})=>handleMailboxShare(new Request(origin+'/__mail_share/'+path,{...options,headers:{Authorization:who,Origin:origin,...(options.body?{'Content-Type':'application/json'}:{}),...options.headers}}),env,upstream,sanitize);
  const grant=async(viewer='viewer@example.org',mailbox='MarcellaTurner@example.org')=>{const response=await call('grants','admin',{method:'POST',body:JSON.stringify({mailbox,viewer})});return{status:response.status,...await response.json()};};
  return{database,db,env,upstream,call,grant,identities,statements,calls,sanitized};
}
