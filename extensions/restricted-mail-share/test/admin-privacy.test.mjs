import test from 'node:test';
import assert from 'node:assert/strict';
import { mailPrivacyPolicy, rewriteModulePaths, rewriteImportMaps } from '../admin-privacy/policy.mjs';
import { contentSecurityPolicy, inlineScriptHashes } from '../admin-privacy/worker.mjs';
import worker from '../admin-privacy/worker.mjs';
import { createHash } from 'node:crypto';
const p = mailPrivacyPolicy();

test('active tags and trackers are removed before a browser parses received mail', () => {
  for (const tag of ['script','iframe','object','embed','meta','base','link','style','form','svg','math','template','noscript']) assert.equal(p.sanitizeTag(tag, []).action, 'remove', tag);
  assert.deepEqual(p.sanitizeTag('img', [['src','https://tracker.test/pixel'],['alt','Logo']]), {action:'replace',text:'[图片已阻止：Logo]'});
  assert.equal(p.sanitizeTag('remote-custom-element', []).action, 'unwrap');
});

test('events, network attributes, and unsafe CSS cannot survive', () => {
  const result=p.sanitizeTag('div',[['onclick','fetch("https://tracker.test")'],['srcdoc','<script>bad</script>'],['background','https://tracker.test/bg'],['style','font-size:14px;background-image:url(https://tracker.test);color:#123;behavior:url(bad);width:expression(alert(1));padding:4px']]);
  assert.deepEqual(result.attributes,{style:'font-size:14px;color:#123;padding:4px'});
  assert.equal(p.cleanStyle('background-color:u\\72l(https://tracker.test);font-family:var(--remote);color:red'),'color:red');
  assert.equal(p.cleanStyle('background:url(https://tracker.test);border-image:url(x);font-size:12px'),'font-size:12px');
});

test('only deliberate safe links remain and they never send a referrer', () => {
  for(const href of ['javascript:alert(1)','java\nscript:alert(1)','data:text/html,bad','vbscript:bad','//tracker.test/pixel']) assert.equal(p.safeHref(href),'',href);
  const a=p.sanitizeTag('a',[['href','https://claude.ai'],['ping','https://tracker.test'],['onclick','bad()']]);
  assert.deepEqual(a.attributes,{href:'https://claude.ai',target:'_blank',rel:'noopener noreferrer',referrerpolicy:'no-referrer'});
});

test('versioned imports bypass stale renderer caches without rewriting remote resources', () => {
  const source='import x from "./renderer.js";import("./detail.js");const a=["assets/list.js","/assets/a.js?q=1","https://challenges.cloudflare.com/api.js"];';
  const changed=rewriteModulePaths(source,'test-v1');
  assert.match(changed,/\.\/renderer\.js\?mailprivacy=test-v1/);
  assert.match(changed,/a\.js\?q=1&mailprivacy=test-v1/);
  assert.match(changed,/"https:\/\/challenges\.cloudflare\.com\/api\.js"/);
  assert.equal(rewriteModulePaths(changed,'test-v1'),changed);
});

test('document policy permits the application and captcha but blocks sender resource origins', () => {
  const csp=contentSecurityPolicy(["'sha256-testhash'"]);
  assert.match(csp,/script-src 'self' 'sha256-testhash' https:\/\/challenges\.cloudflare\.com;/);
  assert.doesNotMatch(csp,/nonce-/);
  assert.doesNotMatch(csp,/script-src[^;]*unsafe-inline/);
  assert.match(csp,/img-src 'self' data: blob:;/);
  assert.match(csp,/connect-src 'self' https:\/\/challenges\.cloudflare\.com;/);
  assert.match(csp,/object-src 'none'/);
});

test('only exact inline application script content gets a CSP hash', async () => {
  const text='console.log("application");';
  const html='<script>'+text+'</script><script src="https://tracker.test/a.js">ignored</script><script> </script>';
  const expected="'sha256-"+createHash('sha256').update(text).digest('base64')+"'";
  assert.deepEqual(await inlineScriptHashes(html),[expected]);
});

test('existing application hotfix import maps still match the versioned module graph', () => {
  const original='<script type="importmap">{"imports":{"/assets/layout.js":"/assets/reply-fixed.js"}}</script><script>console.log("keep-inline")</script>';
  const changed=rewriteImportMaps(original,'privacy-test');
  const json=JSON.parse(changed.match(/importmap">([^<]+)/)[1]);
  assert.equal(json.imports['/assets/layout.js?mailprivacy=privacy-test'],'/assets/reply-fixed.js?mailprivacy=privacy-test');
  assert.match(changed,/<script>console.log\("keep-inline"\)<\/script>/);
});

test('tabs from older releases keep one consistent Vue/Pinia module graph', async () => {
  const source='import x from "./runtime.js";';
  const env={ORIGINAL_HOST:'mail.test',ORIGINAL_MAIL:{async fetch(){return new Response(source,{headers:{'Content-Type':'application/javascript'}});}}};
  const old=await worker.fetch(new Request('https://mail.test/assets/main.js?mailprivacy=older-release'),env);
  assert.equal(await old.text(),'import x from "./runtime.js?mailprivacy=older-release";');
  const legacy=await worker.fetch(new Request('https://mail.test/assets/main.js'),env);
  assert.equal(await legacy.text(),source);
});
