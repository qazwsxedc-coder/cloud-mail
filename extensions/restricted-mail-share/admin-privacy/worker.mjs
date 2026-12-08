import { mailPrivacyPolicy, PRIVACY_VERSION, rewriteModulePaths, rewriteImportMaps } from './policy.mjs';
import { installClientPrivacy } from './client.mjs';
import { handleMailboxShare, SHARE_PREFIX } from './mailbox-share.mjs';
import { installMailboxShare } from './share-client.mjs';

const BOOT_PATH = '/__mail_privacy/boot.js';
const BOOT = '(' + installClientPrivacy.toString() + ')(' + mailPrivacyPolicy.toString() + ');';
const policy = mailPrivacyPolicy();
const SHARE_SCRIPT = '(' + installMailboxShare.toString() + ')(' + mailPrivacyPolicy.toString() + ');';
const SHARE_SCRIPT_PATH = SHARE_PREFIX + 'client.js';
const EMAIL_RESPONSE = /^\/api\/(?:email|allEmail|star|public)\//;

function transformedHeaders(response) {
  const headers = new Headers(response.headers);
  for (const key of ['content-length','content-encoding','etag','last-modified']) headers.delete(key);
  headers.set('X-Mail-Privacy', PRIVACY_VERSION + '; remote-content-blocked');
  return headers;
}

export async function sanitizeMailHtml(html) {
  const sanitized = new HTMLRewriter().on('*', {
    element(element) {
      const entries = Array.from(element.attributes);
      const result = policy.sanitizeTag(element.tagName, entries);
      if (result.action === 'remove') { element.remove(); return; }
      if (result.action === 'replace') { element.replace(result.text); return; }
      if (result.action === 'unwrap') { element.removeAndKeepContent(); return; }
      for (const [name] of entries) element.removeAttribute(name);
      for (const [name, value] of Object.entries(result.attributes)) element.setAttribute(name, value);
    }
  }).transform(new Response(html, { headers: { 'Content-Type': 'text/html; charset=utf-8' } }));
  return sanitized.text();
}

async function sanitizeMessages(value, depth = 0) {
  if (depth > 30) throw new Error('Unsupported message nesting');
  if (!value || typeof value !== 'object') return;
  for (const [name, child] of Object.entries(value)) {
    if ((name === 'content' || name === 'html') && typeof child === 'string' && child) value[name] = await sanitizeMailHtml(child);
    else if (child && typeof child === 'object') await sanitizeMessages(child, depth + 1);
  }
}

export async function inlineScriptHashes(html) {
  const hashes = new Set();
  for (const match of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)) {
    if (/(?:^|\s)src\s*=/i.test(match[1]) || !match[2].trim()) continue;
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(match[2]));
    hashes.add("'sha256-" + btoa(String.fromCharCode(...new Uint8Array(digest))) + "'");
  }
  return [...hashes];
}

export function contentSecurityPolicy(hashes = []) {
  const scripts = ["'self'", ...hashes, 'https://challenges.cloudflare.com'].join(' ');
  return `default-src 'self'; script-src ${scripts}; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; media-src 'none'; object-src 'none'; frame-src 'self' blob: https://challenges.cloudflare.com; connect-src 'self' https://challenges.cloudflare.com; worker-src 'self' blob:; base-uri 'self'; form-action 'self'; frame-ancestors 'self'`;
}

async function protect(request, upstream, env) {
  const url = new URL(request.url);
  if (url.pathname.startsWith(SHARE_PREFIX)) {
    if (url.pathname === SHARE_SCRIPT_PATH && request.method === 'GET' && env.MAILBOX_SHARE_ENABLED === 'true') return new Response(SHARE_SCRIPT, { headers: {
      'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'
    } });
    return handleMailboxShare(request, env, upstream, sanitizeMailHtml);
  }
  if (url.pathname === BOOT_PATH) return new Response(BOOT, { headers: {
    'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff', 'X-Mail-Privacy': PRIVACY_VERSION
  } });
  const response = await upstream.fetch(request);
  const type = response.headers.get('Content-Type') || '';
  if (EMAIL_RESPONSE.test(url.pathname) && /application\/json/i.test(type) &&
      (request.method === 'GET' || url.pathname === '/api/public/emailList')) {
    const payload = await response.json();
    if (payload.code === 200) await sanitizeMessages(payload.data);
    const headers = transformedHeaders(response);
    headers.set('Cache-Control', 'no-store');
    return new Response(JSON.stringify(payload), { status: response.status, headers });
  }
  if (request.method !== 'GET' && request.method !== 'HEAD') return response;
  if (url.pathname.startsWith('/assets/') && url.pathname.endsWith('.js') && /javascript/i.test(type)) {
    const source = await response.text();
    const requestedVersion = url.searchParams.get('mailprivacy');
    // Preserve a complete module graph for tabs opened before an update, too.
    // Rewriting every graph to the newest version would duplicate Vue/Pinia.
    const transformed = requestedVersion && /^[a-zA-Z0-9-]{1,64}$/.test(requestedVersion) ? rewriteModulePaths(source, requestedVersion) : source;
    const headers = transformedHeaders(response);
    headers.set('Cache-Control', 'public, max-age=0, must-revalidate');
    return new Response(request.method === 'HEAD' ? null : transformed, { status: response.status, headers });
  }
  // HTML attachments are user content. Only application documents receive a
  // script hashes; attachment responses never gain permission to execute code.
  if (!/text\/html/i.test(type) || /^\/(?:api|attachments|static|oss)\//.test(url.pathname)) return response;
  const html = rewriteImportMaps(await response.text());
  if (html.length > 2 * 1024 * 1024) throw new Error('Unexpected application document size');
  const headers = transformedHeaders(response);
  // A nonce can be copied by edge-injected analytics scripts. Hash only the
  // legitimate inline application scripts; external analytics get no exemption.
  headers.set('Content-Security-Policy', contentSecurityPolicy(await inlineScriptHashes(html)));
  headers.set('Referrer-Policy', 'no-referrer');
  headers.set('X-Content-Type-Options', 'nosniff');
  headers.set('Cache-Control', 'no-store');
  const protectedResponse = new HTMLRewriter()
    .on('head', { element(el) {
      el.prepend(`<script src="${BOOT_PATH}?v=${PRIVACY_VERSION}"></script>`, { html: true });
      if (env.MAILBOX_SHARE_ENABLED === 'true') el.append(`<script defer src="${SHARE_SCRIPT_PATH}?v=20261208-1"></script>`, { html: true });
    } })
    .on('script', { element(el) {
      const src = el.getAttribute('src');
      if (src) {
        try {
          const scriptUrl = new URL(src, request.url);
          if (scriptUrl.origin !== url.origin && scriptUrl.origin !== 'https://challenges.cloudflare.com') { el.remove(); return; }
        } catch { el.remove(); return; }
      }
      el.removeAttribute('nonce');
      if (src?.startsWith('/') && !src.startsWith('//') && /\.js(?:\?|$)/.test(src)) el.setAttribute('src', src + (src.includes('?') ? '&' : '?') + 'mailprivacy=' + PRIVACY_VERSION);
    } })
    .on('link', { element(el) {
      const rel = (el.getAttribute('rel') || '').toLowerCase();
      if (['preconnect','dns-prefetch','prerender','prefetch'].includes(rel)) {
        try { if (new URL(el.getAttribute('href') || '', request.url).origin !== url.origin) el.remove(); }
        catch { el.remove(); }
      }
    } })
    .on('link[rel="modulepreload"]', { element(el) {
      const href = el.getAttribute('href');
      if (href?.startsWith('/') && !href.startsWith('//')) el.setAttribute('href', href + (href.includes('?') ? '&' : '?') + 'mailprivacy=' + PRIVACY_VERSION);
    } })
    .transform(new Response(html, { status: response.status, headers }));
  return request.method === 'HEAD' ? new Response(null, protectedResponse) : protectedResponse;
}

export default {
  async fetch(request, env) {
    const host = new URL(request.url).hostname;
    const upstream = host === env.ORIGINAL_HOST ? env.ORIGINAL_MAIL : host === env.CUSTOM_HOST ? env.CUSTOM_MAIL : null;
    if (!upstream) return new Response('Unknown mail host', { status: 421 });
    try { return await protect(request, upstream, env); }
    catch {
      console.error(JSON.stringify({ event: 'mail_privacy_guard_failed' }));
      return Response.json({ code: 503, message: '邮件隐私保护暂时不可用，请稍后重试' }, { status: 503, headers: { 'Cache-Control': 'no-store' } });
    }
  }
};
