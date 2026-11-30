// Shared by the Worker HTMLRewriter and the browser's cached-mail renderer guard.
export function mailPrivacyPolicy() {
  const blocked = new Set('script style link meta base iframe frame frameset object embed svg math form input button textarea select option video audio source track picture template noscript'.split(' '));
  const allowed = new Set('html head body title div p span a b strong i em u s del ins small sub sup br hr table thead tbody tfoot tr td th colgroup col ul ol li dl dt dd h1 h2 h3 h4 h5 h6 blockquote pre code section article header footer main nav center font address abbr acronym big tt q mark wbr details summary'.split(' '));
  const urlAttributes = new Set('src srcset imagesrcset imagesizes poster background ping action formaction manifest profile cite longdesc lowsrc dynsrc xlink:href srcdoc codebase archive data usemap'.split(' '));
  const cssNames = new Set('color background-color font-family font-size font-weight font-style text-align text-decoration text-transform line-height letter-spacing word-spacing white-space word-break overflow-wrap display vertical-align width height min-width max-width min-height max-height margin margin-top margin-right margin-bottom margin-left padding padding-top padding-right padding-bottom padding-left border border-top border-right border-bottom border-left border-color border-style border-width border-collapse border-spacing border-radius table-layout list-style-type'.split(' '));
  function cleanStyle(style) {
    return String(style || '').split(';').map(piece => {
      const colon = piece.indexOf(':');
      if (colon < 0) return '';
      const name = piece.slice(0, colon).trim().toLowerCase();
      const value = piece.slice(colon + 1).trim();
      if (!cssNames.has(name) || !value || /[\\@<>\u0000-\u001f]/.test(value) || /url\s*\(|image-set|expression|(?:var|attr)\s*\(/i.test(value)) return '';
      return name + ':' + value;
    }).filter(Boolean).join(';');
  }
  function safeHref(value) {
    const href = String(value || '').trim();
    if (!href || /[\u0000-\u0020\u007f]/.test(href)) return '';
    if (/^(?:https?:\/\/|mailto:)/i.test(href) || /^(?:\/[^/]|#|\.\.?\/)/.test(href)) return href;
    return '';
  }
  function sanitizeTag(tagName, entries) {
    const tag = String(tagName).toLowerCase();
    const attrs = Object.fromEntries(entries);
    if (tag === 'img') return { action: 'replace', text: attrs.alt ? '[图片已阻止：' + attrs.alt.slice(0,160) + ']' : '[图片已阻止]' };
    if (blocked.has(tag)) return { action: 'remove' };
    if (!allowed.has(tag)) return { action: 'unwrap' };
    const output = {};
    for (const [rawName, value] of Object.entries(attrs)) {
      const name = rawName.toLowerCase();
      if (/^on/i.test(name) || urlAttributes.has(name) || ['nonce','integrity','autofocus','is'].includes(name)) continue;
      if (name === 'href') {
        const safe = tag === 'a' ? safeHref(value) : '';
        if (safe) output.href = safe;
      } else if (name === 'style') {
        const safe = cleanStyle(value);
        if (safe) output.style = safe;
      } else output[name] = value;
    }
    if (tag === 'a') { output.target = '_blank'; output.rel = 'noopener noreferrer'; output.referrerpolicy = 'no-referrer'; }
    return { action: 'keep', attributes: output };
  }
  return { cleanStyle, safeHref, sanitizeTag };
}

export const PRIVACY_VERSION = '20261130-3';

// Every module in the import graph gets a new URL so old immutable JS cannot
// bypass the privacy boot script or reuse a previously cached renderer.
export function rewriteModulePaths(source, version = PRIVACY_VERSION) {
  return source.replace(/(["'])((?:\.\.?\/|\/|assets\/)[^"'\s<>]*\.js)(\?[^"'\s<>]*)?\1/g, (full, quote, path, query = '') => {
    if (path.startsWith('//') || /(?:^|[?&])mailprivacy=/.test(query)) return full;
    return quote + path + query + (query ? '&' : '?') + 'mailprivacy=' + version + quote;
  });
}

export function rewriteImportMaps(html, version = PRIVACY_VERSION) {
  return html.replace(/(<script\b[^>]*\btype\s*=\s*["']importmap["'][^>]*>)([\s\S]*?)(<\/script\s*>)/gi,
    (full, open, content, close) => open + rewriteModulePaths(content, version) + close);
}
