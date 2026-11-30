export function installClientPrivacy(policyFactory) {
  'use strict';
  if (window.__cloudMailPrivacy) return;
  window.__cloudMailPrivacy = true;
  const policy = policyFactory();
  // Only the selected-message cache is reset. Account settings, login, drafts,
  // attachments, business records, and IndexedDB databases are preserved.
  try {
    const saved = JSON.parse(localStorage.getItem('email') || 'null');
    if (saved?.contentData) {
      saved.contentData.email = null;
      saved.contentData.showUnread = false;
      localStorage.setItem('email', JSON.stringify(saved));
    }
  } catch {}
  if (location.pathname === '/mail' || /^\/(?:inbox|starred|sent|all-mail)\/messages(?:\/|$)/.test(location.pathname)) {
    history.replaceState(null, '', '/inbox');
  }
  function cleanMarkup(markup) {
    const template = document.createElement('template');
    template.innerHTML = String(markup);
    for (const node of template.content.querySelectorAll('*')) {
      const result = policy.sanitizeTag(node.tagName, Array.from(node.attributes, attr => [attr.name, attr.value]));
      if (result.action === 'remove') { node.remove(); continue; }
      if (result.action === 'replace') { node.replaceWith(document.createTextNode(result.text)); continue; }
      if (result.action === 'unwrap') { node.replaceWith(...node.childNodes); continue; }
      for (const attr of Array.from(node.attributes)) node.removeAttribute(attr.name);
      for (const [name, value] of Object.entries(result.attributes)) node.setAttribute(name, value);
    }
    return '<style>:host{display:block;font:14px/1.6 Inter,"Segoe UI","Microsoft YaHei",sans-serif;color:#17212e;overflow-wrap:anywhere}.shadow-content{background:white;min-width:100%}a{color:#0e70df;text-decoration:underline}table{max-width:100%}</style>' + template.innerHTML;
  }
  // Both deployed frontends render received mail in .content-html shadow roots.
  // Guard that exact sink, including old messages restored from local caches.
  const native = Object.getOwnPropertyDescriptor(ShadowRoot.prototype, 'innerHTML');
  if (native?.set) {
    Object.defineProperty(ShadowRoot.prototype, 'innerHTML', {
      configurable: native.configurable, enumerable: native.enumerable,
      get: native.get,
      set(value) {
        if (this.host?.classList.contains('content-html')) {
          try { return native.set.call(this, cleanMarkup(value)); }
          catch { return native.set.call(this, '<p>已阻止无法安全显示的邮件内容，请使用纯文本查看。</p>'); }
        }
        return native.set.call(this, value);
      }
    });
  }
}
