// Runs beside the existing application and uses its normal logged-in token.
// It neither changes the login flow nor stores a second set of credentials.
export function installMailboxShare(policyFactory) {
  'use strict';
  if (window.__cloudMailMailboxShare) return;
  window.__cloudMailMailboxShare = true;
  const prefix = '/__mail_share/', policy = policyFactory();
  let activeToken = '', session = null, root = null, dialog = null, button = null;
  let mailboxId = null, messages = [], nextCursor = null, readEpoch = 0, lastCheck = 0, checking = false;
  const token = () => { try { const value = localStorage.getItem('token'); return value && !['null','undefined'].includes(value) ? value : ''; } catch { return ''; } };
  const node = (tag, text, className) => { const el = document.createElement(tag); if (text !== undefined) el.textContent = text; if (className) el.className = className; return el; };
  const get = id => root.querySelector('[data-id="' + id + '"]');
  function reset() { readEpoch++; root?.remove(); root = dialog = button = null; session = null; mailboxId = null; messages = []; nextCursor = null; }
  async function api(path, options = {}) {
    const usedToken = token();
    if (!usedToken) throw new Error('请先登录邮箱账号');
    const response = await fetch(prefix + path, { cache: 'no-store', credentials: 'same-origin', ...options,
      headers: { Authorization: usedToken, ...(options.body ? { 'Content-Type': 'application/json' } : {}), ...options.headers } });
    let payload; try { payload = await response.json(); } catch { throw new Error('邮箱授权服务暂时不可用'); }
    if (token() !== usedToken) throw new Error('登录状态已变化，请重试');
    if (!response.ok || payload.code !== 200 && payload.code !== 201) throw new Error(payload.message || '暂时无法完成请求');
    return payload.data;
  }
  function notice(text = '', bad = false) { if (!root) return; get('notice').textContent = text; get('notice').style.color = bad ? '#b32e37' : '#52647d'; }
  function clearReader() { readEpoch++; if (root) get('reader').replaceChildren(node('p','选择一封邮件后查看正文','ms-empty')); }
  function recipients(value, fallback = '') {
    try { const rows = JSON.parse(value || '[]'); if (Array.isArray(rows)) return rows.map(row => typeof row === 'string' ? row : row.address || '').filter(Boolean).join(', ') || fallback; }
    catch {} return fallback;
  }
  function safeHtml(html) {
    const template = document.createElement('template'); template.innerHTML = String(html);
    for (const el of template.content.querySelectorAll('*')) {
      const result = policy.sanitizeTag(el.tagName, Array.from(el.attributes, attr => [attr.name, attr.value]));
      if (result.action === 'remove') { el.remove(); continue; }
      if (result.action === 'replace') { el.replaceWith(document.createTextNode(result.text)); continue; }
      if (result.action === 'unwrap') { el.replaceWith(...el.childNodes); continue; }
      for (const attr of Array.from(el.attributes)) el.removeAttribute(attr.name);
      for (const [name, value] of Object.entries(result.attributes)) el.setAttribute(name, value);
    }
    return '<!doctype html><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'none\'; img-src data:; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'"><style>body{font:14px/1.8 Arial,sans-serif;color:#253047;padding:14px;overflow-wrap:anywhere}table{max-width:100%}a{color:#285de5}</style>' + template.innerHTML;
  }
  function mount() {
    if (root || !session || !session.admin && !session.mailboxes.length) return;
    root = node('div',undefined,'ms-root');
    const style = node('style');
    style.textContent = `.ms-root{font:14px/1.7 "Segoe UI","Microsoft YaHei",sans-serif;color:#253047}.ms-launch{position:fixed;right:22px;bottom:22px;z-index:1800;background:#285de5!important;color:white!important;box-shadow:0 5px 20px #1d3b7430}.ms-root button,.ms-root input,.ms-root select{font:inherit;box-sizing:border-box}.ms-root button{border:1px solid #dce1eb;border-radius:7px;padding:8px 13px;background:white;color:#35425a;cursor:pointer}.ms-root button:disabled{opacity:.5;cursor:default}.ms-root button.primary{background:#285de5;color:white;border-color:#285de5}.ms-dialog{width:1100px;max-width:calc(100vw - 28px);max-height:90vh;box-sizing:border-box;border:1px solid #dce1eb;border-radius:14px;padding:24px;color:#253047;overflow:auto}.ms-dialog::backdrop{background:#14213e66}.ms-head{display:flex;align-items:center;justify-content:space-between;gap:15px}.ms-head h2{font-size:20px;margin:0}.ms-tools{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin:14px 0}.ms-dialog select,.ms-dialog input{border:1px solid #dce1eb;padding:9px;border-radius:7px;max-width:100%;background:white}.ms-dialog select{min-width:220px}.ms-note{color:#7a879c;font-size:13px}.ms-grid{display:grid;grid-template-columns:300px minmax(0,1fr);gap:16px}.ms-list,.ms-reader{border:1px solid #e1e6ef;border-radius:9px;overflow:hidden;background:white;min-width:0}.ms-reader{min-height:430px}.ms-list ul{list-style:none;margin:0;padding:0}.ms-list li button{width:100%;text-align:left;border:0;border-bottom:1px solid #edf0f6;border-radius:0;padding:14px;overflow-wrap:anywhere}.ms-subject{font-weight:600}.ms-meta{font-size:12px;color:#7b879b;overflow-wrap:anywhere}.ms-empty{padding:45px 18px;color:#8290a5;text-align:center}.ms-mailhead{padding:18px;border-bottom:1px solid #e1e6ef;overflow-wrap:anywhere}.ms-mailhead h3{font-size:18px;margin:0 0 9px}.ms-reader iframe{display:block;width:100%;min-height:480px;border:0}.ms-reader pre{white-space:pre-wrap;overflow-wrap:anywhere;padding:18px;font:14px/1.8 inherit}.ms-more{padding:12px}.ms-grant-form{display:flex;gap:12px;align-items:flex-end;flex-wrap:wrap;margin:18px 0}.ms-grant-form label{display:flex;flex-direction:column;gap:5px;flex:1;min-width:210px}.ms-grants{display:flex;flex-direction:column;gap:10px}.ms-grant{display:flex;justify-content:space-between;gap:16px;padding:12px;border:1px solid #e1e6ef;border-radius:8px;overflow-wrap:anywhere}.ms-grant span{min-width:0}.ms-attachments{padding:12px 18px;border-top:1px solid #e1e6ef}.ms-root [hidden]{display:none!important}@media(max-width:700px){.ms-dialog{padding:16px}.ms-grid{grid-template-columns:1fr}.ms-reader{min-height:200px}.ms-launch{right:14px;bottom:14px}.ms-dialog select{width:100%;min-width:0}.ms-grant-form label{min-width:0;flex-basis:100%}}`;
    button = node('button',session.admin ? '邮箱授权' : '共享邮箱','ms-launch'); button.type = 'button'; button.dataset.id = 'launch';
    dialog = node('dialog',undefined,'ms-dialog'); dialog.dataset.id = 'dialog'; dialog.setAttribute('aria-label','邮箱查看授权');
    // Static application markup only; mailbox and message data use textContent.
    dialog.innerHTML = '<div class="ms-head"><h2 data-id="title">共享邮箱（只读）</h2><button type="button" data-id="close">关闭</button></div><div class="ms-tools"><button type="button" data-id="viewTab">查看共享邮箱</button><button type="button" data-id="manageTab">管理授权</button></div><p data-id="notice" role="status"></p><section data-id="view"><div class="ms-tools"><select data-id="mailbox" aria-label="已授权的邮箱"></select><button type="button" data-id="refresh">刷新邮件</button></div><p class="ms-note">可查看授权邮箱的历史邮件和新邮件。正文需点击后打开，远程图片和追踪资源已屏蔽。</p><div class="ms-grid"><aside class="ms-list"><ul data-id="messages"></ul><div class="ms-more"><button type="button" data-id="more" hidden>加载更早的邮件</button></div></aside><article class="ms-reader" data-id="reader"></article></div></section><section data-id="manage" hidden><p class="ms-note">按邮箱授权给现有用户，仅开放查看；邮箱所有者和原有访问权保留。</p><form class="ms-grant-form" data-id="grantForm"><label>授权邮箱<input data-id="source" type="email" required placeholder="要共享的完整邮箱地址"></label><label>查看用户<input data-id="viewer" type="email" required placeholder="用户登录邮箱"></label><button class="primary" data-id="grantSubmit">添加只读授权</button></form><div data-id="grants" class="ms-grants"></div><button type="button" data-id="moreGrants" hidden>加载更多授权</button></section>';
    root.append(style,button,dialog); document.body.append(root);
    get('manageTab').hidden = !session.admin;
    get('close').onclick = () => dialog.close();
    dialog.addEventListener('close',()=>{clearReader();button.hidden=false;});
    button.onclick = async () => {
      clearReader(); notice(); button.hidden=true; dialog.showModal();
      try { await refreshSession(); if (!root) return; if (session.admin) await management(); else await view(); }
      catch (error) { notice(error.message,true); }
    };
    get('viewTab').onclick = () => view().catch(error=>notice(error.message,true));
    get('manageTab').onclick = () => management().catch(error=>notice(error.message,true));
    get('mailbox').onchange = () => { mailboxId=Number(get('mailbox').value); clearReader(); loadMessages().catch(error=>notice(error.message,true)); };
    get('refresh').onclick = () => { clearReader();loadMessages().catch(error=>notice(error.message,true)); };
    get('more').onclick = () => loadMessages(true).catch(error=>notice(error.message,true));
    get('grantForm').onsubmit = async event => {
      event.preventDefault(); get('grantSubmit').disabled=true; notice();
      try { await api('grants',{method:'POST',body:JSON.stringify({mailbox:get('source').value,viewer:get('viewer').value})});if(!root)return;get('grantForm').reset();await loadGrants();notice('只读授权已保存，用户刷新后即可看到共享邮箱。'); }
      catch(error){notice(error.message,true);}finally{if(root)get('grantSubmit').disabled=false;}
    };
    clearReader();
  }
  async function view() {
    if (!root) return; get('manage').hidden=true;get('view').hidden=false;get('title').textContent='共享邮箱（只读）';notice();clearReader();
    const select=get('mailbox');select.replaceChildren();
    for(const mailbox of session.mailboxes){const option=node('option',mailbox.email);option.value=String(mailbox.id);select.append(option);}
    mailboxId=session.mailboxes.some(m=>m.id===mailboxId)?mailboxId:session.mailboxes[0]?.id??null;
    if(mailboxId){select.value=String(mailboxId);await loadMessages();}else{messages=[];nextCursor=null;renderList();notice('当前账号没有其他用户授权的邮箱。');}
  }
  function renderList() {
    const list=get('messages');list.replaceChildren();
    for(const message of messages){const li=node('li'),item=node('button');item.type='button';item.append(node('div',message.subject||'无主题','ms-subject'),node('div',(message.direction==='sent'?'已发送':'收件')+' · '+(message.senderName||message.sender||'')+' · '+String(message.date||''),'ms-meta'));item.onclick=()=>openMessage(message.id);li.append(item);list.append(li);}
    if(!messages.length)list.append(node('li','暂无邮件','ms-empty'));get('more').hidden=!nextCursor;
  }
  async function loadMessages(append=false) {
    if(!mailboxId)return;const selected=mailboxId,epoch=readEpoch;
    get('refresh').disabled=true;get('more').disabled=true;
    try{const data=await api('messages?mailbox='+selected+(append&&nextCursor?'&before='+nextCursor:''));if(!root||selected!==mailboxId||epoch!==readEpoch)return;messages=append?messages.concat(data.messages):data.messages;nextCursor=data.nextCursor;renderList();}
    catch(error){if(root&&selected===mailboxId){clearReader();messages=[];nextCursor=null;renderList();}throw error;}
    finally{if(root){get('refresh').disabled=false;get('more').disabled=false;}}
  }
  async function openMessage(messageId) {
    clearReader();const epoch=readEpoch,selected=mailboxId;get('reader').replaceChildren(node('p','正在读取邮件…','ms-empty'));
    try{
      const data=await api('messages/'+messageId+'?mailbox='+selected);if(!root||epoch!==readEpoch||selected!==mailboxId)return;
      const mail=data.message,head=node('div',undefined,'ms-mailhead');head.append(node('h3',mail.subject||'无主题'),node('div','发件人：'+mail.sender,'ms-meta'),node('div','收件人：'+(mail.direction==='sent'?recipients(mail.recipients,mail.to):mail.to),'ms-meta'));
      if(recipients(mail.cc))head.append(node('div','抄送：'+recipients(mail.cc),'ms-meta'));
      head.append(node('div',String(mail.date||''),'ms-meta'));
      const tabs=node('div',undefined,'ms-tools'),rich=node('button','正文'),plain=node('button','纯文本');rich.type=plain.type='button';tabs.append(rich,plain);head.append(tabs);
      const frame=node('iframe');frame.title='共享邮件正文';frame.setAttribute('sandbox','allow-popups allow-popups-to-escape-sandbox');frame.setAttribute('referrerpolicy','no-referrer');frame.srcdoc=safeHtml(mail.html||'');
      const pre=node('pre',mail.text||'这封邮件没有纯文本版本。'),body=node('div');body.append(mail.html?frame:pre);rich.onclick=()=>body.replaceChildren(mail.html?frame:pre);plain.onclick=()=>body.replaceChildren(pre);
      get('reader').replaceChildren(head,body);
      if(mail.attachments?.length){const attachments=node('div',undefined,'ms-attachments');attachments.append(node('div','附件'));for(const file of mail.attachments){const download=node('button',file.filename||'下载附件');download.type='button';download.onclick=()=>downloadAttachment(file,mail.id,selected,epoch).catch(error=>notice(error.message,true));attachments.append(download);}get('reader').append(attachments);}
    }catch(error){if(root&&epoch===readEpoch)get('reader').replaceChildren(node('p',error.message,'ms-empty'));}
  }
  async function downloadAttachment(file,messageId,accountId,epoch){
    const usedToken=token();const response=await fetch(prefix+'attachments/'+file.id+'?mailbox='+accountId+'&message='+messageId,{cache:'no-store',headers:{Authorization:usedToken}});
    if(!response.ok){let result;try{result=await response.json();}catch{}throw new Error(result?.message||'无法下载附件');}
    const blob=await response.blob();if(token()!==usedToken||epoch!==readEpoch)return;
    const url=URL.createObjectURL(blob),a=node('a');a.href=url;a.download=file.filename||'attachment';a.click();setTimeout(()=>URL.revokeObjectURL(url),10000);
  }
  let grantOffset=null;
  async function loadGrants(append=false){
    const data=await api('grants'+(append&&grantOffset!==null?'?offset='+grantOffset:''));if(!root)return;const list=get('grants');if(!append)list.replaceChildren();
    for(const grant of data.grants){const row=node('div',undefined,'ms-grant');row.append(node('span',grant.mailbox+' → '+grant.viewer+(grant.active?'':'（已撤销）')));if(grant.active){const revoke=node('button','撤销授权');revoke.type='button';revoke.onclick=async()=>{revoke.disabled=true;try{await api('grants/'+grant.id,{method:'DELETE'});await loadGrants();notice('授权已撤销。');}catch(error){notice(error.message,true);if(root)revoke.disabled=false;}};row.append(revoke);}list.append(row);}
    if(!list.childElementCount)list.append(node('p','暂无邮箱授权。','ms-note'));grantOffset=data.nextOffset;get('moreGrants').hidden=grantOffset===null;get('moreGrants').onclick=()=>loadGrants(true).catch(error=>notice(error.message,true));
  }
  async function management(){if(!session?.admin||!root)return;clearReader();get('view').hidden=true;get('manage').hidden=false;get('title').textContent='邮箱查看授权';notice();await loadGrants();}
  async function refreshSession(){
    const current=token();if(!current){reset();return;}
    const data=await api('session');if(token()!==current)return;session=data;
    if(!data.admin&&!data.mailboxes.length){reset();return;}
    if(mailboxId&&!data.mailboxes.some(m=>m.id===mailboxId)){mailboxId=null;messages=[];nextCursor=null;clearReader();if(root){renderList();notice('邮箱授权已撤销或状态已变化，请重新选择。',true);}}
    mount();lastCheck=Date.now();
  }
  async function check(){
    const current=token();if(current!==activeToken){reset();activeToken=current;lastCheck=0;}
    if(!current||checking||Date.now()-lastCheck<30000)return;
    checking=true;try{await refreshSession();}catch{reset();lastCheck=Date.now();}finally{checking=false;}
  }
  window.addEventListener('storage',check);setInterval(check,1000);check();
}
