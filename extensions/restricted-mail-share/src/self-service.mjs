export function creationSettings(env, basePolicies) {
  if (!env.SHARE_CREATION_POLICY) return null;
  const config = JSON.parse(env.SHARE_CREATION_POLICY);
  const domain = String(config.domain || '').trim().toLowerCase();
  if (!/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(domain) || domain.length > 253 ||
      typeof config.enabled !== 'boolean' || !/^[a-z0-9_-]{16,80}$/.test(config.shareId || '') ||
      !Number.isSafeInteger(config.ownerId) || config.ownerId < 1 ||
      !basePolicies.some(p => p.ownerId === config.ownerId && p.mailbox.split('@')[1] === domain)) throw new Error('Invalid mailbox creation policy');
  const maxCreated = config.maxCreated ?? 100;
  if (!Number.isSafeInteger(maxCreated) || maxCreated < 1 || maxCreated > 1000) throw new Error('Invalid creation limit');
  return { enabled: config.enabled, shareId: config.shareId, domain, ownerId: config.ownerId, maxCreated };
}

async function createdCount(db, settings) {
  const row = await db.prepare('SELECT COUNT(*) AS count FROM shared_mailbox_created WHERE share_id=?1 AND owner_id=?2').bind(settings.shareId, settings.ownerId).first();
  return Number(row.count);
}

export async function sharedAccess(db, basePolicies, settings) {
  if (!settings) return { policies: basePolicies, creation: { enabled: false } };
  const [stored, count] = await Promise.all([
    db.prepare(`SELECT g.account_id,g.owner_id,g.mailbox FROM shared_mailbox_created g
      JOIN account a ON a.account_id=g.account_id
      WHERE g.share_id=?1 AND g.owner_id=?2 AND g.active=1
      AND a.user_id=?2 AND a.is_del=0 AND a.status=0 AND lower(a.email)=lower(g.mailbox)
      AND lower(substr(g.mailbox,instr(g.mailbox,'@')+1))=?3
      ORDER BY g.created_at,g.account_id`).bind(settings.shareId, settings.ownerId, settings.domain).all(),
    createdCount(db, settings)
  ]);
  const policies = [...basePolicies];
  const ids = new Set(basePolicies.map(p => p.accountId));
  for (const row of stored.results) {
    if (!ids.has(row.account_id)) {
      policies.push({ accountId: row.account_id, ownerId: row.owner_id, mailbox: row.mailbox.toLowerCase(), threadSubjects: [] });
      ids.add(row.account_id);
    }
  }
  return { policies, creation: { enabled: settings.enabled, domain: settings.domain, remaining: Math.max(0, settings.maxCreated - count) } };
}

function historicalRecipient(field) {
  return `EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(e.${field}) THEN e.${field} ELSE '[]' END) j
    WHERE lower(trim(CASE WHEN j.type='object' THEN json_extract(j.value,'$.address') WHEN j.type='text' THEN j.value ELSE '' END))=?1)
    OR (NOT json_valid(e.${field}) AND instr(lower(COALESCE(e.${field},'')),?1)>0)`;
}

const INSERT_ACCOUNT = `INSERT INTO account(email,name,user_id)
  SELECT ?1,?2,?3
  WHERE EXISTS (SELECT 1 FROM user WHERE user_id=?3 AND status=0 AND is_del=0)
  AND (SELECT COUNT(*) FROM shared_mailbox_created WHERE share_id=?4 AND owner_id=?3)<?5
  AND NOT EXISTS (SELECT 1 FROM account WHERE lower(trim(email))=?1)
  AND NOT EXISTS (SELECT 1 FROM shared_mailbox_created WHERE lower(mailbox)=?1)
  AND NOT EXISTS (SELECT 1 FROM email e WHERE lower(trim(COALESCE(e.to_email,'')))=?1
    OR lower(trim(COALESCE(e.send_email,'')))=?1
    OR ${historicalRecipient('recipient')}
    OR ${historicalRecipient('cc')}
    OR ${historicalRecipient('bcc')})`;

export async function createSharedMailbox(db, settings, rawPrefix) {
  const prefix = rawPrefix.trim().toLowerCase();
  if (!/^[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?$/.test(prefix) || prefix.includes('..')) {
    return { status: 400, error: '前缀需为1–64位字母、数字、点、下划线或短横线，首尾为字母或数字，不能连续两个点。' };
  }
  const mailbox = prefix + '@' + settings.domain;
  if (mailbox.length > 254) return { status: 400, error: '邮箱地址过长，请缩短前缀。' };
  const creationId = crypto.randomUUID();
  // D1 batch statements execute in one sequential transaction. changes()=1 is
  // essential: a rejected INSERT must never grant an existing mailbox through
  // a last_insert_rowid() left behind by another operation on the connection.
  const result = await db.batch([
    db.prepare(INSERT_ACCOUNT).bind(mailbox, prefix, settings.ownerId, settings.shareId, settings.maxCreated),
    db.prepare(`INSERT INTO shared_mailbox_created(creation_id,share_id,account_id,owner_id,mailbox)
      SELECT ?1,?2,a.account_id,?3,?4 FROM account a
      WHERE changes()=1 AND a.account_id=last_insert_rowid() AND a.user_id=?3 AND lower(a.email)=?4`).bind(creationId, settings.shareId, settings.ownerId, mailbox),
    db.prepare('SELECT account_id,mailbox FROM shared_mailbox_created WHERE creation_id=?1 AND share_id=?2 AND owner_id=?3').bind(creationId, settings.shareId, settings.ownerId)
  ]);
  const created = result[2]?.results?.[0];
  if (!created) {
    if (result[0]?.meta?.changes > 0) throw new Error('Mailbox creation transaction did not return its grant');
    const count = await createdCount(db, settings);
    return { status: 409, error: count >= settings.maxCreated ? '当前共享的新增名额已用完。' : '该地址不可创建，请更换一个前缀。' };
  }
  return { status: 201, mailbox: { id: created.account_id, email: created.mailbox } };
}
