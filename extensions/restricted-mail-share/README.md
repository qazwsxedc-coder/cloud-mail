# Restricted Cloud Mail sharing

A separate read-only Cloudflare Worker for sharing explicitly authorized mailboxes' Claude / Anthropic correspondence. It uses the existing D1 database through a binding. It does not change Cloud Mail's code, account ownership, messages, or mail routing.

The supplemental [administrator privacy guard](admin-privacy/README.md) protects the existing management interfaces while preserving their live services and configuration.

## Runtime settings

Deploy `src/worker.mjs` and `src/ui.mjs` as ES modules using the Cloudflare connector's multipart Worker upload API. Use compatibility date `2026-11-30`. Bind the existing mail D1 database as `MAIL_DB`.

Set these independently from Git:

- `SHARE_ENABLED`: plain text `true` to enable, `false` to close access.
- `SHARE_PASSWORD`: secret text containing an independently generated strong sharing password.
- `SHARE_SESSION_KEY`: secret text with at least 32 random bytes; rotate it when changing the password to invalidate existing sessions.
- `SHARE_POLICY`: secret text JSON with a `mailboxes` allowlist. Each entry contains `accountId`, `ownerId`, `mailbox`, and optional `threadSubjects`. The previous single-mailbox object is also supported. Approved thread subjects must be individually verified to concern Claude. Keep real mailbox details and correspondence subjects out of Git.

Example policy with placeholders:

```json
{"mailboxes":[{"accountId":123,"ownerId":1,"mailbox":"shared@example.org","threadSubjects":[]},{"accountId":456,"ownerId":1,"mailbox":"another@example.org","threadSubjects":[]}]}
```

Enable Workers Logs and Traces with query-string redaction. The application never logs credentials, cookies, message subjects, bodies, or database responses. Enable the Worker workers.dev URL and disable preview URLs.

## Access rules

The mailbox selector only contains this allowlist. Every list and detail query enforces the selected authorized mailbox, owning user, active mailbox, and non-deleted message. Both routes apply the same additional message policy:

- Incoming mail from `anthropic.com`, `claude.com`, `claude.ai`, and their subdomains.
- Incoming Goodstack mail only when the subject or sender name explicitly identifies Claude / Anthropic, or when its exact normalized subject is an individually approved Claude correspondence thread.
- Sent mail only to these official or Goodstack domains and subject to the same brand / approved-thread rules. Mixed correspondence to other domains is excluded.
- Body keyword matches alone never grant access; a Goodstack newsletter mentioning Claude must not expose other programmes.

Unlisted API routes, mailbox override parameters, writing operations, public API tokens, and original Cloud Mail sessions grant no access. The Worker has no outbound-mail binding. All database statements are SELECTs. It does not serve attachments or proxy arbitrary URLs.

Browser sessions use signed, host-only HttpOnly/Secure/SameSite cookies lasting 12 hours. Sessions are bound to the policy and origin. Updating the policy, disabling access, or rotating the signing key revokes access. The password is entered in the page, never in a URL. Email HTML is shown in a separate sandbox with active content and remote resources blocked.

Entering the mailbox, switching mailboxes, reloading the page, and refreshing the list never load or select a message body. Switching cancels the old list request and clears its message reader before loading the new selection. A body is requested only after the viewer clicks a message. Remote images, pixels, scripts, and other remote resources remain blocked even in an opened message. An external link opened deliberately can still expose the viewer's request IP to the target website.

## Validation

Run `npm test` with an existing Node.js 24 installation. Tests use built-in `node:test`, Web Crypto, and an in-memory SQLite database; no dependency installation is necessary. Before release, also verify authentication, permitted and forbidden message IDs, query overrides, and write rejection against the deployed Worker. Source publishing is independent from deployment.

Official references: [D1 prepared statements](https://developers.cloudflare.com/d1/worker-api/prepared-statements/), [Workers Web Crypto](https://developers.cloudflare.com/workers/runtime-apis/web-crypto/), [Anthropic email domains](https://support.claude.com/en/articles/10416553-official-anthropic-marketing-email-addresses).
