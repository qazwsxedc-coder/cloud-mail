# Restricted Cloud Mail sharing

A separate Cloudflare Worker for sharing authorized mailboxes' Claude / Anthropic correspondence. It uses the existing D1 database through a binding. Mail remains read-only; optional self-service creation adds new administrator-owned mailboxes. It does not change Cloud Mail's code, existing account ownership, messages, or mail routing.

The supplemental [administrator privacy guard](admin-privacy/README.md) protects the existing management interfaces while preserving their live services and configuration.

## Runtime settings

Deploy `src/worker.mjs`, `src/ui.mjs`, and `src/self-service.mjs` as ES modules using the Cloudflare connector's multipart Worker upload API. Use compatibility date `2026-11-30`. Bind the existing mail D1 database as `MAIL_DB`.

Set these independently from Git:

- `SHARE_ENABLED`: plain text `true` to enable, `false` to close access.
- `SHARE_ACCESS_MODE`: plain text `public` for direct access without a password or cookie, or `password` for password access (the default when omitted). Public access applies only to this sharing Worker's permitted mailboxes and messages.
- `SHARE_LANGUAGE`: optional plain text `zh-CN` to force a Chinese-only interface and hide language selectors. When omitted, the Chinese / Vietnamese language selection remains available. Set this per sharing Worker.
- `SHARE_PASSWORD`: secret text containing an independently generated strong sharing password; required only in password mode.
- `SHARE_SESSION_KEY`: secret text with at least 32 random bytes; required only in password mode. Rotate it when changing the password to invalidate existing sessions.
- `SHARE_POLICY`: secret text JSON with a `mailboxes` allowlist. Each entry contains `accountId`, `ownerId`, `mailbox`, and optional `threadSubjects`. The previous single-mailbox object is also supported. Approved thread subjects must be individually verified to concern Claude. Keep real mailbox details and correspondence subjects out of Git.
- `SHARE_CREATION_POLICY`: optional configuration for self-service creation. Contains `enabled`, an immutable `shareId` namespace, fixed `domain`, fixed administrator `ownerId`, and `maxCreated` (default 100). Apply `migrations/0001_shared_mailbox_creation.sql` before enabling this setting. The domain and owner must already be represented in the explicit allowlist. Preserve these fields when setting only `enabled` to false.

Example policy with placeholders:

```json
{"mailboxes":[{"accountId":123,"ownerId":1,"mailbox":"shared@example.org","threadSubjects":[]},{"accountId":456,"ownerId":1,"mailbox":"another@example.org","threadSubjects":[]}]}
```

Enable Workers Logs and Traces with query-string redaction. The application never logs credentials, cookies, message subjects, bodies, or database responses. Enable the Worker workers.dev URL and disable preview URLs.

## Access rules

The mailbox selector contains the explicit allowlist and active mailboxes created for this sharing group. Every list and detail query enforces the selected authorized mailbox, owning user, active mailbox, and non-deleted message. Both routes apply the same additional message policy:

- Incoming mail from `anthropic.com`, `claude.com`, `claude.ai`, and their subdomains.
- Incoming Goodstack mail only when the subject or sender name explicitly identifies Claude / Anthropic, or when its exact normalized subject is an individually approved Claude correspondence thread.
- Sent mail only to these official or Goodstack domains and subject to the same brand / approved-thread rules. Mixed correspondence to other domains is excluded.
- Body keyword matches alone never grant access; a Goodstack newsletter mentioning Claude must not expose other programmes.

Unlisted API routes, mailbox override parameters, public API tokens, and original Cloud Mail sessions grant no access. The Worker has no outbound-mail binding. It does not serve attachments or proxy arbitrary URLs. Mail remains read-only: sending, deleting, forwarding and changing message status are not exposed.

When enabled, `POST /api/mailboxes` is the only write operation. It accepts a prefix only, requires an exact same-origin request and JSON, and creates a new address on the configured domain. Password mode additionally requires an authenticated session; public mode allows shared visitors to create without logging in. Clients cannot supply an existing mailbox ID, different owner, domain, or namespace. Existing addresses (including deleted ones), reserved created addresses, and addresses with any prior inbound, outbound, recipient, cc or bcc history cannot be claimed. The creation and grant are committed together in one D1 batch transaction, with atomic uniqueness and capacity checks. No Cloudflare API token or administrator password is used by this endpoint.

Newly created mailboxes are owned by the configured administrator and added to this sharing group's list. All people using this shared entry can see their permitted Claude / Anthropic mail. Created-mailbox records are separate from the explicit administrator allowlist. Ownership changes, soft deletion and revoked grants remove shared access immediately; normal administrator deletion cascades the corresponding grant. Turning off creation preserves already-created mailbox access. In password mode, changing the configuration requires re-login; creating a mailbox does not log other viewers out.

Public mode opens the message list directly and hides the password and logout controls. It does not require or create an authentication cookie. Anyone with the shared URL can view permitted messages and, when enabled, create a new mailbox. A failed initial load shows a localized retry view. Access restrictions on mailbox ownership and message contents still apply to every request.

In password mode, browser sessions use signed, host-only HttpOnly/Secure/SameSite cookies lasting 12 hours. Sessions are bound to the policy and origin. Updating the policy, disabling access, or rotating the signing key revokes access. The password is entered in the page, never in a URL. Email HTML is shown in a separate sandbox with active content and remote resources blocked in both access modes.

Entering the mailbox, switching mailboxes, reloading the page, and refreshing the list never load or select a message body. Switching cancels the old list request and clears its message reader before loading the new selection. A body is requested only after the viewer clicks a message. Remote images, pixels, scripts, and other remote resources remain blocked even in an opened message. An external link opened deliberately can still expose the viewer's request IP to the target website.

The sharing interface supports Chinese and Vietnamese. Language selectors are available before and after login. The initial language follows the browser's language preferences (Vietnamese when present, otherwise Chinese), and an explicit choice is saved locally when browser storage is available. Language changes translate interface labels and known API errors in place without fetching or reopening message bodies. Mail subjects and contents retain their original text; no translation service is contacted.

For a separate sharing entry, deploy the same modules as a new Worker with its own explicit `SHARE_POLICY`. Include only the requested mailbox in that policy. If creation is enabled for the new entry, use a new `shareId` namespace so mailboxes created for another sharing group never appear. `SHARE_LANGUAGE=zh-CN` overrides browser language and saved preferences for that entry.

## Validation

Run `npm test` with an existing Node.js 24 installation. Tests use built-in `node:test`, Web Crypto, and an in-memory SQLite database; no dependency installation is necessary. Before release, also verify authentication, permitted and forbidden message IDs, query overrides, and write rejection against the deployed Worker. Source publishing is independent from deployment.

Official references: [D1 prepared statements](https://developers.cloudflare.com/d1/worker-api/prepared-statements/), [Workers Web Crypto](https://developers.cloudflare.com/workers/runtime-apis/web-crypto/), [Anthropic email domains](https://support.claude.com/en/articles/10416553-official-anthropic-marketing-email-addresses).
