# Administrator mail privacy guard

This independent Worker protects the existing Cloud Mail and custom administrator frontends. Route only the two configured mail hostnames to it. Bind the existing workers as `ORIGINAL_MAIL` and `CUSTOM_MAIL`, and set their corresponding hostnames as `ORIGINAL_HOST` and `CUSTOM_HOST`. Privacy protection alone needs no credentials or database binding.

The guard forwards business requests to the currently deployed original services using service bindings. It does not replace their code, change mail routing or settings, rotate passwords, alter stored messages, or modify vault encryption keys. Removing this guard's two route records rolls back to the original Custom Domain services.

Privacy has three layers:

1. Message API responses have images, remote resources, scripts, frames, event handlers, unsafe CSS and active URLs removed from their HTML display copies. Stored originals and outgoing send requests are preserved.
2. A browser guard protects the exact received-mail shadow-root renderer, including messages previously cached by the application. It clears only the persisted selected-message state and starts initial message URLs in the inbox list. Login, drafts, preferences and business databases are preserved.
3. Application documents enforce CSP and no-referrer. Cloudflare Turnstile remains allowed for login verification. Mail sender resource hosts, remote pixels, analytics scripts and remote styles are blocked. Static module import URLs are versioned to avoid old immutable frontend caches.

The standalone restricted sharing Worker is independent and keeps its existing policy. Manual navigation to an external link or downloading an attachment can disclose the request IP to that destination; this is not an anonymity proxy.

## Native user mailbox sharing

Set `MAILBOX_SHARE_ENABLED=true` and bind the application's existing D1 database as `MAIL_DB` to enable per-user read-only mailbox grants. First apply `migrations/0002_mailbox_view_grants.sql`. Deploy all five modules in this directory: `worker.mjs`, `policy.mjs`, `client.mjs`, `mailbox-share.mjs`, and `share-client.mjs`.

The administrator gets an **邮箱授权** button in the existing application; an authorized viewer gets **共享邮箱**. Administrators enter a mailbox address and an existing user's login email, and can revoke the grant. A viewer logs in normally and sees historical and future messages from the authorized mailbox, without a Claude-only filter. The mailbox's owner, original message owner IDs, original permissions and mail routing remain unchanged.

The new `/__mail_share/` routes authenticate through the original application's `/api/my/loginUserInfo`, including its JWT signature, expiry and session revocation checks. The database also checks the current viewer and owner state. Only the original superadministrator response (`type=0`, `permKeys` containing `*`) can create, list or revoke grants. Neither the browser nor a grant can select another owner or viewer identity. Every list, body and attachment query rechecks the active grant, mailbox address snapshot, account ownership and non-deleted records. Ownership changes, a renamed/deleted/disabled mailbox, disabled user, or grant revocation remove access.

Lists fetch metadata only. Bodies and attachments load only after a click. Mail HTML is sanitized on the server and again in the browser, then shown in a sandbox with remote resources blocked. Attachments are streamed through the existing storage service only after authorization and are forced to download with no-store headers. The module exposes no message-write routes and never updates read status. Native application permissions on a viewer's own mailboxes are preserved. Interface text is Chinese.

Use `node --test test/*.test.mjs` and the available headless browser for validation. The native-sharing tests cover original-session authentication, current user state, grant scope, historical/future mail, revocation, ownership changes, attachments, pagination and unchanged message/read state. A headless Edge integration check with the actual Worker, HTMLRewriter, local D1 and test upstream passed administrator grant/revoke, viewer list-first entry, remote-resource blocking, sandboxed body, plain-text display, logout cleanup and mobile layout. Check deployed injection and rejection of anonymous/forged credentials on both configured hosts; real user login requires an existing user session. Do not send messages or change business records during privacy verification.

Cloudflare supports [a Route in front of a Worker Custom Domain](https://developers.cloudflare.com/workers/configuration/routing/routes/). This guard uses service bindings to preserve the live original service and avoid changing its version, assets, or bindings.
