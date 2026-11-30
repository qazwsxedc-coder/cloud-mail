# Administrator mail privacy guard

This independent Worker protects the existing Cloud Mail and custom administrator frontends. Route only the two configured mail hostnames to it. Bind the existing workers as `ORIGINAL_MAIL` and `CUSTOM_MAIL`, and set their corresponding hostnames as `ORIGINAL_HOST` and `CUSTOM_HOST`. No credentials or database bindings are needed by this Worker.

The guard forwards business requests to the currently deployed original services using service bindings. It does not replace their code, change mail routing or settings, rotate passwords, alter stored messages, or modify vault encryption keys. Removing this guard's two route records rolls back to the original Custom Domain services.

Privacy has three layers:

1. Message API responses have images, remote resources, scripts, frames, event handlers, unsafe CSS and active URLs removed from their HTML display copies. Stored originals and outgoing send requests are preserved.
2. A browser guard protects the exact received-mail shadow-root renderer, including messages previously cached by the application. It clears only the persisted selected-message state and starts initial message URLs in the inbox list. Login, drafts, preferences and business databases are preserved.
3. Application documents enforce CSP and no-referrer. Cloudflare Turnstile remains allowed for login verification. Mail sender resource hosts, remote pixels, analytics scripts and remote styles are blocked. Static module import URLs are versioned to avoid old immutable frontend caches.

The standalone restricted sharing Worker is independent and keeps its existing policy. Manual navigation to an external link or downloading an attachment can disclose the request IP to that destination; this is not an anonymity proxy.

Use `node --test test/admin-privacy.test.mjs` and the available headless browser for validation. Check real authenticated list and detail responses after routing each host. Do not send messages or change business records during privacy verification.

Cloudflare supports [a Route in front of a Worker Custom Domain](https://developers.cloudflare.com/workers/configuration/routing/routes/). This guard uses service bindings to preserve the live original service and avoid changing its version, assets, or bindings.
