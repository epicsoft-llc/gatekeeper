# Staying signed in

Without `refresh` a session ends `session` after the sign-in, however much it is used. With it the first request after `after` asks the provider for new tokens, and the session starts afresh:

- **The provider decides.** The renewed session has the address and the groups of today. A refusal - account locked, token revoked or expired - ends it at once. While the provider cannot be reached it runs on, at most to its end.
- **Register the refresh token grant** for the client. gatekeeper asks for `offline_access` where the provider lists that scope, otherwise with `access_type=offline`. Without a refresh token the session keeps the lifetime of `session`, and the log says so.
- **The proxy has to pass the new cookie on**: `auth_request_set` and `add_header` in nginx, `addAuthCookiesToResponse` in Traefik, both in the README. Otherwise the session ends an hour after its first renewal.
- The `session` of a host replaces `refresh.session` there. The provider's own limits apply on top: Zitadel ends a refresh token after 30 days without use and after 90 days in any case, unless its settings say otherwise.
- The code by email is not renewed.
