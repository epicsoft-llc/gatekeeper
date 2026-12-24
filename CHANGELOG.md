# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
the versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

| Part | Raised when |
|---|---|
| **MAJOR** | an existing setup stops working — a removed or renamed setting, a changed endpoint or answer |
| **MINOR** | something is added without requiring a change to an existing setup |
| **PATCH** | a fix or a dependency update without a change in behaviour |

**A release is a git tag `X.Y.Z`.** CI builds `X.Y.Z`, `X.Y`, `X` and moves `latest`; the `release` job fails
without an entry below for the tag.

## [1.4.0] - 2026-12-24

### Added

- `providers[].refresh`: a session in use no longer ends after a fixed time. Once it is older than `after` (`1h`), it is
  renewed with the refresh token of the provider and lasts `session` (`336h`) from then on. The renewal takes the groups
  the provider names today, and a refusal ends the session at once. It needs the refresh token grant at the provider
  and a proxy that passes the new cookie on, see "Staying signed in" in the README. Without the setting nothing changes
- Signing out revokes the refresh token at the provider

## [1.3.0] - 2026-12-24

### Changed

- The pages have a new look: the form stands in an open door whose light falls on the floor, in the colours of
  `branding.colors`, light and dark. The mark of `branding.mark_file` no longer lies behind the page as well
- The languages and the links below the form are large enough to tap on a phone

## [1.2.1] - 2026-12-13

### Security

- Go `1.27.5` (was `1.27.4`). It fixes GO-2026-7037 and GO-2026-7039 in `mime/multipart`, GO-2026-7038 in
  `encoding/json`, GO-2026-7049 and GO-2026-7051 in `net/http` and GO-2026-7052 in its HTTP/2 implementation, which
  `govulncheck` reports for the code paths of the gatekeeper

### Changed

- `github.com/coreos/go-oidc/v3` `3.22.0` (was `3.21.0`), `govulncheck` `1.11.0` (was `1.10.0`) in CI

## [1.2.0] - 2026-11-13

### Added

- `ip_allow` and `ip_deny`: addresses and networks, IPv4 and IPv6, at the top level for every host and in a host entry
  for that host. A client address in `ip_allow` gets in without signing in, without `X-Gatekeeper-User`; one in
  `ip_deny` gets `403` on every path - no sign-in page, no code mail, whatever its session - and `ip_deny` wins.
  Both judge only the client address a trusted proxy names; `0.0.0.0/0` and `::/0` are refused in `ip_allow`

### Changed

- The README leaves the development commands to `AGENTS.md` and the branding block to `examples/config.json`, to stay
  within the 25,000 bytes of Docker Hub

## [1.1.3] - 2026-11-13

### Security

- Go `1.27.4` (was `1.27.3`). It fixes GO-2026-6859 in `net/http`, a crash of the HTTP/1 server through a race on the
  header of `MaxBytesReader` that `govulncheck` reports for the code paths of the gatekeeper, and security issues in
  the go command, the compiler and the linker

### Changed

- `github.com/go-jose/go-jose/v4` `4.1.9` (was `4.1.8`) and `golang.org/x/oauth2` `0.38.0` (was `0.37.0`), bug fixes
  without an advisory

## [1.1.2] - 2026-11-03

### Security

- `github.com/go-jose/go-jose/v4` `4.1.8` (was `4.1.4`). It fixes three advisories that affect `4.1.4`:
  GHSA-mgcc-cww5-fp2q (high: denial of service when parsing a key set with RSA keys), GHSA-vvm8-gf78-28g4 and
  GHSA-4w3g-jfj2-cw2q (medium: panics in JSON parsing and in CBC-HMAC processing). Since go-jose `4.1.6` an RSA key in
  a provider's key set may have at most 4096 bits - a common provider uses 2048 or 4096

## [1.1.1] - 2026-10-29

### Changed

- The button of `mail.link` says what it does: "Sign in with link" instead of "Sign in", in all four languages

## [1.1.0] - 2026-10-27

### Added

- `mail.link`: the code mail also carries a sign-in button. It signs in only the browser that asked for the code, by
  a token of its own - not the code, so a wrong token costs no attempt. The mail then names the host; off by default.
  With it the cookie of a pending code is `SameSite=Lax`, so a click in webmail carries it

## [1.0.0] - 2026-10-27

The first public release.

### Added

- Sign-in by a one-time code by email: eight digits, kept only as HMAC, bound to the requesting browser and the host,
  valid for `mail.code_ttl` and `mail.code_attempts` entries. An address without access gets the same answer and no
  mail; a group takes single addresses or whole domains (`@example.com`)
- Sign-in through OpenID Connect providers with state, nonce and PKCE; the address must be verified by the provider;
  `groups_claim` lets the provider's groups decide; logout at the provider by a server-side call or in the browser
- Access by groups per host, checked on every request against the configuration; an entry `*` for every other host
- `/_gatekeeper/auth` for nginx `auth_request` and `/_gatekeeper/forward_auth` for Traefik `forwardAuth`
- Pages and code mail in German, English, Russian and Georgian with a strict Content Security Policy and no script;
  signing out by a form with a CSRF token
- `branding`: name, owner and link, mark (an SVG checked against an allowlist), mail logo, colours and texts per
  language; without it a neutral look
- `altcha`: a proof of work of the ALTCHA service before the address field of the code by email
- `mail.bounces`: no code mail to an address whose code mail bounced, for `suppress` (48 hours)
- Rate limits per client address (IPv6 per /64, a whole /48 at most 16 times), per entered address and for all mails
  of the instance, of which addresses of a domain entry use at most half
- Optional counting of the sign-in page and its steps in Umami, respecting Do Not Track and GPC per host
- `gatekeeper check` validates a configuration and its files; `gatekeeper healthcheck` for the image
- Images for `linux/amd64` and `linux/arm64` on Docker Hub and in the GitLab registry
