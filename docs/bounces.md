# Bounces

With `mail.bounces` every code mail goes out with an envelope sender of its own, `<local>+b-<token>@<domain>` of `mail.from`; the `From` stays `mail.from`.

- **Only real bounces count:** a delivery status notification (RFC 3464) that comes back to such an address with a token gatekeeper knows, names the address that token went to and reports a failure (`5.x.x`, or `4.x.x` with action `failed`). A forged bounce naming someone else's address does nothing.
- gatekeeper reads the inbox of the submission account over IMAP every `poll`, deletes the mails to its `+b-` addresses and leaves other mail alone - unless `delete_others`.
- A bounced address gets no mail for `suppress`; a code request for it gets the same answer as always, the log says `code mail suppressed`. Tokens wait seven days in memory; a restart forgets them.
- **The mail server** must let the account send with the `+` form of its address and deliver plus addresses into its mailbox - a refused envelope sender stops every code mail.
