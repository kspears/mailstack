# App passwords and self-service password change

Status: Reviewed
Date: 2026-12-05
Summary: Mailbox owners create, list and revoke per-app passwords for IMAP and SMTP, and change their own account password, from Postbox Settings, through a new internal API in mailctl.

## Problem and goals

A mailbox has one password. Every mail app, and soon an MCP server that reads mail for an AI
assistant, has to be given that one password. It cannot be revoked for one app without changing
it for all of them, and it gives every app full access: read, change and send. Mailbox owners
also cannot change their own password; only an admin can reset it.

Goals:

- A mailbox owner creates an app password for one app or tool, sees it once, and can revoke it
  alone.
- An app password is read-only and cannot send unless its owner ticks otherwise when creating
  it. The server enforces both limits, whatever the client does.
- An app password never signs in to Postbox.
- A mailbox owner changes their own account password in Postbox Settings.
- Admins can see and revoke any mailbox's app passwords, and create one from the command line.
- Mail logins do not come to depend on the admin container being up.

Success: Kevin creates an app password named "Claude MCP" for his mailbox in Postbox Settings
without ticking either box, gives it to an MCP server, and that server can read his mail over
IMAP but cannot change a message, cannot send, and stops working the moment he revokes it.

This spec covers three repositories: `kspears/mailstack` (mailctl, its API, the CI stack),
`kspears/postbox` (Settings) and `kspears/iac` (the live dovecot config, compose and the shared
key).

## Non-goals

Out of scope for good:

- OAuth or XOAUTH2 sign-in for mail clients.
- Expiry dates on app passwords.
- TOTP or any second factor on IMAP or SMTP.
- An app password chosen by its owner. The server always generates it.
- Showing an existing app password again, to anyone.
- A mailbox-owner sign-in on the admin UI. Owners use Postbox.

Deferred to a second version (needs its own spec):

- Finer permissions than the two tick boxes, such as per-folder access or "may mark as read".
- Send-only app passwords (a scanner or NAS that sends and never reads).
- Turning off the account password for IMAP and SMTP, so that Postbox's "Require passkey"
  covers other mail clients. The data model here must not prevent it.
- Creating an app password from the admin UI. Admins create from the command line only.

Separate spec, not started:

- The MCP server itself. It is this feature's first consumer: it speaks IMAP and SMTP directly
  as one mailbox, with an app password, and does not go through Postbox.

## Users and flows

Users: every mailbox owner (through Postbox), and every admin (through the admin UI and
`mailctl`).

Both Postbox sections below appear in Settings only when Postbox is configured with the account
API (see "Postbox configuration"). Without it, neither section is shown.

### Create an app password (Postbox)

1. The owner opens Settings. A section headed "App passwords" starts with the text "An app
   password lets one mail app or tool sign in without your account password. It cannot sign in
   to Postbox." Under it is the list (below) and a button, "Create app password".
2. "Create app password" needs the account password entered in the same browser tab in the last
   10 minutes, the existing rule for passkey changes. Otherwise Settings asks "Enter your
   password to create an app password." with one "Password" field and "Continue". A wrong
   password shows "Wrong password." and counts as a failed attempt.
3. The form has one text field, "Name", and two tick boxes, both unticked: "Can change mail"
   and "Can send mail". Under "Can change mail" is the hint "Move, delete, flag and save
   messages. Without this the app can only read." The buttons are "Create" and "Cancel".
4. On "Create", Postbox shows the new password once, in a monospace box, with a "Copy" button,
   the text "Copy it now. It is shown only this once." and a "Done" button. "Done" returns to
   the list, which now includes the new row.
5. The owner types the password into the app, with their email address as the username. Server
   names and ports are the same as for the account password.

### The list (Postbox)

One row per app password, newest first, with these columns:

| Column | Content |
|---|---|
| "Name" | The name given at creation. |
| "Access" | "Read only", "Read and change", "Read and send" or "Read, change and send". |
| "Created" | The date it was created. |
| "Last used" | The time and the IP address of its most recent successful login, or "Never". |

Each row has a "Revoke" button. With no app passwords the list is replaced by the text "No app
passwords yet."

"Last used" may be up to 5 minutes behind the login it reports.

### Revoke (Postbox)

1. "Revoke" opens a dialog: "Revoke "<name>"? Apps using it will stop working." with buttons
   "Revoke" and "Cancel".
2. On "Revoke" the row disappears. Revoking does not ask for the account password.
3. From then on a login with that password fails, and the IMAP connections that were opened
   with it are closed within 1 minute. See "Edge cases" for SMTP connections and for what else
   may be closed.

### Change password (Postbox)

1. Settings has a section headed "Change password" with three fields, "Current password", "New
   password" and "Confirm new password", one unticked box, "Also revoke all app passwords", and
   a button, "Change password". "Current password" is the confirmation; there is no separate
   prompt.
2. On success the section shows "Password changed." and the fields are cleared.
3. The browser session that made the change stays signed in.
4. The change closes every IMAP connection of the mailbox within 1 minute (see "Edge cases").
   Every other Postbox session of that account then follows the existing path: its next action
   signs it out with "Your password has changed. Sign in again." Every passkey, including one
   that started this session, follows the existing path at its next sign-in: "Your password
   has changed. Enter your new password."
5. Other mail apps that hold the old account password are cut off when their connection is
   closed, and fail to log in from then on. App passwords reconnect and keep working, unless
   the box was ticked, in which case all of them are revoked as in "Revoke".

The password rules are mailctl's existing ones: 12 to 72 bytes, no composition rules.

### Admins

On the admin UI's mailbox page (`/mailboxes/edit`), below "Login state", a section headed "App
passwords" lists that mailbox's app passwords with the columns "Name", "Access", "Created",
"Created by" and "Last used". "Created by" is the stored actor: `owner:<address>` when the owner made it in Postbox, or the
operator (`cli:<user>`) when it was made with `mailctl`. "Last used" is the time in the format
the change-log page uses, then the IP address and the protocol, or "Never". Each row has a "Revoke"
button. When there is at least one row, a "Revoke all" button follows the list. Both are
ordinary form posts, with no confirmation dialog. After either, the page shows the existing
flash line: `ok: revoked app password "<name>" of <address>` or
`ok: revoked <n> app passwords of <address>`. With none, the section shows "No app passwords."

The admin UI has no way to create an app password and never shows one.

On the box:

```
mailctl app-password add <address> --name "<name>" [--change] [--send]
mailctl app-password list <address>
mailctl app-password revoke <address> "<name>"
mailctl app-password revoke <address> --all
```

`add` prints:

```
ok: added app password "<name>" for <address> (<access>)
App password, shown only now:
<password>
```

where `<access>` is one of the four "Access" texts in lower case (`read only`, `read and
change`, `read and send`, `read, change and send`). `list` prints one line per app password:
name, access, created time, created by, last-used time and IP address (or `never`), tab
separated. `revoke` prints `ok: revoked app password "<name>" of <address>`; `revoke --all`
prints `ok: revoked <n> app passwords of <address>`, with `<n>` of 0 when there were none.

## Data and interfaces

### An app password

Stored in `store.db`, in a new table. Fields:

| Field | Meaning |
|---|---|
| id | Opaque string, unique across the store. Used by the API to name one. |
| mailbox | The mailbox address it belongs to. |
| name | 1 to 64 Unicode code points after trimming surrounding spaces; no control or format characters; the first character is not `-`. Unique within the mailbox, compared after Unicode lower-casing. |
| hash | A hash of the password, in a scheme the plan chooses. The password is random, so a fast salted hash is acceptable. The password itself is never stored, logged or put in a cookie. |
| can change | Whether it may change mail. Default no. |
| can send | Whether it may log in to SMTP submission. Default no. |
| created | When it was created. |
| created by | The actor: `owner:<address>` (made through the API) or `cli:<user>`, the operator the change log records (made with `mailctl`). |
| last used | Time, IP address and protocol (`imap` or `smtp`) of the most recent successful login. Empty until first use. |

A mailbox holds at most 20 app passwords.

The password is 16 random lower-case letters, `a` to `z`, drawn from a cryptographic random
source, in four groups of four joined by hyphens: `abcd-efgh-ijkl-mnop`. The hyphens are part
of the password; a client must send it exactly as shown.

Permissions cannot be edited after creation. To change them, revoke and create again.

### What each permission allows

Every app password may log in to IMAP on port 993 and read: list folders, open them, fetch and
search messages, and wait for new mail (IDLE).

| | Without "Can change mail" | With "Can change mail" |
|---|---|---|
| Set or clear any flag, including read and unread | no effect | allowed |
| Fetching a message marks it read | no, the message stays as it was | yes, as for the account password |
| Copy or move a message into a folder | refused | allowed |
| Append a message (save a draft, save to Sent) | refused | allowed |
| Delete or expunge a message | no effect | allowed |
| Create, rename or delete a folder | refused | allowed |
| Subscribe or unsubscribe a folder | no effect | allowed |

"Refused" means the command is answered `NO` and nothing changes. "No effect" means nothing
changes, whatever the server answers: dovecot answers some of these commands `OK` and ignores
them, and that is accepted. The requirement is that the mailbox, read afterwards with the
account password, is exactly as it was: the same folders, subscriptions, messages and flags.

"Can send mail" allows login to SMTP submission on ports 465 and 587. Without it, the login is
refused. With it, mail is sent exactly as with the account password: the same `From:` check,
the same send-as grants, and the same per-login rate limits, counted for the mailbox as a whole
and not per password.

An app password is valid for IMAP and, with "Can send mail", SMTP submission, and for nothing
else. Postbox's login and the account API refuse it.

A failed login costs at most one bcrypt verification, as today, however many app passwords the
mailbox has.

The enforcement is in dovecot and postfix. A limit that relies on the client behaving is not
acceptable.

### How logins see app passwords

- A client logs in with the mailbox's email address as the username and the app password as
  the password. There is no separate username.
- Dovecot keeps reading only generated files under `generations/`, mounted read-only. It never
  reads `store.db`. Creating or revoking an app password is a change like any other in mailctl:
  it takes the lock, renders a new generation, and goes through the "How a change is applied"
  steps in the README. The generated file or files that carry app passwords are new and are
  chosen by the plan; they are documented in the README's "State on disk".
- A generation written before this feature lacks those files. mailctl reads a missing one as
  "no app passwords", so the first change after an upgrade works without `mailctl apply`.
- The account password's line in `dovecot/users` does not change form.
- Mailbox state applies to app passwords as it does to the account password: `active` can log
  in, `receive-only` and `disabled` cannot. The app passwords are kept while a mailbox is not
  `active` and work again when it returns to `active`. Removing a mailbox deletes them.

### The account API

`mailctl serve` gains a second HTTP listener, separate from the admin UI's, serving only the
account API. Both settings are new:

| Variable | Meaning |
|---|---|
| `MAILCTL_API_LISTEN` | Listen address of the account API, for example `:8081`. Unset: the API is off and `MAILCTL_API_KEY_FILE` is ignored. |
| `MAILCTL_API_KEY_FILE` | Path of a file holding the shared key: the base64 text of at least 32 random bytes (`openssl rand -base64 32`). Surrounding whitespace is ignored. When `MAILCTL_API_LISTEN` is set, `serve` refuses to start if this is unset, or the file is missing, is not base64, or decodes to fewer than 32 bytes. |

Rules for every call:

- The method is `POST` and the body is JSON. No credential is ever in a URL. Another method
  answers `405`; an unknown path answers `404` with `{"error":"not_found"}`; a body that is
  not the expected JSON answers `400` with `{"error":"bad_request"}`.
- The header `Authorization: Bearer <key>` is required, where `<key>` is the base64 text from
  the key file, compared in constant time. Without the right key the answer is `401` with
  `{"error":"unauthorized"}`, decided before the body is read.
- The body carries `address` and `password`: the mailbox and its account password. mailctl
  checks them against the store. An unknown address, a mailbox that is not `active`, a wrong
  password and an app password all get the same answer, `403` with
  `{"error":"wrong_password"}`, after the same work: an unknown address costs one bcrypt
  verification like a wrong password.
- A wrong password is logged as one line naming the address and never the password. The line
  must not match the `mailstack-admin` fail2ban filter, because every call comes from
  Postbox's address.
- mailctl limits wrong passwords itself, because Postbox's limits bind only Postbox. After
  five `wrong_password` answers for one `address` within 15 minutes, every call for that
  address answers `429` with `{"error":"too_many_attempts"}` for the next 15 minutes, without
  checking the password. The figures are Postbox's existing per-address ones. The count is
  per `address` as sent, lower-cased, whether or not such a mailbox exists, so a block reveals
  nothing about which addresses exist. A correct password clears the count. The count is kept
  in memory, in a bounded amount of it, and a restart of `serve` clears it. The start of a
  block is logged as one line naming the address, which also must not match the fail2ban
  filter.
- The admin UI's listener does not serve these paths, and the API listener serves nothing else.

| Path | Extra input | Success (`200`) | Errors |
|---|---|---|---|
| `/v1/app-passwords/list` | none | `{"app_passwords":[{"id","name","can_change","can_send","created","last_used_at","last_used_ip","last_used_protocol"}]}`, newest first; the three last-used fields are `null` until first use | |
| `/v1/app-passwords/create` | `name`, `can_change` (default `false`), `can_send` (default `false`) | the same object as in the list, plus `"secret"`: the app password | `400 invalid_name`, `409 name_taken`, `409 limit_reached` |
| `/v1/app-passwords/revoke` | `id` | `{}` | `404 not_found` (no such id in this mailbox) |
| `/v1/password/change` | `new_password`, `revoke_app_passwords` (default `false`) | `{"revoked":<n>}`, the number of app passwords revoked | `400 password_too_short` (under 12 bytes), `400 password_too_long` (over 72 bytes) |

Every error body is `{"error":"<code>"}`; Postbox chooses its text from the code alone. `id` is
a JSON string. Times are RFC 3339 in UTC.

Each of create, revoke and change is one change in mailctl's sense: one generation, all or
nothing. A password change with `revoke_app_passwords` sets the password and revokes every app
password in that one change. The API waits for the lock and for the watcher together no longer
than `MAILCTL_APPLY_TIMEOUT` (default 30 seconds); bounding the wait for the lock is new, and
applies to API calls only. Past that, or when the watcher refuses the generation, the answer is
`503` with `{"error":"unavailable"}` and nothing has changed. Any other failure (the store and
the files in use disagree, an internal error) answers `500` with `{"error":"internal"}`,
changes nothing, and logs the cause.

`/v1/password/change` checks `password` as the current password, like every call, then sets the
new one through the same path as an admin reset. A new password equal to the current one is
accepted.

### Postbox configuration

| Variable | Required | Meaning |
|---|---|---|
| `POSTBOX_ACCOUNT_API_URL` | no | Base URL of the account API, for example `http://admin:8081`. Unset: Settings shows neither "App passwords" nor "Change password". |
| `POSTBOX_ACCOUNT_API_KEY` | with the URL | The shared key. Postbox refuses to start when the URL is set and this is empty. |

For list, create and revoke, Postbox sends the address and account password of the signed-in
session. For a password change it sends the session's address and the typed "Current
password" as `password`, so mailctl is the one that checks it. It never stores an app password;
the `secret` from a create goes to the browser once and is not kept or logged.

Postbox waits 10 seconds for a list and 45 seconds for a create, revoke or change, so that it
outlasts mailctl's own 30-second limit.

### Change log

mailctl's change log gains these actions. The subject never carries a password or a hash.

| Action | Actor | Subject |
|---|---|---|
| `apppassword.add` | `owner:<address>` (API) or the operator, `cli:<user>` (`mailctl`) | `<address> <name> (<access>)` |
| `apppassword.revoke` | `owner:<address>`, the admin's address (admin UI), or the operator | `<address> <name>` |
| `mailbox.passwd` (the existing action an admin reset records) | `owner:<address>` | `<address>` |

The `owner:` prefix is new. It tells an owner's own action through the API apart from an admin
whose sign-in address is also a mailbox.

"Revoke all" and the tick box record one `apppassword.revoke` entry per app password, written
in the same store transaction as the change itself. A last-use update is not a change and is
not logged.

### Last used

Recording a login must not make logins depend on the admin container: a login succeeds whether
or not the record can be written at that moment. The record reaches the store within 5 minutes
of the login while the admin container is running. Only successful logins are recorded. How
the record travels from dovecot and postfix to mailctl is the plan's to choose, within
"Constraints".

## Edge cases and failure modes

Logins:

- A revoked, unknown or mistyped app password gets the same answer as a wrong account password
  on IMAP and on SMTP. Nothing tells the client that the password was once valid.
- An app password without "Can send mail" on SMTP gets the ordinary authentication failure,
  the same bytes as a wrong password.
- Every such failure appears in the dovecot or postfix log in the form the existing
  `mailstack-dovecot` and `mailstack-postfix` fail2ban filters match, so repeated failures ban
  the client as today.
- An app password without "Can change mail" that attempts a change changes nothing. Copy,
  move, append, and folder create, rename and delete are answered `NO`. A flag change, an
  expunge or a subscription change may be answered `OK` and ignored, so a client can show a
  change that did not happen until it next reads the folder. The connection stays open.
- An app password typed into Postbox's login screen shows "Wrong email or password." and counts
  as a failed attempt, exactly like a wrong password.
- While the admin container is stopped, account passwords and app passwords keep logging in.
  Creating, revoking and changing a password are unavailable until it is back.

Revoking:

- Revoke takes effect for new logins as soon as the new generation is current. The answer to
  the caller does not wait for connections to be closed.
- Every revoke closes connections, whichever way it was made: Postbox, the admin UI's "Revoke"
  and "Revoke all", `mailctl app-password revoke`, and the tick box on a password change. The
  IMAP connections opened with the revoked password are closed within 1 minute. Closing the
  mailbox's other IMAP connections at the same time is acceptable: mail apps reconnect on
  their own, and Postbox reconnects without signing the user out.
- A request to close connections is not lost when whatever carries it out on the dovecot side
  is not running at that moment. It is carried out when that next runs. The revoke itself has
  already taken effect for new logins.
- Setting a mailbox to `receive-only` or `disabled`, or removing it, closes nothing, as today.
- An SMTP submission connection already open with the revoked password is not closed; it ends
  when the client disconnects. This is the existing limit described in the README under "Web
  UI".
- Revoking an id that is already gone answers `404 not_found`; Postbox reloads the list and
  shows no error.
- An admin resetting the account password, in the admin UI or with `mailctl`, does not revoke
  app passwords. "Revoke all" is the explicit step.

Creating:

- Empty name, or one over 64 characters or with a control character: "Enter a name of up to 64
  characters."
- A name already used in that mailbox: "An app password named "<name>" already exists."
- A mailbox that already has 20: "This mailbox already has 20 app passwords. Revoke one
  first."
- Two creates with the same name at the same moment: one succeeds, the other gets the
  duplicate-name message.
- `mailctl app-password add` reports the same three conditions as
  `error: the name must be 1 to 64 characters with no control characters`,
  `error: <address> already has an app password named "<name>"` and
  `error: <address> already has 20 app passwords; revoke one first`. An unknown address reports
  `error: no mailbox <address>`. `revoke` of an unknown name reports
  `error: <address> has no app password named "<name>"`.

Changing the password:

- Wrong "Current password": "Wrong password." It counts as a failed attempt under Postbox's
  existing limits.
- "New password" and "Confirm new password" differ: "Passwords do not match." Postbox checks
  this itself and makes no API call.
- Too short: "Password must be at least 12 characters." Too long: "Password must be at most 72
  bytes."
- "Require passkey" being on does not block a password change.
- A change made in Postbox closes every IMAP connection of the mailbox within 1 minute, on the
  same terms as a revoke. The Postbox session that made the change reconnects with the new
  password and is not signed out. An open SMTP submission connection is not closed.
- An admin reset, in the admin UI or with `mailctl mailbox passwd`, closes nothing, as today.
  The README's `doveadm kick` step still applies to it. See "Open questions".

The API:

- Configured but unreachable, timing out, or answering `401`, `500` or `503`: the "App
  passwords" section shows "App passwords are unavailable right now. Try again later." in
  place of the list and the button, and a password change shows "Could not change the password
  right now. Try again later." Nothing else in Postbox is affected.
- When Postbox gets no answer to a create, the app password may exist without anyone having
  seen it. It appears in the list on the next load and the owner revokes it. When Postbox gets
  no answer to a password change, the password may have changed; the session then follows the
  existing "Your password has changed. Sign in again." path.
- Postbox answers `403 wrong_password` on a list, create or revoke (the account password
  changed elsewhere) by following its existing path: sign out with "Your password has changed.
  Sign in again."
- When Postbox's existing limit on failed attempts is reached, the password prompt and the
  "Change password" form show its existing text, "Too many attempts. Try again in 15 minutes."
- When the API answers `429 too_many_attempts`, the "App passwords" section shows "Too many
  attempts. Try again in 15 minutes." in place of the list and the button, and the "Change
  password" form shows the same text. The session is not signed out.

Other accepted limits:

- A device that keeps trying a revoked or no-send app password is banned by fail2ban like any
  client with a wrong password, and the ban covers webmail from that address too.
- Restoring an older `store.db` from backup and running `mailctl apply` brings back app
  passwords revoked since that backup.
- An app password made with `mailctl` appears in the owner's Postbox list like any other, with
  no mark of who made it.
- Whoever holds the shared key can block one mailbox's use of the account API, 15 minutes at a
  time, by sending wrong passwords for it. Mail logins and Postbox sign-in are unaffected.

## Constraints

- No new container. The API is a second listener in the service that already runs `mailctl
  serve`: `admin` in iac's compose, `ui` in `deploy/ci/compose.yaml`.
- The API listener accepts connections from the `postbox` container only. The proxy, rspamd,
  dovecot and postfix containers cannot connect to it, the reverse proxy does not route to it,
  and no host port is published for it.
- `mailctl app-password add` prints a password. Its output must reach the operator's terminal
  only: not the journal, not any container log. The `admin` service logs to journald today, so
  the iac role must run this command in a way that is not logged, as `purge` already is.
- Whatever dovecot feature enforces read-only must not give effect to `dovecot-acl` files
  already present in the mail volume adopted from mailcow.
- Dovecot and postfix gain no access to `store.db`. Dovecot's mount of `generations/` stays
  read-only.
- The container that runs `mailctl serve` faces the web, so it gains no means of controlling
  dovecot: no doveadm password, no dovecot socket, no doveadm access over HTTP or TCP. In iac's
  compose it stays off the `mail` network. Anything that passes between it and dovecot, in
  either direction (requests to close connections, records of logins), is files under the
  state directory, as with the postfix watcher. mailctl treats files written on the dovecot
  side as untrusted input. What acts on those files on the dovecot side is the plan's to
  choose; if it needs a new container, or a dovecot image other than the stock one, that goes
  back to Kevin before it is built.
- `auth_cache_size` stays `0`, so a revoke is not outlived by a cache.
- The admin image stays distroless and gains no Docker socket.
- The shared key is a new SSM parameter, handled like `/mailstack/postbox/passkey-key`:
  declared in `aws/stacks/mail` with a placeholder and `ignore_changes = [value]`, seeded by
  hand, added to `ssm_reads` in `aws/stacks/mail/security.tf`, and written by
  `tasks/secrets.yml` to a root-only file on the host. It is never committed.
- A stack that does not set `MAILCTL_API_LISTEN` and has no app passwords behaves exactly as
  before this feature, so the mailctl release can be deployed before the iac change that turns
  the feature on. `docs/UPGRADING.md` gains the order: mailctl image, then the iac role
  (dovecot config, compose, key), then the Postbox image.
- The iac role's `assert.yml` refuses an admin image older than the release that carries this
  feature once the role's dovecot config depends on it.
- No new Go dependency in mailstack or Postbox without a stated reason in the plan.

Proof before build. Five behaviours below are not known to be achievable with the stock
`dovecot/dovecot` image and the constraints above. The plan's first step proves each one in
the CI stack (`deploy/ci`), before any other work:

1. Several passwords under one username: the account password and up to 20 app passwords all
   log in as the same address. A passwd-file accepts one entry per user.
2. Strict read-only per password: one mailbox, two logins, one of which can make none of the
   changes in "What each permission allows", subscriptions included, while the other can make
   all of them. With dovecot's ACL plugin and the rights `lr`, a read-only login tested on
   this image could still subscribe to a folder, and the owner saw the subscription.
3. Refusing an app password when the login comes from Postbox. Postbox logs in to the same
   IMAP port as every client, dovecot is configured to see the visitor's address in place of
   Postbox's, and an IMAP success tells Postbox nothing about which password was used.
4. Closing the IMAP connections of a revoked password, and of a mailbox whose owner changed
   its password, through files alone. The container that runs `mailctl serve` has no channel
   to dovecot today, and the constraint above rules out the direct ones.
5. Recording a successful login per app password, on IMAP and on SMTP, without giving dovecot
   write access to the store and without parsing logs in mailctl.

If any of the five cannot be done within these constraints, the work stops and goes back to
Kevin. It does not ship with a weaker version of that behaviour.

Testing:

- mailstack, Go unit tests: the store (limits, uniqueness, deletion with the mailbox), the
  rendering, a generation without the new files, every API error in the table and every CLI
  and name error text in this spec, the bearer check before the body is read, criterion 21,
  the admin UI section and its two posts (criterion 14), and the wrong-password limit with a
  test clock: the block ends after 15 minutes, and a correct password clears the count.
- mailstack's CI stack has no Postbox. `deploy/ci/probe.py` drives the API directly and proves
  criteria 5 to 8, 10, 13, 15, 19, 20 and 23, the API half of 9, 12 with the revoke made by an
  API call and again with `mailctl`, and the closed connection in 16. Criterion 23 uses an
  address no other probe uses. `deploy/ci/compose.yaml` runs the API listener in `ui`.
- Postbox's CI stack (`deploy/ci` in the Postbox repo) has no mailctl; its dovecot reads a
  hand-written users file. It gains the released mailctl admin image, the generated files, and
  the same dovecot authentication config as mailstack's CI, so that Playwright tests in `e2e/`
  prove criteria 1 to 4, the Postbox half of 9, 11, 12, 16 to 18 and 22 against the real API.
  Postbox also gets Go unit tests for its API client and handlers.
- iac: `tasks/verify.yml` checks criterion 20 on the box, and that `mailctl app-password add`
  followed by a revoke leaves no line containing the password in the journal.
- `just check` passes in mailstack and in Postbox.

## Acceptance criteria

App passwords in Postbox:

1. Given Postbox with the account API configured, when a signed-in owner opens Settings, then
   an "App passwords" section shows "No app passwords yet." and a "Create app password" button.
   Given Postbox without `POSTBOX_ACCOUNT_API_URL`, then Settings shows neither "App passwords"
   nor "Change password".
2. Given the owner entered their password in this tab more than 10 minutes ago, when they
   press "Create app password", then Settings asks "Enter your password to create an app
   password." Given a correct password, the form opens with "Name" empty and "Can change mail"
   and "Can send mail" unticked.
3. When the owner enters the name "Claude MCP" and presses "Create" without ticking a box,
   then a password matching `^[a-z]{4}(-[a-z]{4}){3}$` is shown once with "Copy" and "Copy it
   now. It is shown only this once.", and after "Done" the list has a row "Claude MCP", "Read
   only", today's date, "Never". Reloading the page never shows the password again, and no
   request Postbox serves after "Done" contains it.
4. Given a row "Claude MCP", when the owner creates another with the name "claude mcp", then
   the form shows "An app password named "claude mcp" already exists." Given 20 rows, a create
   shows "This mailbox already has 20 app passwords. Revoke one first."

Logins:

5. Given the app password from 3, when a client logs in to IMAP on 993 with the mailbox
   address and that password, then login succeeds and it can list folders, select INBOX, search
   and fetch a message. When it fetches an unread message with `BODY[]`, then the message is
   still unread afterwards, checked with the account password.
6. Given the same login, when it tries each of: `STORE +FLAGS (\Seen)`, `STORE +FLAGS
   (\Deleted)` with `EXPUNGE`, `COPY` to another folder, `MOVE`, `APPEND` to INBOX, `CREATE` of
   a folder, `RENAME` and `DELETE` of a folder, and `SUBSCRIBE` and `UNSUBSCRIBE` of a folder,
   then `COPY`, `MOVE`, `APPEND`, `CREATE`, `RENAME` and `DELETE` are each answered `NO`, and
   the folder list (`LIST`), the subscription list (`LSUB`), and the message count and flags
   of every folder, read with the account password before and after, are identical.
7. Given an app password created with "Can change mail" ticked, then every command in 6
   succeeds.
8. Given the app password from 3, when a client tries `AUTH` on 465 and on 587 with it, then
   the server answers `535`, the same reply as for a wrong password. Given one created with
   "Can send mail", then it authenticates, a message whose envelope sender is the mailbox
   address is accepted, and one whose envelope sender is another mailbox's address is rejected
   as it is for the account password.
9. Given any app password, when it is typed into Postbox's login screen with the right email,
   then Postbox shows "Wrong email or password." and no session is created, also when the
   account has "Require passkey" on. When it is sent as `password` to any account API path,
   then the answer is `403 wrong_password`.
10. Given the container that runs `mailctl serve` is stopped, when clients log in to IMAP with
    the account password and with an app password, then both succeed.
11. Given a successful IMAP login with an app password from address A, then within 5 minutes
    the Postbox list shows that row's "Last used" as that time and A. Given a later successful
    SMTP login with a "Can send mail" password, then within 5 minutes `mailctl app-password
    list` shows `smtp` as its last-used protocol.

Revoking and mailbox state:

12. Given an open IMAP connection in IDLE made with an app password, when the owner revokes it
    in Postbox and confirms "Revoke "Claude MCP"? Apps using it will stop working.", then the
    row disappears, that connection is closed by the server within 1 minute, and a new login
    with that password fails. A login with the account password still succeeds. The same holds
    when the revoke is made with `mailctl app-password revoke`.
13. Given a mailbox with two app passwords, when an admin sets it to `disabled` or to
    `receive-only`, then both fail to log in; when the admin sets it back to `active`, then
    both log in again. When the
    mailbox is removed and a new mailbox with the same address is added, then neither logs in
    and `mailctl app-password list <address>` prints nothing.

Admins:

14. Given a mailbox with two app passwords, when an admin opens its page in the admin UI, then
    an "App passwords" section lists both with "Name", "Access", "Created", "Created by" and
    "Last used", a "Revoke" button each, and "Revoke all". Pressing "Revoke all" shows
    `ok: revoked 2 app passwords of <address>`, and both then fail to log in. No page of the
    admin UI contains a form that creates an app password.
15. On the box, `mailctl app-password add kevin@example.test --name "Test" --send` prints
    `ok: added app password "Test" for kevin@example.test (read and send)`, then `App
    password, shown only now:`, then a password that logs in to IMAP and SMTP. `mailctl
    app-password list kevin@example.test` prints a line containing `Test` and `read and send`.
    `mailctl app-password revoke kevin@example.test "Test"` prints `ok: revoked app password
    "Test" of kevin@example.test`. `mailctl log` shows `apppassword.add` and
    `apppassword.revoke` entries for it with the operator as actor, and no line of the log
    contains the password.

Change password:

16. Given Settings, when the owner fills "Current password", "New password" and "Confirm new
    password" correctly and presses "Change password", then "Password changed." is shown, the
    same browser session can still open the Inbox, the old password fails on IMAP and on SMTP,
    the new one succeeds, and existing app passwords still log in. An IMAP connection in IDLE
    opened with the old password before the change is closed by the server within 1 minute. A
    second browser signed in to the same account is signed out, on its first action more than
    1 minute after the change, with "Your password has changed. Sign in again."
17. Given the same form with "Also revoke all app passwords" ticked, then after the change
    every app password of that mailbox fails to log in and the "App passwords" list shows "No
    app passwords yet."
18. The form shows "Wrong password." for a wrong current password and counts it as a failed
    attempt; "Passwords do not match." when the two new entries differ, without calling the
    API; and "Password must be at least 12 characters." for an 11-character new password. In
    each case the account password is unchanged.

The API:

19. A `POST` to `/v1/app-passwords/list` without the `Authorization` header, or with a wrong
    key, answers `401` with `{"error":"unauthorized"}`, also when the body holds a valid
    address and password. With the right key and a wrong password, an unknown address, or a
    `disabled` mailbox, it answers `403` with `{"error":"wrong_password"}` in all three cases.
20. A `POST` to `/v1/app-passwords/list` with the right key and a valid address and password,
    sent to the admin UI's listener or through the reverse proxy on the admin hostname, does
    not return an `app_passwords` body (the admin UI answers `403`, as for any unauthenticated
    post). From the proxy container, a TCP connection to the API listener's port on the
    serving container fails. `docker ps --format '{{.Ports}}'` shows no host port for the
    serving container.
21. With `MAILCTL_API_LISTEN` unset, `mailctl serve` starts and serves the admin UI as before.
    With it set and `MAILCTL_API_KEY_FILE` unset, `serve` exits with an error that names
    `MAILCTL_API_KEY_FILE`.
22. With the API stopped, Settings shows "App passwords are unavailable right now. Try again
    later." in the "App passwords" section, and reading, composing and sending mail in Postbox
    still work.
23. Given five `POST`s to `/v1/app-passwords/list` with the right key and a wrong password for
    one address within 15 minutes, when a sixth is sent with the correct password, then it
    answers `429` with `{"error":"too_many_attempts"}`. A call for another address with its
    correct password still answers `200`, and an IMAP login for the blocked address with its
    account password still succeeds.

## Decisions

| Decision | Choice | Why | Decided by |
|---|---|---|---|
| First phase | Per-app passwords and a credential for the MCP. Turning off the account password for IMAP and SMTP is deferred. | Smallest useful step that does not block the later one. | user |
| Who creates | Mailbox owners, self-service. Admins create only with `mailctl`. | Self-service is the point of the feature. | user |
| Where owners manage them | Postbox Settings, through a new mailctl API. | Owners already sign in there; no second sign-in on the admin host. | user |
| Password change | In this spec, in Postbox Settings, over the same API. | Owners cannot change their password today, and the API makes it cheap. | user |
| How the MCP connects | IMAP and SMTP directly, with an app password. | Keeps Postbox out of the MCP's path. | user |
| App password in Postbox | Refused. | Postbox treats what it signs in with as the account password: it seals it for passkeys and sends it to the account API. An app password must never take that place. | user |
| Default permissions | Read-only and no sending unless ticked at creation. | Safe default for tools such as the MCP. | user |
| Strictness of read-only | Cannot change anything, including the read flag. Finer options wait for v2. | Simplest rule to explain and enforce. | user |
| What "cannot change" has to mean | The mailbox is provably unchanged. A flag change or expunge that dovecot answers `OK` and ignores is accepted; a subscription change must not take effect either. | Tested on the image: dovecot's ACL ignores these silently and lets subscriptions through. The requirement is the unchanged mailbox, not a particular reply. | user |
| Send-only passwords | Not in v1. | Deferred with the other finer permissions. | user |
| Showing the password | Server-generated, shown once, never again. | Nothing readable is stored. | user |
| Password format | 16 random lower-case letters in four hyphenated groups. | About 75 bits; easy to read and type. | agent default |
| List contents | Name, access, created, last used (time and IP). | Enough to spot an unused or misused password. | user |
| Revoke | Immediate, and closes that password's IMAP connections within 1 minute, by every revoke path. | A revoked tool stops at once. | user (1 minute, every path: agent default) |
| Channel between the admin container and dovecot | Files only. The web-facing container holds nothing that can control dovecot and stays off the `mail` network. If that cannot close connections, the work stops and returns to Kevin. | A dovecot control credential would control all mail. | user |
| A close request while the dovecot side is not running | Kept and carried out later; the revoke's answer does not wait for it. | New logins are already refused; the close is a follow-up. | agent default |
| Password change in Postbox and open connections | Closes every IMAP connection of the mailbox within 1 minute. | People change a password when they suspect a compromise. | user |
| Admin reset, state change and removal, and open connections | Unchanged: they close nothing. | Not asked; see "Open questions". | agent default |
| Wrong passwords on the API | mailctl blocks an address for 15 minutes after 5 wrong passwords in 15 minutes, answering `429 too_many_attempts`. | Postbox's limits do not bind whoever holds the shared key. | user |
| Details of that limit | Postbox's per-address figures; counted per address as sent; cleared by a correct password; kept in memory. | Reveals no addresses, and survives nothing it does not need to. | agent default |
| Revoke needs the password again | No. Creating does. | Revoking only reduces access; it has to be quick. | agent default |
| Account password change and app passwords | They keep working, unless "Also revoke all app passwords" is ticked. | Changing a password must not silently break every app. | user |
| Admin reset and app passwords | Not revoked automatically; "Revoke all" is the explicit step. | Same rule as an owner's own change. | user |
| Disabled or removed mailbox | Disabled blocks them and re-enabling restores them; removal deletes them. | Follows the account password. | user |
| API trust | Internal network only, plus a shared key, plus the mailbox's account password on every call. | A compromised Postbox can act only for accounts whose password it holds. | user |
| Logins and the admin container | Logins never depend on it. | Today's property; mail must outlive a UI outage. | user |
| Last-used delay | Up to 5 minutes. | Price of the row above. | agent default |
| Limit per mailbox | 20. | Bounds the generated files and the list. | agent default |
| Name rules | 1 to 64 characters, unique per mailbox, case ignored. | Names are how revoke identifies one on the command line. | agent default |
| Client username | The normal email address. | Setup looks the same as today. | user |
| Command names | `mailctl app-password add`, `list`, `revoke`, `revoke --all`. | Matches the existing verb style. | agent default |
| Sending with an app password | Same `From:` check, grants and shared rate limit as the account password. | No way around the outbound rules. | user |
| Refusals | Indistinguishable from a wrong password. | Gives an attacker nothing. | user |
| No new container | The API is a second listener in `admin`. | Keeps the stack simple. | user |
| One spec | In mailstack, covering Postbox and iac. | The API is the contract between them. | user |
| Unproven behaviours | Proved in CI first; the work stops if one fails. | Read-only is required, not optional. | user |
| Closing other connections on revoke | Acceptable to close all of the mailbox's IMAP connections. | Dovecot ends sessions per mailbox; clients reconnect on their own. | agent default |
| SMTP connections on revoke | Left open until the client disconnects. | Postfix has no per-login way to end one; the existing documented limit. | agent default |
| Editing permissions | Not possible; revoke and create again. | Fewer states to get wrong. | agent default |
| Admin UI revoke confirmation | None. | Matches the admin UI's other form posts. | agent default |
| API wire format | `POST` with JSON, credentials in the body, bearer key in a header. | Keeps credentials out of URLs and logs. | agent default |
| API error codes | The codes in "The account API"; an unknown address, a mailbox that is not `active`, a wrong password and an app password all answer `403 wrong_password`. | Postbox picks its text from the code; the API gives away nothing about which addresses exist. | agent default |
| How long the API waits | The lock and the watcher together, at most `MAILCTL_APPLY_TIMEOUT`; then `503 unavailable`. Postbox waits 10 seconds for a list and 45 for a change. | A stuck apply must not hang a Settings page, and Postbox must outlast mailctl. | agent default |
| Actor for an owner's own action | `owner:<address>` in the change log and in "Created by". | An admin's sign-in address can also be a mailbox. | agent default |
| Passkeys after a password change | Not re-sealed; each asks for the new password once, as today. | Postbox can seal a password for a passkey only during a sign-in with it. | agent default |
| Shared key | A new SSM parameter, seeded by hand, read from a root-only file. | Same handling as Postbox's passkey key. | agent default |
| Upgrade | A generation without the new files means "no app passwords"; an unset `MAILCTL_API_LISTEN` means the feature is off. | mailctl can be released before iac turns the feature on. | agent default |
| Postbox's CI stack | Gains the released mailctl admin image in place of its hand-written users file. | The Settings flows can only be tested against the real API. | agent default |
| Accepted limits | fail2ban bans a device that keeps trying a revoked password; restoring an old `store.db` revives revoked passwords; a password made with `mailctl` shows in the owner's list; a key holder can block one mailbox's API use. | Each is cheaper to live with than to prevent. | agent default |

## Open questions

- Can the five behaviours under "Proof before build" be done within the constraints? The plan
  answers this first, in CI. Owner: the implementer; a "no" goes to Kevin.
- Once connections can be closed, should an admin reset of a password, and setting a mailbox
  to `disabled`, close them too? This spec leaves both as today, with the `doveadm kick` step
  in the README. Owner: Kevin. It does not block the plan.

## Existing code touched

mailstack:

| File or module | Change |
|---|---|
| `internal/store/store.go` | Extended: new table and operations for app passwords; deletion with the mailbox. |
| `internal/generate/render.go`, `check.go`, `ops.go`, `apply.go` | Extended: render and check the new generated file or files; add, revoke and owner password change as changes. |
| `internal/validate/validate.go` | Extended: name rules. Password rules are reused unchanged. |
| `cmd/mailctl/cli.go` | Extended: the `app-password` command. |
| `cmd/mailctl/serve.go` | Extended: the second listener and its two settings. |
| `internal/web/` | Extended: the "App passwords" section in `templates/mailbox_edit.html` and its two post handlers. The account API's handlers are new and live apart from the admin UI's routes. |
| `deploy/ci/dovecot/dovecot.conf`, `deploy/ci/compose.yaml`, `deploy/ci/probe.py`, `deploy/ci/test.sh` | Extended: the new authentication config, the API listener, and the probes. |
| `images/postfix/watcher.sh` | Extended only if the new generated file needs checking there. |
| `README.md`, `docs/UPGRADING.md` | Extended: "State on disk", "Environment", "Web UI" (which sessions a revoke and an owner's password change now end), a new "Account API" section, and the deploy order. |
| `internal/auth/`, `internal/store/auth.go` | Left alone. Admin sign-in is unrelated. |

Postbox:

| File or module | Change |
|---|---|
| `internal/config/config.go` | Extended: the two settings. |
| `internal/api/settings.go`, `internal/api/api.go` | Extended: browser-facing routes for the two sections; a new client for the account API. |
| `internal/auth/`, `internal/session/`, `internal/store/sessions.go` | Extended: after a password change, store the new password for the current session so it stays signed in. Passkeys are left alone; they keep their existing "Enter your new password." path. |
| `web/src/Settings.svelte`, `web/src/strings.ts`, `web/src/api.ts` | Extended: the two sections and their strings. |
| `docs/specs/postbox.md` | Amended: the non-goals "Changing the account password from inside Postbox" and "Any dependency on `mailctl`..." are narrowed, the "Require passkey" note points at this spec, and the Decisions rows on password change are updated. |
| `deploy/ci/` | Extended: the mailctl admin image, generated files and the dovecot authentication config, replacing the hand-written users file. |
| `e2e/` | Extended: tests for the two sections. |

iac:

| File or module | Change |
|---|---|
| `ansible/roles/mailstack/templates/dovecot/dovecot.conf.j2` | Extended: mirrors the CI dovecot config. |
| `ansible/roles/mailstack/templates/compose.yaml.j2` | Extended: the API listener and key for `admin`, the URL and key for `postbox`, a network path between them that is not the `mail` network, and whatever the plan chooses for the dovecot side of the file channel. |
| `ansible/roles/mailstack/tasks/secrets.yml`, `assert.yml`, `verify.yml` | Extended: the shared key, the admin image floor, and the checks named under "Testing". |
| `ansible/roles/mailstack/templates/mailctl-wrapper.sh.j2` | Extended if needed so that `app-password add` output is not logged. |
| `aws/stacks/mail` (`security.tf` and the SSM parameter declarations) | Extended: the shared key's parameter and its entry in `ssm_reads`. |
| `ansible/roles/mailstack/templates/fail2ban/` | Left alone, provided the failure log lines keep their form. |
| `AGENTS.md` | Extended: the account API and the new owner-facing behaviour. |
