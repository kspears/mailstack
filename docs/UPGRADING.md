# Upgrading

Third-party software is updated by hand, one image at a time, on purpose: a mail server is
not something to let a bot bump. Nothing here follows a floating tag.

## Where the pins live

| Component | Pin | File |
|---|---|---|
| postfix (via Debian) | `debian:trixie-slim` tag and digest | `images/postfix/Dockerfile` |
| unbound (via Debian) | `debian:trixie-slim` tag and digest | `images/unbound/Dockerfile` |
| mailctl build | `golang:<version>-trixie` tag and digest | `images/admin/Dockerfile` |
| mailctl runtime | `gcr.io/distroless/static-debian13` digest (no version tags exist) | `images/admin/Dockerfile` |
| dovecot | `dovecot/dovecot:<version>-root` tag and digest | `deploy/ci/compose.yaml` and the deployment's compose file |
| rspamd | `rspamd/rspamd:<version>` tag and digest | same |
| redis | `redis:<version>-alpine` tag and digest | same |
| test client | `python:<version>-slim` tag and digest | `deploy/ci/compose.yaml` |

The postfix and unbound images upgrade the pinned base and install their packages from
Debian's archive (security updates included) at build time, and release builds use no layer
cache, so each release carries the Debian fixes current when it is tagged. A Debian security
fix therefore reaches the stack through a new release even when the base digest has not
moved. The flip side: every Debian package in them floats with the archive, so a local or CI
build on another day is not the released image, and a release cannot be rebuilt byte for
byte. Release images are built once, tagged, and deployed by tag; do not rebuild a tag to
"refresh" it, and do not prune old tags from GHCR, since rollback depends on them.

The two Debian-based images pin the same `debian:trixie-slim` digest and move together:
that is one change, the exception to "one pin at a time" below. unbound's DNSSEC root trust
anchor comes from Debian's `dns-root-data` and is fixed when the image is built, so a root
key rollover reaches the stack only through a new image; when IANA announces one, cut a
release before the old key is retired.

Every pin is written `image:tag@sha256:...`. The tag says what was meant; the digest is what
runs. When they disagree, the digest wins.

## Getting a digest

```
docker buildx imagetools inspect dovecot/dovecot:2.4.5-root
```

Use the top-level `Digest:` line (the multi-arch index), and check that both
`linux/amd64` and `linux/arm64` appear in the platform list. Pinning a single-platform
manifest breaks the other architecture.

## Procedure, one image at a time

Never move two pins in one change; when the test fails you need to know which one did it.

1. **Read the release notes** for every version between the current pin and the target,
   not just the last one.
   - Debian and postfix: <https://www.postfix.org/announcements.html> and the Debian
     package changelog linked from <https://tracker.debian.org/pkg/postfix>.
   - unbound: <https://nlnetlabs.nl/projects/unbound/download/> and
     <https://tracker.debian.org/pkg/unbound>.
   - dovecot: <https://github.com/dovecot/core/releases> and
     <https://doc.dovecot.org/> (the "Upgrading" and "Settings changes" pages for the 2.4 series).
   - rspamd: <https://github.com/rspamd/rspamd/blob/master/ChangeLog> and
     <https://rspamd.com/announce/>.
   - redis: <https://github.com/redis/redis/releases>.
   - Go and distroless: <https://go.dev/doc/devel/release> and
     <https://github.com/GoogleContainerTools/distroless/releases>.
2. **Change the one pin**: tag and digest together, in every file that names that image.
3. **Run `deploy/ci/test.sh`.** It builds both images, brings up the reference stack, and
   proves delivery, IMAPS login, spam filing, open-relay refusal, unknown-recipient
   refusal and forged-sender refusal. A dovecot or rspamd config setting that the new
   version renamed or dropped fails here, not in production.
4. **Apply** on a rehearsal box first when one exists; otherwise in a quiet window.
   Pull the new image, then recreate only that service:
   `docker compose pull <service> && docker compose up -d <service>`.
5. **Verify** on the live stack:
   - `docker compose ps` shows every service running, with no restart loop.
   - Send yourself a message from outside and read it over IMAPS.
   - Send one out through the relay and confirm it arrives.
   - Check the logs of the service you changed for new warnings (`docker compose logs --since 10m <service>`).
   - For postfix, `mailctl` changes still apply: make a throwaway alias and remove it; the
     `ok:` line proves the watcher round trip.
   - For dovecot, confirm an existing message still opens (encrypted and compressed
     mail is where a format change would show).
   - For rspamd, confirm a known spam sample still lands in Junk, and that the
     thresholds (`reject 15`, `add_header 6`, `greylist 4`) read back from `rspamadm configdump actions`.
6. **Roll back** by putting the previous tag and digest back and recreating the service.
   Keep the old line in the commit message so it is one copy away. Redis and rspamd data
   forward-migrate rarely; read the release notes for that before assuming a downgrade is
   clean.

### Debian security fixes in postfix and unbound

When the image scan in kspears/iac reports fixable Debian CVEs in these two images and the
base digest has not moved, no pin changes here: tag a release, then move the two image pins
in kspears/iac (`ansible/roles/mailstack/defaults/main/core.yml`) and do steps 4 and 5.

## Dovecot: storage version

`dovecot_storage_version` in `dovecot.conf` is the on-disk format dovecot writes.
**Keep it at the oldest version you might roll back to.** An upgrade that moves it forward
can write indexes and mail files the previous version cannot read, which turns a rollback
into a restore from backup. Raise it deliberately, in its own change, only after the old
version can no longer be a rollback target. `dovecot_config_version` is separate: it
selects the defaults the configuration was written against, and new versions still accept
older values.

Mail is encrypted with a site key pair (`crypt_global_*`). Back up the private key
with the mail; without it every stored message is unreadable.

## App passwords (mailctl 0.6.0)

mailctl 0.6.0 adds app passwords and the account API. Deploy in this order:

1. **The mailctl (admin) image.** With `MAILCTL_API_LISTEN` unset and no app passwords it
   behaves as before. Its first change writes the 20 app-password slot files
   (`dovecot/app/`); run `mailctl apply` once after the upgrade so the current generation has
   them before dovecot is told to read them.
2. **The Postbox image with the app-password form check.** Postbox refuses a password of the
   app-password form at sign-in; that check is what keeps app passwords out of webmail. Never
   run a Postbox older than that while dovecot accepts app passwords.
3. **Dovecot's configuration, the account network and the API key** (the iac role). Only
   now do app passwords log in.

Rolling the admin image back below 0.6.0 works: an older mailctl opens the store (now at
schema version 3) and ignores its app passwords. Its changes write no slot files, so every
app password stops logging in until mailctl is 0.6.0 again. Dovecot's configuration can
stay: missing slot files leave account logins as they are. After rolling forward, run `mailctl apply` to publish the app passwords again.
From 0.6.0 on, mailctl refuses a store at a schema version newer than it knows, so the next
rollback across a schema change fails loudly instead.

"Cannot delete" depends on four settings in dovecot's configuration: `acl` in
`mail_plugins`, `acl_driver = vfile`, `acl_globals_only = yes`, and the
`acl group-override=nodelete { rights = lrwsipk }` entry. It fails open and silently: without
any one of them a no-delete app password has full rights. A dovecot upgrade that renames any
of them must be checked against the no-delete probe in `deploy/ci/test.sh`.

## Daily triage (mailctl 0.8.0)

mailctl 0.8.0 moves the store to schema version 5. An older mailctl refuses that store, so rolling
back needs the `store.db` from before the upgrade and loses later account changes: take a backup
first. The triage calls stay off until `MAILCTL_TRIAGE_KEY_FILE` is set.

## Triage history (mailctl 0.9.0)

mailctl 0.9.0 moves the store to schema version 6, which adds the list of daily triage runs and
changes no account. Rolling back works as for 0.8.0, so take a backup first.

## Cleanup instructions in the store (mailctl 0.10.0)

mailctl 0.10.0 moves the store to schema version 7, which adds each mailbox's cleanup instructions.
Rolling back works as for 0.8.0, so take a backup first; instructions saved since are lost,
and triage follows the flagged message in the mailbox again.

Upgrade mailctl first, then Postbox and postbox-mcp straight after. Until a postbox-mcp that reads them
there is running, the instructions box in the admin UI changes nothing. An older mailctl under a newer
postbox-mcp is safe: instructions stay in the mailbox, put in force by a flag.

That postbox-mcp copies the instructions a mailbox already had, unless some were saved in the admin UI
or in Postbox first. For a mailbox whose triage is on it does so at its start. For one whose triage is
off, have its owner's Claude call `get_instructions` once, or the page says that nothing is saved and
the first save takes the old text's place (which stays in the mailbox, unused).
