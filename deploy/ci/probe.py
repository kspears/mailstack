"""Test client for deploy/ci/test.sh. Runs on the compose network, so postfix sees an
untrusted client exactly as it would see the internet. Each subcommand exits non-zero on
failure and prints one line on success."""

import base64
import hashlib
import imaplib
import json
import os
import re
import smtplib
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from email.message import EmailMessage

SMTP = "postfix"
IMAP = "dovecot"
EXTERNAL = "bob@example.org"

# The test certificate is self-signed: trust exactly that file. The hostname is not checked
# because the stack is reached by service name (postfix, dovecot), not by the certificate's.
TLS = ssl.create_default_context(cafile="/ca.crt")
TLS.check_hostname = False


def fail(msg):
    print(f"FAIL: {msg}")
    sys.exit(1)


def message(sender, rcpt, subject, body, extra=None):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"] = sender, rcpt, subject
    for k, v in (extra or {}).items():
        m[k] = v
    m.set_content(body)
    return m


def wait(*targets):
    """Block until every host:port accepts a TCP connection."""
    for t in targets:
        host, port = t.rsplit(":", 1)
        for _ in range(90):
            try:
                socket.create_connection((host, int(port)), timeout=2).close()
                break
            except OSError:
                time.sleep(1)
        else:
            fail(f"{t} never came up")
    print("up")


def deliver(rcpt, subject, body, spam=False):
    """Deliver from outside on port 25. Postscreen holds first-time clients for its greet wait."""
    extra = {"X-CI-Spam-Probe": "1"} if spam else None
    with smtplib.SMTP(SMTP, 25, timeout=60) as s:
        s.send_message(message(EXTERNAL, rcpt, subject, body, extra))
    print(f"delivered to {rcpt}")


def fetch(user, password, subject, body, folder="INBOX"):
    """Poll IMAPS until the message is in the folder, then check its body."""
    deadline = time.time() + 60
    while time.time() < deadline:
        with imaplib.IMAP4_SSL(IMAP, 993, ssl_context=TLS) as imap:
            imap.login(user, password)
            if imap.select(folder, readonly=True)[0] == "OK":
                _, ids = imap.search(None, "SUBJECT", f'"{subject}"')
                if ids[0]:
                    _, data = imap.fetch(ids[0].split()[0], "(RFC822)")
                    if body.encode() not in data[0][1]:
                        fail(f"message in {folder} has the wrong body")
                    print(f"found '{subject}' in {folder}")
                    return
        time.sleep(1)
    fail(f"'{subject}' never arrived in {folder}")


def absent(user, password, subject, folder="INBOX"):
    with imaplib.IMAP4_SSL(IMAP, 993, ssl_context=TLS) as imap:
        imap.login(user, password)
        imap.select(folder, readonly=True)
        _, ids = imap.search(None, "SUBJECT", f'"{subject}"')
        if ids[0]:
            fail(f"'{subject}' is in {folder} but should not be")
    print(f"'{subject}' is not in {folder}")


def relay_denied():
    with smtplib.SMTP(SMTP, 25, timeout=60) as s:
        s.ehlo()
        if s.has_extn("auth"):
            fail("port 25 advertises AUTH")
        code, _ = s.mail(EXTERNAL)
        if code != 250:
            fail(f"MAIL FROM refused unexpectedly ({code})")
        code, resp = s.rcpt("someone@example.org")
        if not 500 <= code < 600:
            fail(f"relay to example.org answered {code}, want 5xx")
    print(f"relay refused ({code}), no AUTH offered on 25")


def unknown_recipient():
    with smtplib.SMTP(SMTP, 25, timeout=60) as s:
        s.ehlo()
        s.mail(EXTERNAL)
        code, resp = s.rcpt("nobody@example.test")
        if not 500 <= code < 600:
            fail(f"unknown recipient answered {code}, want 5xx")
    print(f"unknown recipient refused ({code})")


def forged_sender(user, password):
    """Authenticated on 587, but claiming to be someone the login does not own."""
    with smtplib.SMTP(SMTP, 587, timeout=60) as s:
        s.starttls(context=TLS)
        s.login(user, password)
        code, resp = s.mail("mallory@example.test")
        if code == 250:
            code, resp = s.rcpt(EXTERNAL)
        if not 500 <= code < 600:
            fail(f"forged sender answered {code}, want 5xx")
    print(f"forged sender refused ({code})")


def submission_ok(user, password):
    """The legitimate counterpart of forged_sender, so a refusal cannot be a broken stack."""
    with smtplib.SMTP_SSL(SMTP, 465, timeout=60, context=TLS) as s:
        s.login(user, password)
        code, resp = s.mail(user)
        if code != 250:
            fail(f"own sender refused on 465 ({code} {resp!r})")
        code, resp = s.rcpt(user)
        if code != 250:
            fail(f"local recipient refused on 465 ({code} {resp!r})")
    print("own sender accepted on 465")


def auth_needs_tls(user, password):
    with smtplib.SMTP(SMTP, 587, timeout=60) as s:
        s.ehlo()
        if s.has_extn("auth"):
            fail("587 offers AUTH before STARTTLS")
    print("587 offers no AUTH before STARTTLS")


def move(user, password, subject, source, dest):
    """Move a message between folders the way a mail client does: copy, flag, expunge."""
    with imaplib.IMAP4_SSL(IMAP, 993, ssl_context=TLS) as imap:
        imap.login(user, password)
        if imap.select(source)[0] != "OK":
            fail(f"cannot open {source}")
        _, ids = imap.search(None, "SUBJECT", f'"{subject}"')
        if not ids[0]:
            fail(f"'{subject}' is not in {source}")
        num = ids[0].split()[0]
        if imap.copy(num, dest)[0] != "OK":
            fail(f"copy to {dest} failed")
        imap.store(num, "+FLAGS", "\\Deleted")
        imap.expunge()
    print(f"moved '{subject}' from {source} to {dest}")


def controller(path):
    """GET from rspamd's controller; the password is mounted into this container."""
    with open("/rspamd-controller-password") as f:
        password = f.read().strip()
    req = urllib.request.Request(f"http://rspamd:11334{path}", headers={"Password": password})
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.load(resp)


def learned(cls):
    """How many messages rspamd's classifier has learned in class 'spam' or 'ham'."""
    for statfile in controller("/stat")["statfiles"]:
        if statfile["class"] == cls:
            return statfile["revision"]
    fail(f"rspamd reports no {cls} statfile")


def show_learned(cls):
    print(learned(cls))


def wait_learned(cls, want):
    """Block until rspamd has learned at least `want` messages of the class."""
    deadline = time.time() + 30
    while time.time() < deadline:
        if learned(cls) >= int(want):
            print(f"rspamd has learned {want} as {cls}")
            return
        time.sleep(1)
    fail(f"rspamd never reached {want} learned as {cls} (is at {learned(cls)})")


# --- App passwords --------------------------------------------------------------------------

# imaplib knows neither MOVE nor that UID MOVE is allowed in the selected state.
imaplib.Commands.setdefault("MOVE", ("SELECTED",))


def ssha256(*passwords):
    """Print one dovecot {SSHA256} hash per password: base64(sha256(password + salt) + salt)."""
    for pw in passwords:
        salt = os.urandom(16)
        digest = hashlib.sha256(pw.encode() + salt).digest()
        print("{SSHA256}" + base64.b64encode(digest + salt).decode())


def imap_session(user, password):
    imap = imaplib.IMAP4_SSL(IMAP, 993, ssl_context=TLS)
    imap.login(user, password)
    return imap


def login_ok(user, password):
    with imap_session(user, password):
        pass
    print(f"IMAP login accepted for {user}")


def login_fails(user, password):
    imap = imaplib.IMAP4_SSL(IMAP, 993, ssl_context=TLS)
    try:
        imap.login(user, password)
    except imaplib.IMAP4.error:
        # LOGOUT, as a mail client does, so dovecot writes its one failed-login line now.
        imap.logout()
        print(f"IMAP login refused for {user}")
        return
    imap.logout()
    fail(f"IMAP login accepted for {user}, want refused")


def smtp_login(port, user, password):
    """Log in to submission on 465 or 587; returns the SMTP code of the AUTH reply."""
    if port == 465:
        s = smtplib.SMTP_SSL(SMTP, 465, timeout=60, context=TLS)
    else:
        s = smtplib.SMTP(SMTP, 587, timeout=60)
        s.starttls(context=TLS)
    with s:
        try:
            code, _ = s.login(user, password)
        except smtplib.SMTPAuthenticationError as e:
            return e.smtp_code
    return code


def smtp_ok(user, password):
    for port in (465, 587):
        code = smtp_login(port, user, password)
        if code != 235:
            fail(f"AUTH on {port} answered {code}, want 235")
    print(f"AUTH accepted on 465 and 587 for {user}")


def smtp_refused(user, password):
    for port in (465, 587):
        code = smtp_login(port, user, password)
        if code != 535:
            fail(f"AUTH on {port} answered {code}, want 535 (the wrong-password reply)")
    print(f"AUTH refused with 535 on 465 and 587 for {user}")


def expect(what, typ, want):
    if typ != want:
        fail(f"{what} answered {typ}, want {want}")


def folders(imap):
    _, lines = imap.list('""', "*")
    names = set()
    for line in lines:
        name = line.decode().rsplit(' "/" ', 1)[1]
        names.add(name.strip('"'))
    return names


def snapshot(imap, names, tok):
    """{folder: {subject: flags}} of this run's messages, read without changing anything."""
    out = {}
    for name in names:
        expect(f"EXAMINE {name}", imap.select(name, readonly=True)[0], "OK")
        _, ids = imap.search(None, "SUBJECT", f'"{tok}"')
        msgs = {}
        for num in ids[0].split():
            _, data = imap.fetch(num, "(FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT)])")
            meta, header = data[0]
            flags = set(re.search(rb"FLAGS \(([^)]*)\)", meta).group(1).decode().split())
            subject = header.decode().split(":", 1)[1].strip()
            msgs[subject] = flags
        out[name] = msgs
    return out


def find(imap, subject):
    """The sequence number and UID of the one message with this subject in the open folder."""
    _, ids = imap.search(None, "SUBJECT", f'"{subject}"')
    nums = ids[0].split()
    if len(nums) != 1:
        fail(f"want one message '{subject}', found {len(nums)}")
    _, data = imap.fetch(nums[0], "(UID)")
    return nums[0], re.search(rb"UID (\d+)", data[0]).group(1)


def add(imap, folder, subject, flags=None):
    msg = message(EXTERNAL, "app@example.test", subject, "app password proof").as_bytes()
    typ, _ = imap.append(folder, flags, None, msg)
    return typ


def permanentflags(imap):
    return imap.response("PERMANENTFLAGS")[1][0].decode()


def nodelete(user, account_pw, app_pw, tok, *folder_kinds):
    """An app password without "Can delete mail" removes nothing, and gets the replies the
    spec's "What a no-delete password sees" table lists. folder_kinds picks from inbox,
    special (Archive), nested and app-made (a folder the app password created itself)."""
    names = {"inbox": "INBOX", "special": "Archive", "nested": f"{tok}/Nested", "app-made": f"{tok}-app"}
    run = [names[k] for k in folder_kinds]
    acct = imap_session(user, account_pw)
    app = imap_session(user, app_pw)
    for f in (tok, f"{tok}/Nested", f"{tok}-victim"):
        expect(f"account CREATE {f}", acct.create(f)[0], "OK")
    expect("app CREATE of its own folder", app.create(f"{tok}-app")[0], "OK")
    for f in run:
        for kind in ("store", "pre", "move", "copy"):
            expect(f"account APPEND to {f}", add(acct, f, f"{tok}-{f}-{kind}"), "OK")
        acct.select(f)
        num, _ = find(acct, f"{tok}-{f}-pre")
        expect("account STORE \\Deleted", acct.store(num, "+FLAGS", "(\\Deleted)")[0], "OK")
        acct.unselect()  # not CLOSE, which would expunge it
    watched = run + ["Drafts", "Trash"]
    before = snapshot(acct, watched, tok)
    folders_before = folders(acct)

    for f in run:
        expect(f"app SELECT {f}", app.select(f)[0], "OK")
        pf = permanentflags(app)
        if "\\Deleted" in pf or "\\Seen" not in pf:
            fail(f"PERMANENTFLAGS in {f} is {pf}, want \\Seen and no \\Deleted")
        num, _ = find(app, f"{tok}-{f}-store")
        expect("app FETCH", app.fetch(num, "(BODY[])")[0], "OK")
        expect("app STORE \\Flagged", app.store(num, "+FLAGS", "(\\Flagged)")[0], "OK")
        expect("app STORE -\\Seen", app.store(num, "-FLAGS", "(\\Seen)")[0], "OK")
        expect("app STORE \\Deleted", app.store(num, "+FLAGS", "(\\Deleted)")[0], "OK")
        expect("app EXPUNGE", app.expunge()[0], "OK")
        _, pre_uid = find(app, f"{tok}-{f}-pre")
        expect("app UID EXPUNGE", app.uid("EXPUNGE", pre_uid)[0], "OK")
        num, _ = find(app, f"{tok}-{f}-copy")
        expect("app COPY", app.copy(num, "Drafts")[0], "OK")
        num, _ = find(app, f"{tok}-{f}-move")
        expect("app MOVE", app._simple_command("MOVE", num, "Trash")[0], "NO")
        expect("app APPEND with \\Deleted", add(app, f, f"{tok}-{f}-appended", "(\\Deleted)"), "OK")
        expect("app CLOSE", app.close()[0], "OK")
    for f, verb, args in (
        (f"{tok}-victim", "RENAME", (f"{tok}-renamed",)),
        (f"{tok}-victim", "DELETE", ()),
        (f"{tok}/Nested", "DELETE", ()),
        (f"{tok}-app", "RENAME", (f"{tok}-app2",)),
        (f"{tok}-app", "DELETE", ()),
    ):
        typ = app.rename(f, *args)[0] if verb == "RENAME" else app.delete(f)[0]
        expect(f"app {verb} {f}", typ, "NO")
    # Logout is the last chance to expunge: select a folder with a \Deleted message and leave.
    app.select(run[0])
    app.logout()
    time.sleep(1)

    after = snapshot(acct, watched, tok)
    missing = folders_before - folders(acct)
    if missing:
        fail(f"folders gone after the no-delete session: {missing}")
    for f in run:
        for subject, flags in before[f].items():
            if subject not in after[f]:
                fail(f"'{subject}' is gone from {f}")
        if "\\Deleted" not in after[f][f"{tok}-{f}-pre"]:
            fail(f"the account's \\Deleted flag on '{tok}-{f}-pre' was lost")
        stored = after[f][f"{tok}-{f}-store"]
        if "\\Flagged" not in stored or "\\Deleted" in stored or "\\Seen" in stored:
            fail(f"flags on '{tok}-{f}-store' are {stored}, want \\Flagged without \\Seen or \\Deleted")
        appended = after[f].get(f"{tok}-{f}-appended")
        if appended is None or "\\Deleted" in appended:
            fail(f"appended message in {f}: {appended}, want saved without \\Deleted")
        if f"{tok}-{f}-copy" not in after["Drafts"]:
            fail(f"the copy from {f} did not reach Drafts")
        if f"{tok}-{f}-move" in after["Trash"]:
            fail(f"the refused MOVE from {f} still copied into Trash")
    acct.logout()
    print(f"no-delete: nothing removed in {', '.join(run)}; replies as specified")


def candelete(user, account_pw, app_pw, tok):
    """An app password with "Can delete mail" keeps every right; each expunge variant runs
    against its own freshly flagged message."""
    acct = imap_session(user, account_pw)
    for kind in ("expunge", "uid", "move", "close"):
        expect("account APPEND", add(acct, "INBOX", f"{tok}-{kind}"), "OK")
    for f in (f"{tok}-victim", f"{tok}-ren"):
        expect(f"account CREATE {f}", acct.create(f)[0], "OK")

    with imap_session(user, app_pw) as app:
        expect("app SELECT", app.select("INBOX")[0], "OK")
        if "\\Deleted" not in permanentflags(app):
            fail(f"PERMANENTFLAGS is {permanentflags(app)}, want \\Deleted")
        num, _ = find(app, f"{tok}-expunge")
        expect("STORE \\Deleted", app.store(num, "+FLAGS", "(\\Deleted)")[0], "OK")
        expect("EXPUNGE", app.expunge()[0], "OK")
        num, uid = find(app, f"{tok}-uid")
        expect("STORE \\Deleted", app.store(num, "+FLAGS", "(\\Deleted)")[0], "OK")
        expect("UID EXPUNGE", app.uid("EXPUNGE", uid)[0], "OK")
        num, _ = find(app, f"{tok}-move")
        expect("MOVE", app._simple_command("MOVE", num, "Trash")[0], "OK")
        num, _ = find(app, f"{tok}-close")
        expect("STORE \\Deleted", app.store(num, "+FLAGS", "(\\Deleted)")[0], "OK")
        expect("CLOSE", app.close()[0], "OK")
        expect("DELETE folder", app.delete(f"{tok}-victim")[0], "OK")
        expect("RENAME folder", app.rename(f"{tok}-ren", f"{tok}-ren2")[0], "OK")

    after = snapshot(acct, ["INBOX", "Trash"], tok)
    if after["INBOX"]:
        fail(f"still in INBOX after deleting: {sorted(after['INBOX'])}")
    if f"{tok}-move" not in after["Trash"]:
        fail("the moved message is not in Trash")
    names = folders(acct)
    if f"{tok}-victim" in names or f"{tok}-ren2" not in names:
        fail("folder delete or rename did not take effect")
    acct.logout()
    print("can-delete: every delete, expunge, move, folder delete and rename took effect")


def log_matches(service, user, want="1"):
    """Read a container log on stdin and require at least `want` failed-login lines for this
    user, in the form the iac fail2ban filter matches."""
    patterns = {
        "dovecot": r"imap-login: (?:Info|Warning): (?:Login aborted|Disconnected|Aborted login)[^(]*"
        r"\(auth failed, \d+ attempts? in \d+ secs\) \(auth_failed\): user=<"
        + re.escape(user)
        + r">, method=\S+, rip=[\d.]+, lip=\S+, (?:\S+, )*session=<[^>]*>$",
        "postfix": r"postfix/\S+/smtpd\[\d+\]: warning: [^\s\[\]]+\[[\d.]+\]: SASL \S+ "
        r"authentication failed: .*sasl_username=" + re.escape(user) + r"$",
    }
    pattern = re.compile(patterns[service])
    hits = [line for line in sys.stdin.read().splitlines() if pattern.search(line)]
    if len(hits) < int(want):
        fail(f"{len(hits)} {service} failed-login lines for {user} in the fail2ban form, want {want}")
    print(f"{service}: {len(hits)} failed-login line(s) for {user} in the fail2ban form")


# The account API listens only on the ui container's address on the internal account network.
API = "http://10.254.78.10:8081"


# The proxy serves its own CA's certificate. not_api only reads what comes back, so it does
# not verify it, as webprobe.py does not.
PROXY_TLS = ssl.create_default_context()
PROXY_TLS.check_hostname = False
PROXY_TLS.verify_mode = ssl.CERT_NONE


def api_post(url, body, auth="key"):
    """POST a JSON body; auth is "key" (the shared key), "wrong" (a random one) or "none"."""
    headers = {"Content-Type": "application/json"}
    if auth == "key":
        with open("/account-api-key") as f:
            headers["Authorization"] = "Bearer " + f.read().strip()
    elif auth == "wrong":
        headers["Authorization"] = "Bearer " + base64.b64encode(os.urandom(32)).decode()
    req = urllib.request.Request(url, data=body.encode(), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=60, context=PROXY_TLS) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def api(want, path, body, auth="key"):
    """Call the account API, require the status, and print the reply body."""
    status, text = api_post(API + path, body, auth)
    if status != int(want):
        # To stderr: the caller captures stdout.
        print(f"FAIL: {path}: {status} {text.strip()}, want {want}", file=sys.stderr)
        sys.exit(1)
    print(text.strip())


def not_api(url, user, password):
    """A call with the right key and password, sent somewhere other than the API, must not
    be answered by it."""
    status, text = api_post(url, json.dumps({"address": user, "password": password}))
    if "app_passwords" in text:
        fail(f"{url} answered as the account API: {status} {text.strip()}")
    print(f"{url}: {status}, not the account API")


def tcp_refused(host, port):
    try:
        socket.create_connection((host, int(port)), timeout=3).close()
    except OSError as e:
        print(f"no connection to {host}:{port} ({e.__class__.__name__})")
        return
    fail(f"connected to {host}:{port}")


def main():
    cmd, args = sys.argv[1], sys.argv[2:]
    funcs = {
        "wait": wait,
        "deliver": lambda r, s, b, *rest: deliver(r, s, b, bool(rest)),
        "fetch": fetch,
        "absent": absent,
        "relay-denied": relay_denied,
        "unknown-recipient": unknown_recipient,
        "forged-sender": forged_sender,
        "submission-ok": submission_ok,
        "auth-needs-tls": auth_needs_tls,
        "move": move,
        "learned": show_learned,
        "wait-learned": wait_learned,
        "ssha256": ssha256,
        "login-ok": login_ok,
        "login-fails": login_fails,
        "smtp-ok": smtp_ok,
        "smtp-refused": smtp_refused,
        "nodelete": nodelete,
        "candelete": candelete,
        "log-matches": log_matches,
        "api": api,
        "not-api": not_api,
        "tcp-refused": tcp_refused,
    }
    if cmd not in funcs:
        fail(f"unknown command {cmd}")
    try:
        funcs[cmd](*args)
    except (smtplib.SMTPException, imaplib.IMAP4.error, OSError, KeyError, ValueError) as e:
        fail(f"{cmd}: {e!r}")


main()
