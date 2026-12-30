#!/usr/bin/env bash
# Integration test: brings up the reference stack and drives it the way users and the
# internet would. Needs docker with compose v2 and openssl on the host. Run from anywhere:
#   deploy/ci/test.sh
set -euo pipefail

cd "$(dirname "$0")"
export COMPOSE_PROGRESS=quiet

PASSWORD="ci-test-password-$(openssl rand -hex 6)"
KEYS=.keys

cleanup() {
	status=$?
	if [ "$status" -ne 0 ] || [ -n "${CI_SHOW_LOGS:-}" ]; then
		echo "--- container logs ---" >&2
		docker compose --profile tools logs --no-color --tail 200 >&2 || true
	fi
	docker compose --profile tools down -v --remove-orphans >/dev/null 2>&1 || true
	rm -r "$KEYS" || true
	exit "$status"
}
trap cleanup EXIT

step() { printf '\n== %s\n' "$*"; }

mailctl() { docker compose run --rm -T admin "$@"; }
probe() { docker compose run --rm -T --no-deps probe "$@"; }

# Succeeds only if mailctl printed an "ok:" line. Passwords arrive as two stdin lines.
expect_ok() {
	local out
	out=$("$@") || { echo "FAIL: '$*' exited non-zero: $out"; return 1; }
	case "$out" in
		ok:*) echo "$out" ;;
		*) echo "FAIL: '$*' printed: $out"; return 1 ;;
	esac
}

step "build images"
# Pull the images that are not built here while the build runs.
docker compose --profile tools pull --ignore-buildable --quiet &
docker compose --profile tools build --quiet
wait

step "generate throwaway TLS, mail-encryption, rspamd controller and account API keys"
mkdir -p "$KEYS/tls" "$KEYS/mail_crypt" "$KEYS/rspamd" "$KEYS/account-api"
openssl rand -base64 32 >"$KEYS/account-api/key"
openssl rand -base64 32 >"$KEYS/account-api/triage-key"
# The controller password is shared by rspamd (config include), dovecot (`mailctl learn`) and the
# probe (which reads /stat). It lives only in this throwaway directory.
CONTROLLER_PASSWORD=$(openssl rand -hex 16)
printf '%s' "$CONTROLLER_PASSWORD" >"$KEYS/rspamd/controller-password"
printf 'password = "%s";\nenable_password = "%s";\n' "$CONTROLLER_PASSWORD" "$CONTROLLER_PASSWORD" >"$KEYS/rspamd/controller.inc"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
	-subj /CN=mail.example.test -addext subjectAltName=DNS:mail.example.test \
	-keyout "$KEYS/tls/tls.key" -out "$KEYS/tls/tls.crt" 2>/dev/null
# dovecot requires PKCS#8 ("BEGIN PRIVATE KEY"); a bare `ecparam -genkey` emits "EC PRIVATE KEY".
openssl ecparam -name prime256v1 -genkey -noout | openssl pkey -out "$KEYS/mail_crypt/ecprivkey.pem"
openssl pkey -in "$KEYS/mail_crypt/ecprivkey.pem" -pubout -out "$KEYS/mail_crypt/ecpubkey.pem"
# Throwaway keys, and the mail user (uid 5000) must be able to read the private one.
chmod -R a+rX "$KEYS"
chmod a+r "$KEYS"/*/*

step "bootstrap: first generation, written without a watcher (none is running yet)"
expect_ok docker compose run --rm -T -e MAILCTL_WATCHER=off admin domain add example.test

step "start the stack"
docker compose up -d --wait --wait-timeout 120 redis unbound rspamd
docker compose up -d dovecot postfix
probe wait postfix:25 postfix:465 postfix:587 dovecot:993 dovecot:24 dovecot:12345 rspamd:11332

step "the postfix watcher keeps its heartbeat fresh"
beat() { docker compose exec -T postfix stat -c %Y /data/mailstack/watcher/heartbeat; }
first=$(beat) || { echo "FAIL: no watcher heartbeat"; exit 1; }
sleep 3
[ "$(beat)" -gt "$first" ] || { echo "FAIL: the watcher heartbeat did not move in 3 seconds"; exit 1; }
echo "heartbeat: moving"

step "mailctl changes go through the real watcher: pending -> status -> current -> reload"
printf '%s\n%s\n' "$PASSWORD" "$PASSWORD" | expect_ok mailctl mailbox add alice@example.test --name Alice
expect_ok mailctl alias add info@example.test alice@example.test

step "deliver to the alias from outside, read it back over IMAPS"
subject="ci-$(openssl rand -hex 4)"
probe deliver info@example.test "$subject" "hello from the integration test"
probe fetch alice@example.test "$PASSWORD" "$subject" "hello from the integration test"

step "spam goes to Junk (rspamd add_header -> X-Spam -> dovecot Sieve)"
spam="ci-spam-$(openssl rand -hex 4)"
probe deliver alice@example.test "$spam" "buy things" spam
probe fetch alice@example.test "$PASSWORD" "$spam" "buy things" Junk
probe absent alice@example.test "$PASSWORD" "$spam" INBOX
# The status page reads delivery times from this folder, so pin its name on disk.
docker compose exec -T dovecot sh -c 'find /var/vmail/example.test/alice/Maildir/.Junk/new /var/vmail/example.test/alice/Maildir/.Junk/cur -type f 2>/dev/null; true' | grep -q . ||
	{ echo "FAIL: spam is not under Maildir/.Junk"; exit 1; }

step "moving mail into Junk trains rspamd as spam, and back out as ham (IMAPSieve -> mailctl learn)"
# Bayes refuses messages with too few tokens, so the body has to be a real paragraph.
train="ci-train-$(openssl rand -hex 4)"
body="The quarterly planning meeting covers the garden fence repairs, the invoice for the new bicycle shed, \
and the schedule for painting the hallway. Please bring the surveyor's drawings, the blue folder with the \
council letters, and a list of questions about the drainage work along the northern boundary of the field."
probe deliver alice@example.test "$train" "$body"
probe fetch alice@example.test "$PASSWORD" "$train" "garden fence repairs"
spam_before=$(probe learned spam)
probe move alice@example.test "$PASSWORD" "$train" INBOX Junk
probe wait-learned spam $((spam_before + 1))
ham_before=$(probe learned ham)
probe move alice@example.test "$PASSWORD" "$train" Junk INBOX
probe wait-learned ham $((ham_before + 1))

step "postfix and dovecot see only the generated files, and postfix writes only watcher/"
# Neither container may read the account store or the DKIM keys, or change what mailctl published.
docker compose exec -T postfix sh -c '
	[ ! -e /data/mailstack/store.db ] && [ ! -e /data/mailstack/dkim ] || { echo "FAIL: postfix sees store.db or dkim"; exit 1; }
	if touch /data/mailstack/generations/probe 2>/dev/null; then echo "FAIL: postfix can write generations"; exit 1; fi
	touch /data/mailstack/watcher/.probe && rm /data/mailstack/watcher/.probe || { echo "FAIL: postfix cannot write watcher"; exit 1; }
	echo "postfix: generations read-only, watcher writable, no store.db"'
# postfix and rspamd resolve through the stack's own unbound: the name exists only there.
for svc in postfix rspamd; do
	got=$(docker compose exec -T "$svc" getent ahostsv4 probe.unbound.test | awk 'NR==1 {print $1}')
	[ "$got" = 192.0.2.53 ] || { echo "FAIL: $svc does not resolve through unbound (got '$got')"; exit 1; }
	echo "$svc: resolves through unbound"
done
docker compose exec -T dovecot sh -c '
	[ ! -e /data/mailstack/store.db ] && [ ! -e /data/mailstack/watcher ] || { echo "FAIL: dovecot sees more than generations"; exit 1; }
	if touch /data/mailstack/generations/probe 2>/dev/null; then echo "FAIL: dovecot can write generations"; exit 1; fi
	echo "dovecot: generations read-only, nothing else"'

step "only dovecot's auth process can read the password hashes; search and reindexing still work"
users=/data/mailstack/generations/current/dovecot/users
app1=/data/mailstack/generations/current/dovecot/app/imap.1
# Every generation, including the bootstrap one: 0400, owned by 999 (dovecot in its image).
# The same for the app-password slot files beside them.
docker compose exec -T postfix sh -c '
	all=$(find /data/mailstack/generations -path "*/dovecot/users" | wc -l)
	apps=$(find /data/mailstack/generations -path "*/dovecot/app/*" -type f | wc -l)
	bad=$(find /data/mailstack/generations \( -path "*/dovecot/users" -o -path "*/dovecot/app/*" -type f \) ! \( -perm 0400 -user 999 -group 0 \))
	[ "$all" -gt 0 ] && [ "$apps" -gt 0 ] || { echo "FAIL: no dovecot/users or app slot files found"; exit 1; }
	[ -z "$bad" ] || { echo "FAIL: password files with the wrong owner or mode: $bad"; exit 1; }
	echo "dovecot/users and dovecot/app/*: 0400 999:root in all $all generations ($apps slot files)"'
# Each denial must be for permission, not because the user or file is missing: the same
# process reads a world-readable file beside it first.
denied() { # <label> <service> <command...>
	local label=$1 svc=$2 out
	shift 2
	docker compose exec -T "$svc" "$@" cat /data/mailstack/generations/current/postfix/domains >/dev/null ||
		{ echo "FAIL: $label cannot read even postfix/domains"; exit 1; }
	for f in "$users" "$app1"; do
		if out=$(docker compose exec -T "$svc" "$@" cat "$f" 2>&1 >/dev/null); then
			echo "FAIL: $label can read the password hashes in $f"; exit 1
		fi
		case "$out" in
			*"Permission denied"*) echo "$label: cannot read $f" ;;
			*) echo "FAIL: $label failed to read $f for another reason: $out"; exit 1 ;;
		esac
	done
}
# The postfix processes that face the internet run as postfix.
denied "postfix user" postfix setpriv --reuid=postfix --regid=postfix --init-groups
# Dovecot's mail processes run as uid 5000 with dovecot's group added (mail_access_groups).
denied "dovecot mail user" dovecot setpriv --reuid=5000 --regid=5000 --groups=999
# Logins above prove the auth process reads the file, and that it does so as dovecot (999):
auth_uid=$(docker compose exec -T dovecot sh -c 'for p in /proc/[0-9]*; do [ "$(cat "$p/comm" 2>/dev/null)" = auth ] && awk "/^Uid:/ {print \$2}" "$p/status"; done; true' | sort -u)
[ "$auth_uid" = 999 ] || { echo "FAIL: dovecot's auth process runs as uid '$auth_uid', not 999"; exit 1; }
echo "dovecot auth: runs as uid 999"
# Mail processes and doveadm never read the file: they ask the auth process for the user.
hits=$(docker compose exec -T dovecot doveadm search -u alice@example.test mailbox INBOX subject "$subject")
[ -n "$hits" ] || { echo "FAIL: doveadm search found nothing for $subject"; exit 1; }
docker compose exec -T dovecot doveadm force-resync -u alice@example.test '*'
docker compose exec -T dovecot doveadm index -u alice@example.test INBOX
probe fetch alice@example.test "$PASSWORD" "$subject" "hello from the integration test"
echo "doveadm: search, resync and index work as the mail user"

step "the watcher is restarted if it dies"
# The bracket keeps this command line from matching its own pattern.
docker compose exec -T postfix sh -c 'for p in /proc/[0-9]*; do case "$(tr "\0" " " <"$p/cmdline")" in *watcher.s[h]*) kill "${p#/proc/}";; esac; done'
expect_ok mailctl alias add ops@example.test alice@example.test

step "port 25 is not an open relay and offers no AUTH"
probe relay-denied

step "unknown recipients are refused during SMTP"
probe unknown-recipient

step "submission: TLS first, own address only"
probe auth-needs-tls alice@example.test "$PASSWORD"
probe submission-ok alice@example.test "$PASSWORD"
probe forged-sender alice@example.test "$PASSWORD"

step "the admin UI and the rspamd UI, through the proxy"
docker compose up -d ui proxy
probe wait proxy:443
link=$(mailctl admin add webadmin@example.test | tail -n 1)
case "$link" in
	https://admin.example.test/enrol\?t=*) ;;
	*) echo "FAIL: mailctl admin add printed no enrolment link"; exit 1 ;;
esac
docker compose run --rm -T --no-deps --entrypoint python probe -I /webprobe.py "${link#*t=}"
# The failed sign-in claimed to come from 203.0.113.99. The proxy must have replaced that
# with the address it saw the connection come from, on the edge network.
ui_log=$(docker compose logs --no-color ui)
case "$ui_log" in *203.0.113.99*) echo "FAIL: the UI believed a visitor-supplied address"; exit 1 ;; esac
case "$ui_log" in
	*"sign-in failed from=10.254.77."*) echo "ok: a failed sign-in is logged with the address the proxy saw" ;;
	*) echo "FAIL: no failed sign-in logged with the visitor's address"; exit 1 ;;
esac
case "$ui_log" in *"${link#*t=}"*) echo "FAIL: the UI logged the enrolment token"; exit 1 ;; esac
# webprobe.py signed in with a 20 KiB address. Its log line must have been cut to mailctl's
# 1 KiB cap, so journald on a real host has nothing over 16 KiB to split.
if printf '%s\n' "$ui_log" | awk 'length($0) > 2048 { found = 1 } END { exit !found }'; then
	echo "FAIL: the UI logged a line longer than its cap"; exit 1
fi
case "$ui_log" in
	*'address="xxxx'*'[truncated]'*) echo "ok: a sign-in with a long address is logged cut short" ;;
	*) echo "FAIL: the sign-in with a long address was not logged"; exit 1 ;;
esac
case "$ui_log" in *198.51.100.9*) echo "FAIL: the forged address reached the log"; exit 1 ;; esac

# --- App passwords ---------------------------------------------------------------------------
APP_USER=carol@example.test
WRONG="wrong-$PASSWORD"
# Creates an app password with mailctl and prints it: the last of the three lines mailctl prints.
add_app_password() { # <name> [--send] [--delete]
	local name=$1 out
	shift
	out=$(mailctl app-password add "$APP_USER" --name "$name" "$@")
	case "$out" in
		"ok: added app password \"$name\""*) printf '%s\n' "$out" | tail -n 1 ;;
		*) echo "FAIL: mailctl app-password add $name printed: $out" >&2; exit 1 ;;
	esac
}
# Deletes the slot files from the generation in use, as a generation written before app
# passwords (or by an older mailctl) lacks them.
drop_slot_files() {
	docker compose run --rm -T --no-deps --entrypoint sh init -c '
		rm -r "/state/generations/$(readlink /state/generations/current)/dovecot/app"'
}
dovecot_log() { docker compose logs --no-color --no-log-prefix dovecot; }
postfix_log() { docker compose logs --no-color --no-log-prefix postfix; }
# The account password behaves as today, and a wrong one fails with the same reply and the
# same log line fail2ban counts. $1 and $2: how many such lines dovecot and postfix must have.
account_unchanged() {
	probe login-ok "$APP_USER" "$PASSWORD"
	probe login-fails "$APP_USER" "$WRONG"
	probe smtp-ok "$APP_USER" "$PASSWORD"
	probe smtp-refused "$APP_USER" "$WRONG"
	sleep 1
	dovecot_log | probe log-matches dovecot "$APP_USER" "$1"
	postfix_log | probe log-matches postfix "$APP_USER" "$2"
}

step "app passwords: empty slot files leave account logins as they are"
printf '%s\n%s\n' "$PASSWORD" "$PASSWORD" | expect_ok mailctl mailbox add "$APP_USER" --name Carol
account_unchanged 1 2

step "app passwords: a generation from before app passwords, with no slot files, is no different"
drop_slot_files
sleep 1
account_unchanged 2 4

step "app passwords: the account password and ten app passwords log in as one address"
# Slot 1: no send, no delete. Slot 2: send and delete. Slot 3: no send, no delete, after a
# can-delete slot. Slot 4: send, no delete. Slot 5: delete, no send. Slots 6 to 10: no send,
# no delete. mailctl fills the lowest free slot, so the order of creation decides the slot.
declare -a APW
APW[1]=$(add_app_password "Slot 1")
APW[2]=$(add_app_password "Slot 2" --send --delete)
APW[3]=$(add_app_password "Slot 3")
APW[4]=$(add_app_password "Slot 4" --send)
APW[5]=$(add_app_password "Slot 5" --delete)
for n in $(seq 6 10); do APW[n]=$(add_app_password "Slot $n"); done
listed=$(mailctl app-password list "$APP_USER" | wc -l | tr -d ' ')
[ "$listed" = 10 ] || { echo "FAIL: mailctl lists $listed app passwords, not 10"; exit 1; }
out=$(mailctl app-password add "$APP_USER" --name Eleventh 2>&1 || true)
case "$out" in
	*"already has 10 app passwords; revoke one first"*) echo "ok: an eleventh is refused" ;;
	*) echo "FAIL: an eleventh app password was not refused: $out"; exit 1 ;;
esac
sleep 1
for n in $(seq 1 10); do probe login-ok "$APP_USER" "${APW[n]}"; done
account_unchanged 3 6

step "app passwords: only a password that can send gets past SMTP AUTH"
probe smtp-refused "$APP_USER" "${APW[1]}"
probe smtp-refused "$APP_USER" "${APW[3]}"
probe smtp-refused "$APP_USER" "${APW[5]}"
probe smtp-ok "$APP_USER" "${APW[4]}"
probe submission-ok "$APP_USER" "${APW[2]}"
probe forged-sender "$APP_USER" "${APW[2]}"

step "app passwords: a no-delete password removes nothing"
# A per-folder ACL file left in the mail (as mailcow's are) must have no effect: this one
# would give the no-delete group every right in INBOX. A delivery creates the Maildir first.
first="ci-carol-$(openssl rand -hex 4)"
probe deliver "$APP_USER" "$first" "first message"
probe fetch "$APP_USER" "$PASSWORD" "$first" "first message"
docker compose run --rm -T --no-deps --cap-add DAC_OVERRIDE --entrypoint sh init -c '
	m=/var/vmail/example.test/carol/Maildir
	printf "group-override=nodelete lrwstipekxa\n" >"$m/dovecot-acl" && chown 5000:5000 "$m/dovecot-acl"'
probe nodelete "$APP_USER" "$PASSWORD" "${APW[1]}" "nd1-$(openssl rand -hex 3)" inbox special nested app-made
probe nodelete "$APP_USER" "$PASSWORD" "${APW[3]}" "nd3-$(openssl rand -hex 3)" inbox
probe nodelete "$APP_USER" "$PASSWORD" "${APW[4]}" "nd4-$(openssl rand -hex 3)" inbox

step "app passwords: a can-delete password keeps every right"
probe candelete "$APP_USER" "$PASSWORD" "${APW[2]}" "cd2-$(openssl rand -hex 3)"
probe candelete "$APP_USER" "$PASSWORD" "${APW[5]}" "cd5-$(openssl rand -hex 3)"

step "app passwords: the only permission error dovecot logs is the known nested-create one"
other=$(dovecot_log | grep -E 'Error: acl' | grep -v 'No local acl file path' || true)
[ -z "$other" ] || { echo "FAIL: unexpected acl errors: $other"; exit 1; }
echo "ok: $(dovecot_log | grep -c 'No local acl file path') known nested-create line(s), nothing else"

step "app passwords: revoked at once, and a replacement in the same slot wins"
# X and Y land in slot 5 as same-size lines, so only the file's mtime tells dovecot they
# differ. Each mailctl here is its own container start, so the commands never share a second
# and this does not exercise GenerationGap; TestGenerationGap covers that.
expect_ok mailctl app-password revoke "$APP_USER" "Slot 5"
X=$(add_app_password X)
sleep 1
probe login-ok "$APP_USER" "$X"
probe login-fails "$APP_USER" "${APW[5]}"
expect_ok mailctl app-password revoke "$APP_USER" X
Y=$(add_app_password Y)
sleep 1
probe login-ok "$APP_USER" "$Y"
probe login-fails "$APP_USER" "$X"

step "app passwords: an older mailctl's generation, without slot files, drops loaded app passwords"
# What a rollback below 0.6.0 publishes. Changes are then refused until mailctl apply.
drop_slot_files
sleep 1
probe login-fails "$APP_USER" "$Y"
probe login-ok "$APP_USER" "$PASSWORD"
out=$(mailctl app-password revoke "$APP_USER" Y 2>&1 || true)
case "$out" in
	*"the files in use do not match the account store"*) echo "ok: a change is refused until mailctl apply" ;;
	*) echo "FAIL: a change over a generation without slot files was not refused: $out"; exit 1 ;;
esac
expect_ok mailctl apply
sleep 1
probe login-ok "$APP_USER" "$Y"
expect_ok mailctl app-password revoke "$APP_USER" --all
sleep 1
probe login-fails "$APP_USER" "$Y"
probe login-fails "$APP_USER" "${APW[2]}"

step "app passwords: the change log names them and holds no password"
log=$(mailctl log)
for n in 1 2 3 4; do case "$log" in *"apppassword.add"*"$APP_USER Slot $n ("*) ;; *) echo "FAIL: no add entry for Slot $n"; exit 1 ;; esac; done
for p in "${APW[@]}" "$X" "$Y"; do
	case "$log" in *"$p"*) echo "FAIL: the change log holds an app password"; exit 1 ;; esac
done
echo "ok: change log has the entries and no password"

# --- The account API -------------------------------------------------------------------------
API_USER=dave@example.test
# A JSON body with the address, the password and any further "key": value pairs given.
body() { # <address> <password> [json fields...]
	local out="{\"address\":\"$1\",\"password\":\"$2\""
	shift 2
	for f in "$@"; do out="$out,$f"; done
	printf '%s}' "$out"
}
field() { # <name> reads a JSON reply on stdin and prints that string field
	sed -n "s/.*\"$1\": *\"\([^\"]*\)\".*/\1/p"
}
api_error() { # <status> <code> <path> <body> [auth]
	local out
	out=$(probe api "$1" "$3" "$4" "${5:-key}")
	[ "$out" = "{\"error\":\"$2\"}" ] || { echo "FAIL: $3 answered $out, want error $2"; exit 1; }
	echo "ok: $3 -> $1 $2"
}

step "account API: the shared key comes first, and a wrong password looks the same whatever its cause"
printf '%s\n%s\n' "$PASSWORD" "$PASSWORD" | expect_ok mailctl mailbox add "$API_USER" --name Dave
printf '%s\n%s\n' "$PASSWORD" "$PASSWORD" | expect_ok mailctl mailbox add frank@example.test --name Frank
expect_ok mailctl mailbox state frank@example.test disabled
probe wait 10.254.78.10:8081
api_error 401 unauthorized /v1/app-passwords/list "$(body "$API_USER" "$PASSWORD")" none
api_error 401 unauthorized /v1/app-passwords/list "$(body "$API_USER" "$PASSWORD")" wrong
api_error 403 wrong_password /v1/app-passwords/list "$(body "$API_USER" "$WRONG")"
api_error 403 wrong_password /v1/app-passwords/list "$(body nobody@example.test "$PASSWORD")"
api_error 403 wrong_password /v1/app-passwords/list "$(body frank@example.test "$PASSWORD")"
api_error 404 not_found /v1/nope "$(body "$API_USER" "$PASSWORD")"

step "account API: create, log in with it, list and revoke"
out=$(probe api 200 /v1/app-passwords/create "$(body "$API_USER" "$PASSWORD" '"name":"Claude MCP"')")
secret=$(printf '%s' "$out" | field secret)
id=$(printf '%s' "$out" | field id)
case "$secret" in [a-z][a-z][a-z][a-z]-[a-z][a-z][a-z][a-z]-[a-z][a-z][a-z][a-z]-[a-z][a-z][a-z][a-z]) ;; *) echo "FAIL: create answered $out"; exit 1 ;; esac
sends=$(probe api 200 /v1/app-passwords/create "$(body "$API_USER" "$PASSWORD" '"name":"Sender"' '"can_send":true')" | field secret)
api_error 409 name_taken /v1/app-passwords/create "$(body "$API_USER" "$PASSWORD" '"name":"claude mcp"')"
api_error 400 invalid_name /v1/app-passwords/create "$(body "$API_USER" "$PASSWORD" '"name":"-x"')"
api_error 403 wrong_password /v1/app-passwords/list "$(body "$API_USER" "$secret")"
listed=$(probe api 200 /v1/app-passwords/list "$(body "$API_USER" "$PASSWORD")")
case "$listed" in *'"name":"Sender"'*'"name":"Claude MCP"'*) ;; *) echo "FAIL: list answered $listed"; exit 1 ;; esac
case "$listed" in *"$secret"*|*secret*) echo "FAIL: the list holds a password"; exit 1 ;; esac
sleep 1
probe login-ok "$API_USER" "$secret"
probe smtp-refused "$API_USER" "$secret"
probe smtp-ok "$API_USER" "$sends"
probe nodelete "$API_USER" "$PASSWORD" "$secret" "api-$(openssl rand -hex 3)" inbox

step "account API: logins go on while the serving container is stopped"
docker compose stop ui
probe login-ok "$API_USER" "$PASSWORD"
probe login-ok "$API_USER" "$secret"
docker compose start ui
probe wait 10.254.78.10:8081

step "account API: a mailbox that is not active publishes no app password"
for state in disabled receive-only; do
	expect_ok mailctl mailbox state "$API_USER" "$state"
	sleep 1
	probe login-fails "$API_USER" "$secret"
	probe login-fails "$API_USER" "$sends"
done
expect_ok mailctl mailbox state "$API_USER" active
sleep 1
probe login-ok "$API_USER" "$secret"
probe login-ok "$API_USER" "$sends"

step "account API: triage is given a password that can move mail and not send, only while it is on"
api_error 404 not_found /v1/triage/list "$(body "$API_USER" "$PASSWORD")"
api_error 404 not_found /v1/app-passwords/list "{\"address\":\"$API_USER\"}" triage
api_error 409 not_enabled /v1/triage/password "{\"address\":\"$API_USER\"}" triage
expect_ok mailctl triage on "$API_USER"
triage=$(probe api 200 /v1/triage/password "{\"address\":\"$API_USER\"}" triage | field secret)
sleep 1
probe smtp-refused "$API_USER" "$triage"
tidy="triage-$(openssl rand -hex 3)"
probe deliver "$API_USER" "$tidy" "to be moved"
probe fetch "$API_USER" "$triage" "$tidy" "to be moved"
probe move "$API_USER" "$triage" "$tidy" INBOX Junk
expect_ok mailctl triage off "$API_USER"
sleep 1
probe login-fails "$API_USER" "$triage"

step "account API: revoke takes effect for new logins, on IMAP and SMTP"
[ "$(probe api 200 /v1/app-passwords/revoke "$(body "$API_USER" "$PASSWORD" "\"id\":\"$id\"")")" = "{}" ] || { echo "FAIL: revoke"; exit 1; }
api_error 404 not_found /v1/app-passwords/revoke "$(body "$API_USER" "$PASSWORD" "\"id\":\"$id\"")"
expect_ok mailctl app-password revoke "$API_USER" Sender
sleep 1
probe login-fails "$API_USER" "$secret"
probe login-fails "$API_USER" "$sends"
probe smtp-refused "$API_USER" "$sends"
probe login-ok "$API_USER" "$PASSWORD"

step "account API: password change, keeping app passwords and then revoking them"
kept=$(probe api 200 /v1/app-passwords/create "$(body "$API_USER" "$PASSWORD" '"name":"Kept"')" | field secret)
api_error 400 password_too_short /v1/password/change "$(body "$API_USER" "$PASSWORD" '"new_password":"elevenchars"')"
api_error 400 password_not_allowed /v1/password/change "$(body "$API_USER" "$PASSWORD" '"new_password":"abcd-efgh-ijkl-mnop"')"
NEW="ci-new-password-$(openssl rand -hex 6)"
[ "$(probe api 200 /v1/password/change "$(body "$API_USER" "$PASSWORD" "\"new_password\":\"$NEW\"")")" = '{"revoked":0}' ] || { echo "FAIL: change"; exit 1; }
sleep 1
probe login-fails "$API_USER" "$PASSWORD"
probe smtp-refused "$API_USER" "$PASSWORD"
probe login-ok "$API_USER" "$NEW"
probe smtp-ok "$API_USER" "$NEW"
probe login-ok "$API_USER" "$kept"
NEWER="ci-newer-password-$(openssl rand -hex 6)"
[ "$(probe api 200 /v1/password/change "$(body "$API_USER" "$NEW" "\"new_password\":\"$NEWER\"" '"revoke_app_passwords":true')")" = '{"revoked":1}' ] || { echo "FAIL: change revoking"; exit 1; }
sleep 1
probe login-fails "$API_USER" "$kept"
probe login-ok "$API_USER" "$NEWER"

step "account API: a removed and re-added mailbox has no app passwords"
again=$(probe api 200 /v1/app-passwords/create "$(body "$API_USER" "$NEWER" '"name":"Again"')" | field secret)
expect_ok mailctl mailbox remove "$API_USER"
printf '%s\n%s\n' "$PASSWORD" "$PASSWORD" | expect_ok mailctl mailbox add "$API_USER" --name Dave --adopt-existing-mail
sleep 1
probe login-fails "$API_USER" "$again"
[ -z "$(mailctl app-password list "$API_USER")" ] || { echo "FAIL: the re-added mailbox lists app passwords"; exit 1; }

step "account API: five wrong passwords block the address, not others, and not mail logins"
printf '%s\n%s\n' "$PASSWORD" "$PASSWORD" | expect_ok mailctl mailbox add erin@example.test --name Erin
for n in 1 2 3 4 5; do api_error 403 wrong_password /v1/app-passwords/list "$(body erin@example.test "$WRONG")"; done
api_error 429 too_many_attempts /v1/app-passwords/list "$(body erin@example.test "$PASSWORD")"
probe api 200 /v1/app-passwords/list "$(body "$API_USER" "$PASSWORD")" >/dev/null
probe login-ok erin@example.test "$PASSWORD"

step "account API: reachable from nothing but its own network"
probe not-api http://ui:8080/v1/app-passwords/list "$API_USER" "$PASSWORD"
probe not-api https://admin.example.test/v1/app-passwords/list "$API_USER" "$PASSWORD"
PROBE_IMAGE=$(docker compose --profile tools config --images | grep '^python:')
for svc in proxy rspamd dovecot postfix; do
	printf '%s: ' "$svc"
	docker run --rm --network "container:$(docker compose ps -q "$svc")" \
		-v "$PWD/probe.py:/probe.py:ro" -v "$PWD/$KEYS/tls/tls.crt:/ca.crt:ro" \
		"$PROBE_IMAGE" python -I /probe.py tcp-refused 10.254.78.10 8081
done
ports=$(docker ps --filter "id=$(docker compose ps -q ui)" --format '{{.Ports}}')
case "$ports" in *'->'*) echo "FAIL: ui publishes a host port: $ports"; exit 1 ;; esac
echo "ok: ui publishes no host port"
ui_log=$(docker compose logs --no-color ui)
case "$ui_log" in *"$PASSWORD"*|*"$secret"*|*"$NEW"*) echo "FAIL: the ui log holds a password"; exit 1 ;; esac
case "$ui_log" in *"account api: blocked address=\"erin@example.test\""*) echo "ok: the block is logged" ;; *) echo "FAIL: no block line"; exit 1 ;; esac
if printf '%s\n' "$ui_log" | grep -E 'account api.*failed from=' >/dev/null; then echo "FAIL: an account API line has the admin ban rule's form"; exit 1; fi

printf '\nall checks passed\n'
