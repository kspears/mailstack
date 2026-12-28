package generate

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/kspears/mailstack/internal/store"
	"github.com/kspears/mailstack/internal/validate"
)

func current(t *testing.T, a *Admin, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(a.gens, "current", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func withMailboxes(t *testing.T, a *Admin, addrs ...string) {
	t.Helper()
	if _, err := a.AddDomain("cli:alex", "example.test"); err != nil {
		t.Fatal(err)
	}
	for _, addr := range addrs {
		if _, err := a.AddMailbox("cli:alex", addr, "", "correct horse battery", false); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAppPasswordOperations(t *testing.T) {
	a := newAdmin(t, false)
	a.cfg.DovecotUID = os.Getuid()
	const alice = "alice@example.test"
	withMailboxes(t, a, alice, "bob@example.test")
	form := regexp.MustCompile(`^[a-z]{4}(-[a-z]{4}){3}$`)
	var secrets []string
	add := func(name string, send, del bool) (string, error) {
		t.Helper()
		summary, _, secret, err := a.AddAppPassword("cli:alex", alice, name, send, del)
		if err == nil {
			if !form.MatchString(secret) {
				t.Fatalf("secret %q has the wrong form", secret)
			}
			secrets = append(secrets, secret)
		}
		return summary, err
	}
	wantErr := func(err, kind error, msg string) {
		t.Helper()
		if !errors.Is(err, kind) || err.Error() != msg {
			t.Errorf("error %q, want %q (%v)", err, msg, kind)
		}
	}

	if s, err := add("Claude MCP", false, false); err != nil || s != `added app password "Claude MCP" for alice@example.test (cannot send or delete)` {
		t.Fatalf("add: %q, %v", s, err)
	}
	if got := current(t, a, AppFile("imap", 1)); !strings.HasPrefix(got, alice+":{SSHA256}") || !strings.HasSuffix(got, "::::::userdb_acl_groups=nodelete\n") {
		t.Errorf("imap.1 = %q", got)
	}
	if got := current(t, a, AppFile("smtp", 1)); got != "" {
		t.Errorf("smtp.1 = %q, want empty for a password that cannot send", got)
	}
	if s, err := add("Phone", true, true); err != nil || s != `added app password "Phone" for alice@example.test (can send and delete)` {
		t.Fatalf("add: %q, %v", s, err)
	}
	if got := current(t, a, AppFile("imap", 2)); !strings.HasSuffix(got, "::::::\n") {
		t.Errorf("imap.2 = %q, want no nodelete group", got)
	}
	if current(t, a, AppFile("smtp", 2)) == "" {
		t.Error("smtp.2 is empty for a password that can send")
	}

	_, err := add("claude mcp", false, false)
	wantErr(err, ErrNameTaken, `alice@example.test already has an app password named "claude mcp"`)
	_, err = add("-flag", false, false)
	wantErr(err, ErrInvalidName, `the name must be 1 to 64 characters, with no control characters and no leading "-"`)
	if _, _, _, err := a.AddAppPassword("cli:alex", "nobody@example.test", "X", false, false); err == nil || err.Error() != "no mailbox nobody@example.test" {
		t.Errorf("unknown mailbox: %v", err)
	}

	if s, err := a.RevokeAppPassword("cli:alex", alice, "CLAUDE MCP"); err != nil || s != `revoked app password "Claude MCP" of alice@example.test` {
		t.Fatalf("revoke: %q, %v", s, err)
	}
	if got := current(t, a, AppFile("imap", 1)); got != "" {
		t.Errorf("imap.1 after revoke = %q", got)
	}
	_, err = a.RevokeAppPassword("cli:alex", alice, "nope")
	wantErr(err, ErrNoAppPassword, `alice@example.test has no app password named "nope"`)
	_, err = a.RevokeAppPasswordByID("cli:alex", alice, "no-such-id")
	wantErr(err, ErrNoAppPassword, "alice@example.test has no such app password")

	// The lowest free slot is reused, up to the limit.
	if _, err := add("Laptop", false, false); err != nil {
		t.Fatal(err)
	}
	if current(t, a, AppFile("imap", 1)) == "" {
		t.Error("the new password did not take the free slot 1")
	}
	for i := 3; i <= store.MaxAppPasswords; i++ {
		if _, err := add("Tool "+string(rune('A'+i)), false, false); err != nil {
			t.Fatal(err)
		}
	}
	_, err = add("Eleventh", false, false)
	wantErr(err, ErrLimitReached, "alice@example.test already has 10 app passwords; revoke one first")

	list, err := a.AppPasswords(alice)
	if err != nil || len(list) != 10 {
		t.Fatalf("list: %d, %v", len(list), err)
	}
	for i := 1; i < len(list); i++ {
		if list[i].Created.After(list[i-1].Created) {
			t.Error("list is not newest first")
		}
	}

	// A mailbox that is not active publishes none; back to active, all of them again.
	if _, err := a.SetMailboxState("cli:alex", alice, store.ReceiveOnly); err != nil {
		t.Fatal(err)
	}
	for _, name := range appFiles {
		if got := current(t, a, name); got != "" {
			t.Errorf("%s for a receive-only mailbox = %q", name, got)
		}
	}
	if _, err := a.SetMailboxState("cli:alex", alice, store.Active); err != nil {
		t.Fatal(err)
	}
	if current(t, a, AppFile("imap", 10)) == "" {
		t.Error("slot 10 not back after the mailbox became active again")
	}

	before, _ := a.Log()
	if s, err := a.RevokeAllAppPasswords("cli:alex", alice); err != nil || s != "revoked 10 app passwords of alice@example.test" {
		t.Fatalf("revoke all: %q, %v", s, err)
	}
	after, _ := a.Log()
	if n := len(after) - len(before); n != 10 {
		t.Errorf("revoke all logged %d entries, want 10", n)
	}
	for _, e := range after[len(before):] {
		if e.Action != "apppassword.revoke" || !strings.HasPrefix(e.Subject, alice+" ") {
			t.Errorf("log entry %+v", e)
		}
	}
	id := capture(t, a).current
	if s, err := a.RevokeAllAppPasswords("cli:alex", alice); err != nil || s != "revoked 0 app passwords of alice@example.test" {
		t.Fatalf("revoke all of none: %q, %v", s, err)
	}
	if again, _ := a.Log(); len(again) != len(after) || capture(t, a).current != id {
		t.Error("revoking none wrote a generation or a log entry")
	}

	for _, e := range after {
		line := e.Actor + e.Action + e.Subject
		for _, bad := range append(secrets, "SSHA256") {
			if strings.Contains(line, bad) {
				t.Errorf("log entry %+v contains %q", e, bad)
			}
		}
	}
	for _, e := range after {
		if e.Action == "apppassword.add" && e.Subject == "alice@example.test Phone (can send and delete)" {
			return
		}
	}
	t.Error("no apppassword.add entry naming the access")
}

func TestAppPasswordFileModes(t *testing.T) {
	a := newAdmin(t, false)
	a.cfg.DovecotUID = os.Getuid()
	withMailboxes(t, a, "alice@example.test")
	for _, name := range appFiles {
		st, err := os.Stat(filepath.Join(a.gens, "current", name))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o400 {
			t.Errorf("%s mode = %v, want 0400", name, st.Mode().Perm())
		}
	}
}

// A generation written before app passwords existed has no slot files. It still counts
// as matching the store, and the next change writes them.
func TestCurrentWithoutAppFiles(t *testing.T) {
	a := newAdmin(t, false)
	withMailboxes(t, a, "alice@example.test")
	dir := filepath.Join(a.gens, "current", appDir)
	for _, name := range appFiles {
		os.Chmod(filepath.Join(a.gens, "current", name), 0o600)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if check, err := a.CheckFiles(); err != nil || check.State != FilesMatch {
		t.Fatalf("check without slot files: %+v, %v", check, err)
	}
	if _, _, _, err := a.AddAppPassword("cli:alex", "alice@example.test", "Phone", false, false); err != nil {
		t.Fatal(err)
	}
	if current(t, a, AppFile("imap", 1)) == "" {
		t.Error("the change did not write the slot files")
	}
	if err := SelfCheck(dir, Files{}); err == nil {
		t.Error("SelfCheck accepted a generation without its slot files")
	}
}

// Every combination of the two options renders as it should, for several mailboxes
// sharing a slot, and a mailbox that is not active publishes nothing.
func TestRenderAppPasswordCombinations(t *testing.T) {
	snap := store.Snapshot{Mailboxes: []store.Mailbox{
		{Address: "a@example.test", State: store.Active},
		{Address: "b@example.test", State: store.Active},
		{Address: "c@example.test", State: store.ReceiveOnly},
		{Address: "d@example.test", State: store.Disabled},
	}}
	for _, p := range []struct {
		mailbox      string
		slot         int
		send, delete bool
	}{
		{"a@example.test", 1, false, false},
		{"b@example.test", 1, true, false},
		{"c@example.test", 1, true, true},
		{"d@example.test", 1, true, true},
		{"a@example.test", 2, false, true},
		{"b@example.test", 2, true, true},
	} {
		snap.AppPasswords = append(snap.AppPasswords, store.AppPassword{
			Mailbox: p.mailbox, Slot: p.slot, Hash: "{SSHA256}" + p.mailbox[:1], CanSend: p.send, CanDelete: p.delete,
		})
	}
	want := map[string]string{
		AppFile("imap", 1): "a@example.test:{SSHA256}a::::::userdb_acl_groups=nodelete\nb@example.test:{SSHA256}b::::::userdb_acl_groups=nodelete\n",
		AppFile("smtp", 1): "b@example.test:{SSHA256}b::::::\n",
		AppFile("imap", 2): "a@example.test:{SSHA256}a::::::\nb@example.test:{SSHA256}b::::::\n",
		AppFile("smtp", 2): "b@example.test:{SSHA256}b::::::\n",
	}
	files := Render(snap)
	for _, name := range appFiles {
		if files[name] != want[name] {
			t.Errorf("%s = %q, want %q", name, files[name], want[name])
		}
	}
}

// dovecot rereads a passwd-file only when its mtime second or size changes, so each
// generation lands in a later second than the one in use. The wait is bounded.
func TestGenerationGap(t *testing.T) {
	a := newAdmin(t, false)
	a.cfg.GenerationGap = time.Second
	withMailboxes(t, a, "alice@example.test")
	mtime := func() time.Time {
		st, err := os.Stat(filepath.Join(a.gens, "current", FileUsers))
		if err != nil {
			t.Fatal(err)
		}
		return st.ModTime()
	}
	first := mtime()
	if _, err := a.SetPassword("cli:alex", "alice@example.test", "another password here", false); err != nil {
		t.Fatal(err)
	}
	if second := mtime(); second.Unix() == first.Unix() {
		t.Errorf("two password generations in second %d", first.Unix())
	}
	future := time.Now().Add(time.Hour)
	if err := os.Chtimes(filepath.Join(a.gens, "current", AppFile("imap", 1)), future, future); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, _, _, err := a.WithDeadline(time.Now().Add(100*time.Millisecond)).AddAppPassword("owner:alice", "alice@example.test", "Phone", false, false); !errors.Is(err, ErrUnavailable) {
		t.Errorf("a gap past the deadline: %v, want ErrUnavailable", err)
	}
	if _, _, _, err := a.AddAppPassword("cli:alex", "alice@example.test", "Phone", false, false); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("a current generation dated an hour ahead held the change for %s", d)
	}
}

// A Pinned change runs only while the mailbox is active and its hash is the one checked.
func TestPinned(t *testing.T) {
	a := newAdmin(t, false)
	const alice = "alice@example.test"
	withMailboxes(t, a, alice)
	hash := func() string { return capture(t, a).snap.Mailboxes[0].Hash }
	h := hash()
	if _, _, _, err := a.Pinned(alice, h).AddAppPassword("owner:"+alice, alice, "Phone", false, false); err != nil {
		t.Fatalf("pinned to the current hash: %v", err)
	}
	if _, err := a.SetPassword("cli:alex", alice, "another password here", false); err != nil {
		t.Fatal(err)
	}
	before := capture(t, a)
	_, _, _, err := a.Pinned(alice, h).AddAppPassword("owner:"+alice, alice, "Laptop", false, false)
	if !errors.Is(err, ErrWrongPassword) {
		t.Errorf("pinned to the old hash: %v, want ErrWrongPassword", err)
	}
	if _, err := a.SetMailboxState("cli:alex", alice, store.Disabled); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Pinned(alice, hash()).RevokeAllAppPasswords("owner:"+alice, alice); !errors.Is(err, ErrWrongPassword) {
		t.Errorf("pinned to a disabled mailbox: %v, want ErrWrongPassword", err)
	}
	if _, err := a.Pinned("nobody@example.test", h).AddAlias("owner:x", "info@example.test", []string{alice}); !errors.Is(err, ErrWrongPassword) {
		t.Errorf("pinned to no mailbox: %v, want ErrWrongPassword", err)
	}
	if after := capture(t, a); len(after.snap.AppPasswords) != len(before.snap.AppPasswords) || after.log != before.log+1 {
		t.Errorf("a refused pinned change changed something: %d app passwords, %d log entries", len(after.snap.AppPasswords), after.log-before.log)
	}
}

// WithDeadline bounds the wait for the lock and for the watcher, and reports ErrUnavailable.
func TestWithDeadline(t *testing.T) {
	a := newAdmin(t, true)
	a.cfg.Timeout = 10 * time.Second
	w := startWatcher(t, a)
	withMailboxes(t, a, "alice@example.test")

	unlock, err := a.lock()
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = a.WithDeadline(time.Now().Add(200*time.Millisecond)).AddAlias("test", "info@example.test", []string{"alice@example.test"})
	unlock()
	if !errors.Is(err, ErrUnavailable) || time.Since(start) > 2*time.Second {
		t.Errorf("waiting for the lock: %v after %s, want ErrUnavailable within the deadline", err, time.Since(start))
	}

	for _, verdict := range []string{"", "error main.cf: bad map"} {
		w.set(verdict)
		before := capture(t, a)
		start = time.Now()
		_, err = a.WithDeadline(time.Now().Add(300*time.Millisecond)).AddAlias("test", "info@example.test", []string{"alice@example.test"})
		if !errors.Is(err, ErrUnavailable) || time.Since(start) > 2*time.Second {
			t.Errorf("watcher %q: %v after %s, want ErrUnavailable within the deadline", verdict, err, time.Since(start))
		}
		if after := capture(t, a); after.current != before.current || after.log != before.log {
			t.Errorf("watcher %q: a refused change changed something", verdict)
		}
	}
	w.set("ok")
	if _, err := a.WithDeadline(time.Now().Add(5*time.Second)).AddAlias("test", "info@example.test", []string{"alice@example.test"}); err != nil {
		t.Errorf("within the deadline: %v", err)
	}
}

func TestChangeOwnPassword(t *testing.T) {
	a := newAdmin(t, false)
	const alice = "alice@example.test"
	withMailboxes(t, a, alice)
	for _, name := range []string{"Phone", "Laptop"} {
		if _, _, _, err := a.AddAppPassword("cli:alex", alice, name, false, false); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := a.ChangeOwnPassword("owner:"+alice, alice, "a new password here", false); err != nil || n != 0 {
		t.Fatalf("change keeping app passwords: %d, %v", n, err)
	}
	snap := capture(t, a).snap
	if len(snap.AppPasswords) != 2 || !store.CheckPassword(snap.Mailboxes[0].Hash, "a new password here") {
		t.Fatalf("after the change: %d app passwords, new password set %v", len(snap.AppPasswords), store.CheckPassword(snap.Mailboxes[0].Hash, "a new password here"))
	}
	before, _ := a.Log()
	if n, err := a.ChangeOwnPassword("owner:"+alice, alice, "yet another password", true); err != nil || n != 2 {
		t.Fatalf("change revoking app passwords: %d, %v", n, err)
	}
	after, _ := a.Log()
	var got []string
	for _, e := range after[len(before):] {
		got = append(got, e.Actor+" "+e.Action+" "+e.Subject)
	}
	want := []string{"owner:alice@example.test mailbox.passwd alice@example.test",
		"owner:alice@example.test apppassword.revoke alice@example.test Phone",
		"owner:alice@example.test apppassword.revoke alice@example.test Laptop"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") || len(capture(t, a).snap.AppPasswords) != 0 {
		t.Errorf("log entries:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if _, err := a.ChangeOwnPassword("owner:"+alice, alice, "abcd-efgh-ijkl-mnop", false); !errors.Is(err, validate.ErrAppPasswordForm) {
		t.Errorf("a password of the app-password form: %v", err)
	}
}
