package accountapi

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kspears/mailstack/internal/generate"
	"github.com/kspears/mailstack/internal/store"
)

const (
	key   = "c2hhcmVkIGtleSBmb3IgdGhlIGFjY291bnQgYXBpIHRlc3RzIQ=="
	alice = "alice@example.test"
	bob   = "bob@example.test"
	pw    = "correct horse battery"
)

type api struct {
	t     *testing.T
	admin *generate.Admin
	h     http.Handler
	mu    sync.Mutex
	now   time.Time
	logs  []string
}

func newAPI(t *testing.T, cfg generate.Config) *api {
	t.Helper()
	if cfg.State == "" {
		cfg = generate.Config{State: t.TempDir(), MailRoot: t.TempDir(), WatcherOff: true, Timeout: 3 * time.Second}
	}
	setup, err := generate.Open(generate.Config{State: cfg.State, MailRoot: cfg.MailRoot, WatcherOff: true, Timeout: time.Second}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer setup.Close()
	if _, err := setup.AddDomain("cli:test", "example.test"); err != nil {
		t.Fatal(err)
	}
	for _, addr := range []string{alice, bob, "carol@example.test"} {
		if _, err := setup.AddMailbox("cli:test", addr, "", pw, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := setup.SetMailboxState("cli:test", "carol@example.test", store.Disabled); err != nil {
		t.Fatal(err)
	}
	admin, err := generate.Open(cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	a := &api{t: t, admin: admin, now: time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)}
	a.h, err = New(Config{Admin: admin, Key: key, Now: func() time.Time { a.mu.Lock(); defer a.mu.Unlock(); return a.now }, Logf: func(f string, args ...any) {
		a.mu.Lock()
		defer a.mu.Unlock()
		a.logs = append(a.logs, fmt.Sprintf(f, args...))
	}})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func (a *api) advance(d time.Duration) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.now = a.now.Add(d)
}

type result struct {
	code int
	body map[string]any
	raw  string
}

func (a *api) send(method, path, auth string, body io.Reader) result {
	a.t.Helper()
	r := httptest.NewRequest(method, path, body)
	if auth != "" {
		r.Header.Set("Authorization", auth)
	}
	w := httptest.NewRecorder()
	a.h.ServeHTTP(w, r)
	res := result{code: w.Code, raw: w.Body.String()}
	json.Unmarshal(w.Body.Bytes(), &res.body)
	if ct := w.Header().Get("Content-Type"); ct != "application/json" {
		a.t.Errorf("%s %s: Content-Type %q", method, path, ct)
	}
	return res
}

func (a *api) call(path string, fields map[string]any) result {
	a.t.Helper()
	b, _ := json.Marshal(fields)
	return a.send(http.MethodPost, path, "Bearer "+key, strings.NewReader(string(b)))
}

// as is a call for address with password, plus fields.
func (a *api) as(path, address, password string, fields map[string]any) result {
	a.t.Helper()
	m := map[string]any{"address": address, "password": password}
	for k, v := range fields {
		m[k] = v
	}
	return a.call(path, m)
}

func wantError(t *testing.T, what string, r result, code int, errCode string) {
	t.Helper()
	if r.code != code || r.body["error"] != errCode || len(r.body) != 1 {
		t.Errorf("%s: %d %s, want %d {\"error\":%q}", what, r.code, r.raw, code, errCode)
	}
}

// failingBody fails the test if the handler reads it.
type failingBody struct{ t *testing.T }

func (b failingBody) Read([]byte) (int, error) {
	b.t.Error("the body was read before the key was checked")
	return 0, io.EOF
}

func TestKeyCheckedBeforeTheBody(t *testing.T) {
	a := newAPI(t, generate.Config{})
	for _, auth := range []string{"", key, "Bearer ", "Bearer " + key + "x", "Basic " + key, "bearer " + key} {
		wantError(t, fmt.Sprintf("auth %q", auth), a.send(http.MethodPost, "/v1/app-passwords/list", auth, failingBody{t}), http.StatusUnauthorized, "unauthorized")
	}
	// Also with a valid address and password in the body.
	b := strings.NewReader(`{"address":"alice@example.test","password":"correct horse battery"}`)
	wantError(t, "no key, valid body", a.send(http.MethodPost, "/v1/app-passwords/list", "", b), http.StatusUnauthorized, "unauthorized")
}

func TestRequestShape(t *testing.T) {
	a := newAPI(t, generate.Config{})
	wantError(t, "unknown path", a.as("/v1/nope", alice, pw, nil), http.StatusNotFound, "not_found")
	wantError(t, "admin UI path", a.as("/mailboxes/add", alice, pw, nil), http.StatusNotFound, "not_found")
	r := a.send(http.MethodGet, "/v1/app-passwords/list", "Bearer "+key, nil)
	if r.code != http.StatusMethodNotAllowed {
		t.Errorf("GET: %d, want 405", r.code)
	}
	for _, body := range []string{"", "not json", `{"address":"alice@example.test"}`, `{"password":"x"}`,
		`{"address":"alice@example.test","password":"correct horse battery","extra":1}`,
		`{"address":"alice@example.test","password":"correct horse battery"} {}`,
		`{"address":1,"password":"x"}`, `[]`} {
		wantError(t, "body "+body, a.send(http.MethodPost, "/v1/app-passwords/list", "Bearer "+key, strings.NewReader(body)), http.StatusBadRequest, "bad_request")
	}
	big := `{"address":"alice@example.test","password":"` + strings.Repeat("x", maxBody) + `"}`
	wantError(t, "body over 64 KiB", a.send(http.MethodPost, "/v1/app-passwords/list", "Bearer "+key, strings.NewReader(big)), http.StatusBadRequest, "bad_request")
}

func TestWrongPasswordLooksTheSame(t *testing.T) {
	a := newAPI(t, generate.Config{})
	_, _, secret, err := a.admin.AddAppPassword("cli:test", bob, "Phone", true, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ what, address, password string }{
		{"wrong password", alice, "wrong password here"},
		{"unknown address", "nobody@example.test", pw},
		{"invalid address", "not an address", pw},
		{"disabled mailbox", "carol@example.test", pw},
		{"app password", bob, secret},
		{"over 72 bytes", alice, strings.Repeat("x", 80)},
	} {
		a.advance(failureWindow + blockFor) // each case starts with no count against it
		for _, path := range []string{"/v1/app-passwords/list", "/v1/app-passwords/create", "/v1/app-passwords/revoke", "/v1/password/change"} {
			wantError(t, c.what+" on "+path, a.as(path, c.address, c.password, map[string]any{"name": "X", "id": "x", "new_password": "a fine new password"}), http.StatusForbidden, "wrong_password")
		}
	}
	if snap, _ := a.admin.Snapshot(); len(snap.AppPasswords) != 1 || !store.CheckPassword(snap.Mailboxes[0].Hash, pw) {
		t.Error("a refused call changed something")
	}
	for _, l := range a.logs {
		if strings.Contains(l, "wrong password here") || strings.Contains(l, secret) || strings.Contains(l, pw) {
			t.Errorf("log line holds a password: %q", l)
		}
		if strings.HasPrefix(l, "sign-in failed from=") || strings.HasPrefix(l, "proof failed from=") || strings.Contains(l, "failed from=") {
			t.Errorf("log line has the admin ban rule's form: %q", l)
		}
	}
	if !slices.Contains(a.logs, `account api: wrong password for address="alice@example.test"`) {
		t.Errorf("no wrong-password line for alice in %q", a.logs)
	}
}

func TestAppPasswordLifecycle(t *testing.T) {
	a := newAPI(t, generate.Config{})
	r := a.as("/v1/app-passwords/list", "Alice@Example.test", pw, nil)
	if r.code != http.StatusOK || r.raw != `{"app_passwords":[]}`+"\n" {
		t.Fatalf("empty list: %d %s", r.code, r.raw)
	}
	r = a.as("/v1/app-passwords/create", alice, pw, map[string]any{"name": " Claude MCP "})
	if r.code != http.StatusOK || r.body["name"] != "Claude MCP" || r.body["can_send"] != false || r.body["can_delete"] != false ||
		!regexp.MustCompile(`^[a-z]{4}(-[a-z]{4}){3}$`).MatchString(fmt.Sprint(r.body["secret"])) || r.body["id"] == "" {
		t.Fatalf("create: %d %s", r.code, r.raw)
	}
	if _, err := time.Parse(time.RFC3339, fmt.Sprint(r.body["created"])); err != nil || !strings.HasSuffix(fmt.Sprint(r.body["created"]), "Z") {
		t.Errorf("created %v is not RFC 3339 in UTC", r.body["created"])
	}
	firstID, secret := r.body["id"], fmt.Sprint(r.body["secret"])
	r = a.as("/v1/app-passwords/create", alice, pw, map[string]any{"name": "Phone", "can_send": true, "can_delete": true})
	if r.code != http.StatusOK || r.body["can_send"] != true || r.body["can_delete"] != true {
		t.Fatalf("create with both: %d %s", r.code, r.raw)
	}
	wantError(t, "duplicate name", a.as("/v1/app-passwords/create", alice, pw, map[string]any{"name": "claude mcp"}), http.StatusConflict, "name_taken")
	for _, name := range []string{"", "-x", strings.Repeat("n", 65), "a\tb"} {
		wantError(t, "name "+name, a.as("/v1/app-passwords/create", alice, pw, map[string]any{"name": name}), http.StatusBadRequest, "invalid_name")
	}

	r = a.as("/v1/app-passwords/list", alice, pw, nil)
	list, _ := r.body["app_passwords"].([]any)
	if r.code != http.StatusOK || len(list) != 2 || list[0].(map[string]any)["name"] != "Phone" {
		t.Fatalf("list, newest first: %d %s", r.code, r.raw)
	}
	for _, item := range list {
		if _, has := item.(map[string]any)["secret"]; has {
			t.Error("the list holds a secret")
		}
	}
	if strings.Contains(r.raw, secret) {
		t.Error("the list holds the password")
	}
	if r := a.as("/v1/app-passwords/list", bob, pw, nil); r.raw != `{"app_passwords":[]}`+"\n" {
		t.Errorf("bob sees alice's app passwords: %s", r.raw)
	}

	for i := 3; i <= store.MaxAppPasswords; i++ {
		if r := a.as("/v1/app-passwords/create", alice, pw, map[string]any{"name": fmt.Sprint("Tool ", i)}); r.code != http.StatusOK {
			t.Fatalf("create %d: %d %s", i, r.code, r.raw)
		}
	}
	wantError(t, "eleventh", a.as("/v1/app-passwords/create", alice, pw, map[string]any{"name": "Eleventh"}), http.StatusConflict, "limit_reached")

	wantError(t, "revoke another mailbox's id", a.as("/v1/app-passwords/revoke", bob, pw, map[string]any{"id": firstID}), http.StatusNotFound, "not_found")
	if r := a.as("/v1/app-passwords/revoke", alice, pw, map[string]any{"id": firstID}); r.code != http.StatusOK || r.raw != "{}\n" {
		t.Errorf("revoke: %d %s", r.code, r.raw)
	}
	wantError(t, "revoke again", a.as("/v1/app-passwords/revoke", alice, pw, map[string]any{"id": firstID}), http.StatusNotFound, "not_found")

	entries, _ := a.admin.Log()
	actions := map[string]int{}
	for _, e := range entries {
		if e.Actor == "owner:alice@example.test" {
			actions[e.Action]++
		}
		if strings.Contains(e.Subject, secret) {
			t.Errorf("log entry holds the password: %+v", e)
		}
	}
	if actions["apppassword.add"] != 10 || actions["apppassword.revoke"] != 1 {
		t.Errorf("owner log entries: %v", actions)
	}
}

func TestPasswordChange(t *testing.T) {
	a := newAPI(t, generate.Config{})
	for _, name := range []string{"Phone", "Laptop"} {
		if _, _, _, err := a.admin.AddAppPassword("cli:test", alice, name, false, false); err != nil {
			t.Fatal(err)
		}
	}
	change := func(newPassword string, revoke bool) result {
		return a.as("/v1/password/change", alice, pw, map[string]any{"new_password": newPassword, "revoke_app_passwords": revoke})
	}
	wantError(t, "11 characters", change("elevenchars", false), http.StatusBadRequest, "password_too_short")
	wantError(t, "73 bytes", change(strings.Repeat("x", 73), false), http.StatusBadRequest, "password_too_long")
	wantError(t, "app-password form", change("abcd-efgh-ijkl-mnop", false), http.StatusBadRequest, "password_not_allowed")
	if r := change(pw, false); r.code != http.StatusOK || r.raw != `{"revoked":0}`+"\n" {
		t.Fatalf("the same password again: %d %s", r.code, r.raw)
	}
	if r := change("a brand new password", false); r.code != http.StatusOK || r.raw != `{"revoked":0}`+"\n" {
		t.Fatalf("change: %d %s", r.code, r.raw)
	}
	wantError(t, "old password", a.as("/v1/app-passwords/list", alice, pw, nil), http.StatusForbidden, "wrong_password")
	r := a.as("/v1/password/change", alice, "a brand new password", map[string]any{"new_password": "the newest password", "revoke_app_passwords": true})
	if r.code != http.StatusOK || r.raw != `{"revoked":2}`+"\n" {
		t.Fatalf("change revoking: %d %s", r.code, r.raw)
	}
	snap, _ := a.admin.Snapshot()
	if len(snap.AppPasswords) != 0 || !store.CheckPassword(snap.Mailboxes[0].Hash, "the newest password") {
		t.Error("the change did not set the password and revoke the app passwords")
	}
	entries, _ := a.admin.Log()
	last := entries[len(entries)-3:]
	if last[0].Action != "mailbox.passwd" || last[0].Actor != "owner:alice@example.test" || last[0].Subject != alice ||
		last[1].Action != "apppassword.revoke" || last[2].Action != "apppassword.revoke" {
		t.Errorf("log entries: %+v", last)
	}
}

func TestWrongPasswordLimit(t *testing.T) {
	a := newAPI(t, generate.Config{})
	list := func(address, password string) result { return a.as("/v1/app-passwords/list", address, password, nil) }
	// A correct password clears the count.
	for range failureLimit - 1 {
		list(alice, "wrong password here")
	}
	if r := list(alice, pw); r.code != http.StatusOK {
		t.Fatalf("after four wrong: %d", r.code)
	}
	for range failureLimit - 1 {
		list(alice, "wrong password here")
	}
	if r := list(alice, pw); r.code != http.StatusOK {
		t.Fatalf("the count was not cleared by a correct password: %d", r.code)
	}
	// Five within the window block every call for that address, spelt any way.
	for i := range failureLimit {
		a.advance(time.Minute)
		wantError(t, fmt.Sprint("wrong ", i+1), list(alice, "wrong password here"), http.StatusForbidden, "wrong_password")
	}
	wantError(t, "sixth, correct", list(alice, pw), http.StatusTooManyRequests, "too_many_attempts")
	wantError(t, "another spelling", list(" ALICE@example.test", pw), http.StatusTooManyRequests, "too_many_attempts")
	wantError(t, "change while blocked", a.as("/v1/password/change", alice, pw, map[string]any{"new_password": "a fine new password"}), http.StatusTooManyRequests, "too_many_attempts")
	if r := list(bob, pw); r.code != http.StatusOK {
		t.Errorf("another address while alice is blocked: %d", r.code)
	}
	if !slices.Contains(a.logs, `account api: blocked address="alice@example.test" for 15m0s after 5 wrong passwords`) {
		t.Errorf("no block line in %q", a.logs)
	}
	a.advance(blockFor - time.Second)
	wantError(t, "just before the block ends", list(alice, pw), http.StatusTooManyRequests, "too_many_attempts")
	a.advance(time.Second)
	if r := list(alice, pw); r.code != http.StatusOK {
		t.Errorf("after the block: %d", r.code)
	}
	// Failures older than the window do not count.
	for range failureLimit - 1 {
		list(bob, "wrong password here")
	}
	a.advance(failureWindow)
	list(bob, "wrong password here")
	if r := list(bob, pw); r.code != http.StatusOK {
		t.Errorf("old failures counted: %d", r.code)
	}
	// Addresses that are no mailbox are counted too, so a block says nothing about existence.
	for range failureLimit {
		list("nobody@example.test", pw)
	}
	wantError(t, "unknown address", list("nobody@example.test", pw), http.StatusTooManyRequests, "too_many_attempts")
}

func TestFailureTableIsBounded(t *testing.T) {
	a := newAPI(t, generate.Config{})
	s := a.h.(*server)
	now := a.now
	for i := range maxTracked + 5 {
		s.track(fmt.Sprint(i), now.Add(time.Duration(i)))
	}
	if len(s.failures) != maxTracked {
		t.Errorf("%d entries, want %d", len(s.failures), maxTracked)
	}
	if _, ok := s.failures["0"]; ok {
		t.Error("the oldest entry survived")
	}

	// A blocked entry outlives newer ones that are not blocked.
	s.failures["5"].blocked = now.Add(blockFor)
	for i := range maxTracked {
		s.track(fmt.Sprint("new", i), now.Add(time.Minute))
	}
	if _, ok := s.failures["5"]; !ok {
		t.Error("made-up addresses evicted a blocked entry")
	}
}

func TestUnavailableAndInternal(t *testing.T) {
	cfg := generate.Config{MailRoot: t.TempDir(), Timeout: 300 * time.Millisecond, Poll: 5 * time.Millisecond}
	cfg.State = t.TempDir()
	a := newAPI(t, cfg) // the watcher is on, and nothing answers
	start := time.Now()
	wantError(t, "create with no watcher", a.as("/v1/app-passwords/create", alice, pw, map[string]any{"name": "Phone"}), http.StatusServiceUnavailable, "unavailable")
	if time.Since(start) > 3*time.Second {
		t.Errorf("waited %s", time.Since(start))
	}
	if snap, _ := a.admin.Snapshot(); len(snap.AppPasswords) != 0 {
		t.Error("an unavailable create changed the store")
	}
	if r := a.as("/v1/app-passwords/list", alice, pw, nil); r.code != http.StatusOK {
		t.Errorf("a list needs no watcher: %d", r.code)
	}

	// The files in use no longer match the store: a fault, answered 500 and logged.
	domains := filepath.Join(cfg.State, "generations", "current", "postfix", "domains")
	os.Chmod(domains, 0o644)
	if err := os.WriteFile(domains, []byte("other.test OK\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	wantError(t, "store and files disagree", a.as("/v1/app-passwords/create", alice, pw, map[string]any{"name": "Phone"}), http.StatusInternalServerError, "internal")
	found := false
	for _, l := range a.logs {
		found = found || strings.Contains(l, "account api: internal error: the files in use do not match")
	}
	if !found {
		t.Errorf("the internal error was not logged: %q", a.logs)
	}
}
