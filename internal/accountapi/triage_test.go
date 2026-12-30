package accountapi

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/kspears/mailstack/internal/generate"
	"github.com/kspears/mailstack/internal/store"
)

const triageKey = "dGhlIG90aGVyIGtleSwgZm9yIHRoZSB0cmlhZ2UgY2FsbHMhISE="

func TestTriageCalls(t *testing.T) {
	a := newAPI(t, generate.Config{})
	call := func(path string, fields map[string]any) result {
		t.Helper()
		b, _ := json.Marshal(fields)
		return a.send(http.MethodPost, path, "Bearer "+triageKey, strings.NewReader(string(b)))
	}
	wantError(t, "without a triage key", call("/v1/triage/list", nil), http.StatusUnauthorized, "unauthorized")

	if _, err := New(Config{Admin: a.admin, Key: key, TriageKey: key}); err == nil {
		t.Error("one key for both was accepted")
	}
	now := time.Date(2026, 12, 30, 14, 5, 0, 0, time.UTC)
	var err error
	if a.h, err = New(Config{Admin: a.admin, Key: key, TriageKey: triageKey, Now: func() time.Time { return now }}); err != nil {
		t.Fatal(err)
	}
	// Each key opens its own calls only.
	wantError(t, "owner's call, triage key", call("/v1/app-passwords/list", map[string]any{"address": alice}), http.StatusNotFound, "not_found")
	wantError(t, "triage call, owner's key", a.as("/v1/triage/list", alice, pw, nil), http.StatusNotFound, "not_found")
	wantError(t, "GET", a.send(http.MethodGet, "/v1/triage/list", "Bearer "+triageKey, nil), http.StatusMethodNotAllowed, "method_not_allowed")

	if r := call("/v1/triage/list", map[string]any{}); r.code != 200 || strings.TrimSpace(r.raw) != `{"mailboxes":[]}` {
		t.Errorf("none on: %d %s", r.code, r.raw)
	}
	wantError(t, "password while off", call("/v1/triage/password", map[string]any{"address": alice}), http.StatusConflict, "not_enabled")
	if _, err := a.admin.StartTriage("cli:test", alice); err != nil {
		t.Fatal(err)
	}
	r := call("/v1/triage/list", map[string]any{})
	if list, _ := r.body["mailboxes"].([]any); len(list) != 1 || list[0].(map[string]any)["address"] != alice || strings.Contains(r.raw, "last_run") {
		t.Errorf("one on: %s", r.raw)
	}
	wantError(t, "another mailbox's password", call("/v1/triage/password", map[string]any{"address": bob}), http.StatusConflict, "not_enabled")
	if r := call("/v1/triage/password", map[string]any{"address": alice}); r.code != 200 || len(r.body["secret"].(string)) != 19 {
		t.Errorf("password: %d", r.code)
	}

	good := map[string]any{"address": alice, "time": "2026-12-30T14:00:05Z", "moved": 4, "kept": 2, "problem": "daily_limit"}
	if r := call("/v1/triage/report", good); r.code != 200 || strings.TrimSpace(r.raw) != "{}" {
		t.Errorf("report: %d %s", r.code, r.raw)
	}
	for field, bad := range map[string]any{"problem": "Subject: hello", "moved": -1, "time": "0001-01-01T00:00:00Z", "note": "x"} {
		m := map[string]any{field: bad}
		for k, v := range good {
			if k != field {
				m[k] = v
			}
		}
		wantError(t, "report with "+field, call("/v1/triage/report", m), http.StatusBadRequest, "bad_request")
	}
	// The last two are stored in UTC as the years 10000 and -1, which cannot be read back.
	for _, at := range []string{"2026-12-30T14:10:01Z", "2026-11-30T14:04:59Z", "9999-12-31T23:59:59-23:59", "0000-01-01T00:00:00+23:59"} {
		m := maps.Clone(good)
		m["time"] = at
		wantError(t, "report at "+at, call("/v1/triage/report", m), http.StatusBadRequest, "bad_request")
	}
	if r := call("/v1/triage/list", map[string]any{}); !strings.Contains(r.raw, `"last_run":"2026-12-30T14:00:05Z"`) {
		t.Errorf("list after a report: %s", r.raw)
	}
	snap, err := a.admin.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := snap.TriageOf(alice); got.Report.Moved != 4 || got.Report.Kept != 2 || store.TriageProblems[got.Report.Problem] == "" {
		t.Errorf("stored %+v", got)
	}
}

func TestOwnersTriageSwitch(t *testing.T) {
	a := newAPI(t, generate.Config{})
	on, off := map[string]any{"on": true}, map[string]any{"on": false}
	wantError(t, "status without a triage key", a.as("/v1/triage/status", alice, pw, nil), http.StatusNotFound, "not_found")
	wantError(t, "set without a triage key", a.as("/v1/triage/set", alice, pw, on), http.StatusNotFound, "not_found")

	now := time.Date(2026, 12, 30, 14, 5, 0, 0, time.UTC)
	var err error
	if a.h, err = New(Config{Admin: a.admin, Key: key, TriageKey: triageKey, Now: func() time.Time { return now }}); err != nil {
		t.Fatal(err)
	}
	want := func(what string, r result, raw string) {
		t.Helper()
		if r.code != http.StatusOK || strings.TrimSpace(r.raw) != raw {
			t.Errorf("%s: %d %s, want %s", what, r.code, r.raw, raw)
		}
	}
	isOn := func(addr string) bool {
		t.Helper()
		snap, err := a.admin.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		_, on := snap.TriageOf(addr)
		return on
	}

	want("status at first", a.as("/v1/triage/status", alice, pw, nil), `{"on":false,"instructions":{"version":0,"text":""}}`)
	wantError(t, "wrong password", a.as("/v1/triage/set", alice, "not the password", on), http.StatusForbidden, "wrong_password")
	wantError(t, "a mailbox that cannot sign in", a.as("/v1/triage/set", "carol@example.test", pw, on), http.StatusForbidden, "wrong_password")
	wantError(t, "neither on nor off", a.as("/v1/triage/set", alice, pw, nil), http.StatusBadRequest, "bad_request")
	b, _ := json.Marshal(map[string]any{"address": alice, "password": pw, "on": true})
	wantError(t, "with the triage key", a.send(http.MethodPost, "/v1/triage/set", "Bearer "+triageKey, strings.NewReader(string(b))), http.StatusNotFound, "not_found")
	if isOn(alice) {
		t.Fatal("a refused call switched triage on")
	}

	want("on", a.as("/v1/triage/set", alice, pw, on), "{}")
	want("on again", a.as("/v1/triage/set", alice, pw, on), "{}")
	if !isOn(alice) || isOn(bob) {
		t.Errorf("on for alice %v, for bob %v", isOn(alice), isOn(bob))
	}
	snap, err := a.admin.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := snap.TriageOf(alice); got.SetBy != "owner:"+alice {
		t.Errorf("switched on by %q", got.SetBy)
	}
	if err := a.admin.ReportTriage(alice, store.TriageReport{Time: now, Moved: 4, Kept: 2, Problem: "daily_limit"}); err != nil {
		t.Fatal(err)
	}
	run := `"last_run":{"time":"2026-12-30T14:05:00Z","moved":4,"kept":2,"problem":"daily_limit"}`
	want("status after a run", a.as("/v1/triage/status", alice, pw, nil), `{"on":true,`+run+`,"instructions":{"version":0,"text":""}}`)
	want("another mailbox's status", a.as("/v1/triage/status", bob, pw, nil), `{"on":false,"instructions":{"version":0,"text":""}}`)

	secret, err := a.admin.IssueTriagePassword("triage", alice)
	if err != nil || secret == "" {
		t.Fatal(err)
	}
	want("off", a.as("/v1/triage/set", alice, pw, off), "{}")
	want("off again", a.as("/v1/triage/set", alice, pw, off), "{}")
	want("status when off", a.as("/v1/triage/status", alice, pw, nil), `{"on":false,`+run+`,"instructions":{"version":0,"text":""}}`)
	if left, err := a.admin.AppPasswords(alice); err != nil || len(left) != 0 {
		t.Errorf("app passwords left: %v, %v", left, err)
	}

	for i := range store.MaxAppPasswords {
		if _, _, _, err := a.admin.AddAppPassword("cli:test", bob, string(rune('a'+i)), true, true); err != nil {
			t.Fatal(err)
		}
	}
	wantError(t, "on with every app password used", a.as("/v1/triage/set", bob, pw, on), http.StatusConflict, "limit_reached")
}

func TestTriageInstructions(t *testing.T) {
	a := newAPI(t, generate.Config{})
	now := time.Now().UTC().Truncate(time.Second)
	var err error
	if a.h, err = New(Config{Admin: a.admin, Key: key, TriageKey: triageKey, Now: func() time.Time { return now }}); err != nil {
		t.Fatal(err)
	}
	mcp := func(path string, fields map[string]any) result {
		t.Helper()
		b, _ := json.Marshal(fields)
		return a.send(http.MethodPost, "/v1/triage/instructions/"+path, "Bearer "+triageKey, strings.NewReader(string(b)))
	}
	ok := func(what string, r result) {
		t.Helper()
		if r.code != http.StatusOK || strings.TrimSpace(r.raw) != "{}" {
			t.Errorf("%s: %d %s", what, r.code, r.raw)
		}
	}
	save := func(text string, version int) result {
		return a.as("/v1/triage/instructions", alice, pw, map[string]any{"text": text, "version": version})
	}
	has := func(what string, r result, want ...string) {
		t.Helper()
		for _, w := range want {
			if r.code != http.StatusOK || !strings.Contains(r.raw, w) {
				t.Errorf("%s: %d %s, want %s", what, r.code, r.raw, w)
			}
		}
	}

	has("read at first", mcp("read", map[string]any{"address": alice}), `"known":false`)
	copied := map[string]any{"address": alice, "text": "- Ads to Trash", "changed": "2026-12-30T18:42:00Z", "suggestion": "- Giving", "suggested": "2026-12-30T18:52:06Z"}
	for field, bad := range map[string]any{"changed": "9999-12-31T23:59:59-23:59", "suggested": "0001-01-01T00:00:00Z", "text": strings.Repeat("x", 5001)} {
		m := maps.Clone(copied)
		m[field] = bad
		if r := mcp("copy", m); r.code != http.StatusBadRequest {
			t.Errorf("copy with a bad %s: %d %s", field, r.code, r.raw)
		}
	}
	ok("copy", mcp("copy", copied))
	has("after the copy", a.as("/v1/triage/status", alice, pw, nil),
		`"instructions":{"version":1,"text":"- Ads to Trash","changed":"2026-12-30T18:42:00Z","changed_by":"mailbox:alice@example.test"}`,
		`"suggestion":{"text":"- Giving","time":"2026-12-30T18:52:06Z"}`)
	// The suggestion's text never reaches Claude.
	if r := mcp("read", map[string]any{"address": alice}); strings.Contains(r.raw, "Giving") || !strings.Contains(r.raw, `"suggested":"2026-12-30T18:52:06Z"`) {
		t.Errorf("read: %s", r.raw)
	}

	wantError(t, "stale save", save("mine", 0), http.StatusConflict, "changed")
	ok("save", save("  mine\r\nand\x00 more \n", 1))
	has("saved", a.as("/v1/triage/status", alice, pw, nil), `"version":2,"text":"mine\nand more"`)
	if r := a.as("/v1/triage/status", alice, pw, nil); strings.Contains(r.raw, "suggestion") {
		t.Errorf("a save left the suggestion: %s", r.raw)
	}
	// A copy never replaces what is there.
	ok("copy again", mcp("copy", copied))
	has("after copying again", mcp("read", map[string]any{"address": alice}), `"known":true,"text":"mine\nand more"`)

	ok("suggest", mcp("suggest", map[string]any{"address": alice, "text": "- Giving"}))
	has("suggested, not in force", mcp("read", map[string]any{"address": alice}), `"text":"mine\nand more"`)
	wantError(t, "a save that did not see the suggestion", save("again", 2), http.StatusConflict, "changed")
	ok("discard", a.as("/v1/triage/discard", alice, pw, map[string]any{"version": 3}))
	wantError(t, "discard with none", a.as("/v1/triage/discard", alice, pw, map[string]any{"version": 4}), http.StatusConflict, "changed")
	wantError(t, "too long", save(strings.Repeat("\u00e9", 5001), 4), http.StatusBadRequest, "text_too_long")
	ok("as long as it may be", save(strings.Repeat("\u00e9", 5000), 4))

	// Not for another mailbox, one that cannot sign in, or the wrong key.
	has("bob's", a.as("/v1/triage/status", bob, pw, nil), `"instructions":{"version":0,"text":""}`)
	wantError(t, "disabled", mcp("read", map[string]any{"address": "carol@example.test"}), http.StatusConflict, "not_enabled")
	wantError(t, "no mailbox", mcp("suggest", map[string]any{"address": "nobody@example.test", "text": "x"}), http.StatusConflict, "not_enabled")
	wantError(t, "read, owner's key", a.as("/v1/triage/instructions/read", alice, pw, nil), http.StatusNotFound, "not_found")
	wantError(t, "save, wrong password", a.as("/v1/triage/instructions", alice, "not the password", map[string]any{"version": 5}), http.StatusForbidden, "wrong_password")
	entries, err := a.admin.Log()
	if err != nil {
		t.Fatal(err)
	}
	if last := entries[len(entries)-1]; last.Actor != "owner:"+alice || last.Action != "triage.instructions" || last.Subject != alice {
		t.Errorf("last log entry %+v", last)
	}
}

// A change checked against the password before the owner's own password change is refused.
func TestTriageChangesArePinned(t *testing.T) {
	a := newAPI(t, generate.Config{})
	var err error
	if a.h, err = New(Config{Admin: a.admin, Key: key, TriageKey: triageKey}); err != nil {
		t.Fatal(err)
	}
	s := a.h.(*server)
	o, err := s.verify(alice, pw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.admin.SetPassword("cli:test", alice, "another good password", false); err != nil {
		t.Fatal(err)
	}
	on := true
	for what, h := range map[string]handler{"set": s.setOwnTriage, "instructions": s.saveInstructions, "discard": s.discardSuggestion} {
		if _, err := h(o, request{On: &on}); !errors.Is(err, generate.ErrWrongPassword) {
			t.Errorf("%s after the password changed: %v", what, err)
		}
	}
}

// An app password opens none of the owner's triage calls, and they share the lockout.
func TestTriageCallsWantTheAccountPassword(t *testing.T) {
	a := newAPI(t, generate.Config{})
	_, _, secret, err := a.admin.AddAppPassword("cli:test", alice, "Phone", true, true)
	if err != nil {
		t.Fatal(err)
	}
	if a.h, err = New(Config{Admin: a.admin, Key: key, TriageKey: triageKey}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"status", "set", "instructions", "discard", "status"} {
		wantError(t, path+" with an app password", a.as("/v1/triage/"+path, alice, secret, map[string]any{"on": true}), http.StatusForbidden, "wrong_password")
	}
	wantError(t, "after five", a.as("/v1/triage/status", alice, pw, nil), http.StatusTooManyRequests, "too_many_attempts")
}
