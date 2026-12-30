package accountapi

import (
	"encoding/json"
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
