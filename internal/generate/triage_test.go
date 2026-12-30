package generate

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/kspears/mailstack/internal/store"
)

func TestTriageSwitch(t *testing.T) {
	a := newAdmin(t, false)
	a.cfg.DovecotUID = os.Getuid()
	now := time.Date(2026, 12, 30, 23, 0, 0, 0, time.UTC)
	// Never the same twice: a generation is named by its time and content.
	a.cfg.Now = func() time.Time { now = now.Add(time.Millisecond); return now }
	const alice, bob = "alice@example.test", "bob@example.test"
	withMailboxes(t, a, alice, bob)
	do := func(op func(actor, address string) (string, error), want string) {
		t.Helper()
		if got, err := op("cli:alex", alice); err != nil || got != want {
			t.Fatalf("%q, %v; want %q", got, err, want)
		}
	}
	on := func() bool {
		t.Helper()
		snap, err := a.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		_, on := snap.TriageOf(alice)
		return on
	}
	issue := func() string {
		t.Helper()
		secret, err := a.IssueTriagePassword("triage", alice)
		if err != nil {
			t.Fatal(err)
		}
		return secret
	}
	names := func() string {
		t.Helper()
		list, err := a.AppPasswords(alice)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, p := range list {
			out = append(out, p.Name+": "+p.Access())
		}
		return strings.Join(out, "; ")
	}

	// Nothing is given out for a mailbox that is off, unknown or not an address.
	for _, addr := range []string{alice, "nobody@example.test", "nonsense"} {
		if _, err := a.IssueTriagePassword("triage", addr); !errors.Is(err, store.ErrTriageOff) {
			t.Errorf("a password for %s: %v", addr, err)
		}
		if err := a.ReportTriage(addr, store.TriageReport{Time: now}); !errors.Is(err, store.ErrTriageOff) {
			t.Errorf("a report for %s: %v", addr, err)
		}
	}
	if _, err := a.RequestTriage("cli:alex", alice); !errors.Is(err, store.ErrTriageOff) {
		t.Errorf("a request while off: %v", err)
	}

	do(a.StartTriage, "daily triage is on for "+alice)
	if _, err := a.StartTriage("cli:alex", alice); err == nil {
		t.Error("switched on twice")
	}
	first := issue()
	if names() != "Daily triage: can delete" {
		t.Errorf("app passwords %q", names())
	}
	if second := issue(); second == first || names() != "Daily triage: can delete" {
		t.Errorf("a new password does not replace the old: %q", names())
	}
	issue()
	issue()
	if _, err := a.IssueTriagePassword("triage", alice); !errors.Is(err, ErrTooManyIssued) {
		t.Errorf("a fifth password in a day: %v", err)
	}
	now = now.Add(2 * time.Hour) // the next UTC day
	issue()

	// A report and a request change no generated file and survive a snapshot.
	report := store.TriageReport{Time: now.Truncate(time.Second), Moved: 3, Kept: 2, Problem: "daily_limit"}
	if err := a.ReportTriage(alice, report); err != nil {
		t.Fatal(err)
	}
	do(a.RequestTriage, "asked for a triage run of "+alice+"; it starts within a few minutes")
	list, err := a.TriageToRun()
	if err != nil || len(list) != 1 || list[0].Report != report || !list[0].Requested.Equal(now.Truncate(time.Second)) {
		t.Errorf("to run: %+v, %v", list, err)
	}

	// A mailbox that cannot sign in gets no run and no password, and keeps its switch.
	if _, err := a.SetMailboxState("cli:alex", alice, store.ReceiveOnly); err != nil {
		t.Fatal(err)
	}
	if list, _ := a.TriageToRun(); len(list) != 0 || !on() {
		t.Errorf("locked: to run %+v, on %v", list, on())
	}
	if _, err := a.IssueTriagePassword("triage", alice); !errors.Is(err, store.ErrTriageOff) {
		t.Errorf("a password for a locked mailbox: %v", err)
	}
	if _, err := a.SetMailboxState("cli:alex", alice, store.Active); err != nil {
		t.Fatal(err)
	}

	do(a.StopTriage, "daily triage is off for "+alice)
	if on() || names() != "" {
		t.Errorf("after off: on %v, app passwords %q", on(), names())
	}

	// Every way of revoking its password switches it off, also before one was made.
	for name, revoke := range map[string]func() error{
		"by name": func() error { _, err := a.RevokeAppPassword("cli:alex", alice, "daily triage"); return err },
		"by id": func() error {
			list, _ := a.AppPasswords(alice)
			_, err := a.RevokeAppPasswordByID("cli:alex", alice, list[0].ID)
			return err
		},
		"all":             func() error { _, err := a.RevokeAllAppPasswords("cli:alex", alice); return err },
		"password change": func() error { _, err := a.SetPassword("cli:alex", alice, "another good password", true); return err },
	} {
		now = now.AddDate(0, 0, 1)
		do(a.StartTriage, "daily triage is on for "+alice)
		issue()
		if err := revoke(); err != nil || on() || names() != "" {
			t.Errorf("%s: %v, on %v, app passwords %q", name, err, on(), names())
		}
	}
	do(a.StartTriage, "daily triage is on for "+alice)
	if got, err := a.RevokeAllAppPasswords("cli:alex", alice); err != nil || on() || got != "revoked 0 app passwords of "+alice {
		t.Errorf("revoke all before a password: %q, %v, on %v", got, err, on())
	}
}

// Triage holds one of the ten places from the moment it is on, and takes a free name.
func TestTriageHoldsAPlace(t *testing.T) {
	a := newAdmin(t, false)
	a.cfg.DovecotUID = os.Getuid()
	const alice = "alice@example.test"
	withMailboxes(t, a, alice)
	add := func(name string) error {
		_, _, _, err := a.AddAppPassword("cli:alex", alice, name, false, false)
		return err
	}
	if err := add("Daily Triage"); err != nil {
		t.Fatal(err)
	}
	for n := range 8 {
		if err := add(fmt.Sprint(n)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := a.StartTriage("cli:alex", alice); err != nil {
		t.Fatal(err)
	}
	if err := add("one more"); !errors.Is(err, ErrLimitReached) {
		t.Errorf("the held place was given away: %v", err)
	}
	if _, err := a.IssueTriagePassword("triage", alice); err != nil {
		t.Fatal(err)
	}
	if list, _ := a.AppPasswords(alice); len(list) != 10 || list[0].Name != "Daily triage 2" {
		t.Errorf("app passwords %+v", list)
	}
	if _, err := a.IssueTriagePassword("triage", alice); err != nil {
		t.Errorf("replacing the password when full: %v", err)
	}
	if _, err := a.StopTriage("cli:alex", alice); err != nil {
		t.Fatal(err)
	}
	if err := add("ten"); err != nil {
		t.Fatal(err)
	}
	if _, err := a.StartTriage("cli:alex", alice); !errors.Is(err, ErrLimitReached) {
		t.Errorf("switched on with ten app passwords: %v", err)
	}
}
