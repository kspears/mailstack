package store

import (
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

// A store from mailctl 0.8.0 (schema version 5) holds only the last run, which starts the list.
func TestMigrationKeepsTheLastTriageRun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range append(append([]string{}, migrations[:5]...),
		"INSERT INTO mailboxes (address, hash, state) VALUES ('ran@example.test', 'x', 'active'), ('new@example.test', 'x', 'active')",
		`INSERT INTO triage (mailbox, since, set_by, reported, moved, kept, problem) VALUES
			('ran@example.test', '2026-12-30T18:37:00Z', 'alex', '2026-12-30T18:38:00Z', 22, 10, 'daily_limit'),
			('new@example.test', '2026-12-30T18:37:00Z', 'alex', '', 0, 0, '')`,
		"PRAGMA user_version = 5") {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	want := TriageReport{time.Date(2026, 12, 30, 18, 38, 0, 0, time.UTC), 22, 10, "daily_limit"}
	if runs, err := s.TriageRuns("ran@example.test"); err != nil || len(runs) != 1 || runs[0] != want {
		t.Errorf("runs = %+v, %v; want %+v", runs, err, want)
	}
	if runs, err := s.TriageRuns("new@example.test"); err != nil || len(runs) != 0 {
		t.Errorf("runs of a mailbox that never ran = %+v, %v", runs, err)
	}
}

func TestTriageRuns(t *testing.T) {
	s, err := Create(filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	const a, b = "a@example.test", "b@example.test"
	start := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)
	change := func(fn func(tx *Tx) error) {
		t.Helper()
		tx, err := s.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := errors.Join(fn(tx), tx.Commit()); err != nil {
			t.Fatal(err)
		}
	}
	report := func(mailbox string, day, moved int) {
		t.Helper()
		if err := s.ReportTriage(mailbox, TriageReport{Time: start.AddDate(0, 0, day), Moved: moved}); err != nil {
			t.Fatal(err)
		}
	}
	runs := func(mailbox string) []TriageReport {
		t.Helper()
		out, err := s.TriageRuns(mailbox)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	change(func(tx *Tx) error {
		_, err := tx.tx.Exec("INSERT INTO mailboxes (address, hash, state) VALUES (?, 'x', 'active'), (?, 'x', 'active')", a, b)
		return errors.Join(err, tx.StartTriage(a, "alex", start), tx.StartTriage(b, "alex", start))
	})

	report(b, 0, 99)
	for day := range TriageRunsKept + 3 {
		report(a, day, day)
	}
	last := TriageRunsKept + 2
	report(a, last, last) // sent again: still one run
	got := runs(a)
	if len(got) != TriageRunsKept || got[0].Moved != last || got[len(got)-1].Moved != 3 {
		t.Errorf("kept %+v; want the newest %d, newest first", got, TriageRunsKept)
	}
	if got := runs(b); len(got) != 1 || got[0].Moved != 99 {
		t.Errorf("another mailbox's runs = %+v", got)
	}

	change(func(tx *Tx) error { return tx.StopTriage(a) })
	if err := s.ReportTriage(a, TriageReport{Time: start.AddDate(0, 1, 0)}); !errors.Is(err, ErrTriageOff) {
		t.Errorf("a report while off: %v", err)
	}
	if got := runs(a); len(got) != TriageRunsKept || got[0].Moved != last {
		t.Errorf("after switching off: %+v", got)
	}
	change(func(tx *Tx) error { _, err := tx.tx.Exec("DELETE FROM mailboxes WHERE address = ?", a); return err })
	if got := runs(a); len(got) != 0 {
		t.Errorf("after removing the mailbox: %+v", got)
	}
}
