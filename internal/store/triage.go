package store

import (
	"database/sql"
	"errors"
	"slices"
	"time"
)

const triageSchema = `
CREATE TABLE triage (
	mailbox     TEXT PRIMARY KEY REFERENCES mailboxes(address) ON DELETE CASCADE,
	since       TEXT NOT NULL,
	set_by      TEXT NOT NULL,
	password_id TEXT NOT NULL DEFAULT '',
	issue_day   TEXT NOT NULL DEFAULT '',
	issued      INTEGER NOT NULL DEFAULT 0,
	requested   TEXT NOT NULL DEFAULT '',
	reported    TEXT NOT NULL DEFAULT '',
	moved       INTEGER NOT NULL DEFAULT 0,
	kept        INTEGER NOT NULL DEFAULT 0,
	problem     TEXT NOT NULL DEFAULT ''
);`

// triageRunSchema keeps past runs apart from the switch, so they outlive switching it off. The
// last run reported before it existed becomes the first.
const triageRunSchema = `
CREATE TABLE triage_runs (
	mailbox TEXT NOT NULL REFERENCES mailboxes(address) ON DELETE CASCADE,
	time    TEXT NOT NULL,
	moved   INTEGER NOT NULL,
	kept    INTEGER NOT NULL,
	problem TEXT NOT NULL,
	PRIMARY KEY (mailbox, time)
);
INSERT INTO triage_runs SELECT mailbox, reported, moved, kept, problem FROM triage WHERE reported != '';`

// TriageRunsKept is how many of a mailbox's runs are kept, the newest: two weeks of daily ones.
const TriageRunsKept = 14

// Triage is a mailbox whose daily triage is on; a mailbox without one has it off.
type Triage struct {
	Mailbox string
	Since   time.Time // when it was switched on
	SetBy   string
	// PasswordID is the app password issued for its runs, or "".
	PasswordID string
	// IssueDay is the UTC day, as 2006-01-02, that Issued counts passwords for.
	IssueDay  string
	Issued    int
	Requested time.Time // when an admin last asked for a run; zero for never
	Report    TriageReport
}

// TriageReport is how a run went. It never holds anything from a message.
type TriageReport struct {
	Time    time.Time // when the run started; zero before the first
	Moved   int
	Kept    int
	Problem string // one of TriageProblems, or ""
}

// TriageProblems are the only problems a run may report, each with what an admin is told.
var TriageProblems = map[string]string{
	"no_instructions":    "This mailbox has no saved cleanup instructions, so nothing was done.",
	"sign_in_refused":    "The mail server refused the run's app password.",
	"password_limit":     "The run used up the day's app passwords, so no more runs are made until tomorrow (UTC).",
	"mail_unavailable":   "The mail server did not answer.",
	"claude_unavailable": "Claude gave no usable answer for some or all of the mail, which stays in the Inbox until a later run.",
	"daily_limit":        "The daily limit on changes was reached. The rest waits for the next run.",
	"mailbox_full":       "The mailbox is full, so mail could not be moved.",
	"internal":           "The run stopped because of an internal error.",
}

func triages(q querier) ([]Triage, error) {
	var out []Triage
	err := scan(q, `SELECT mailbox, since, set_by, password_id, issue_day, issued, requested, reported, moved, kept, problem
		FROM triage ORDER BY mailbox`, func(r *sql.Rows) error {
		var t Triage
		var since, requested, reported string
		if err := r.Scan(&t.Mailbox, &since, &t.SetBy, &t.PasswordID, &t.IssueDay, &t.Issued, &requested,
			&reported, &t.Report.Moved, &t.Report.Kept, &t.Report.Problem); err != nil {
			return err
		}
		for _, v := range []struct {
			text string
			into *time.Time
		}{{since, &t.Since}, {requested, &t.Requested}, {reported, &t.Report.Time}} {
			if v.text == "" {
				continue
			}
			at, err := time.Parse(time.RFC3339, v.text)
			if err != nil {
				return err
			}
			*v.into = at
		}
		out = append(out, t)
		return nil
	})
	return out, err
}

// TriageOf returns the mailbox's triage, and whether it is on.
func (s Snapshot) TriageOf(mailbox string) (Triage, bool) {
	i := slices.IndexFunc(s.Triage, func(t Triage) bool { return t.Mailbox == mailbox })
	if i < 0 {
		return Triage{}, false
	}
	return s.Triage[i], true
}

// StartTriage switches triage on for a mailbox that has it off.
func (t *Tx) StartTriage(mailbox, by string, at time.Time) error {
	_, err := t.tx.Exec("INSERT INTO triage (mailbox, since, set_by) VALUES (?, ?, ?)", mailbox, at.UTC().Format(time.RFC3339), by)
	return err
}

func (t *Tx) StopTriage(mailbox string) error {
	_, err := t.tx.Exec("DELETE FROM triage WHERE mailbox = ?", mailbox)
	return err
}

// SetTriagePassword records the app password issued for a mailbox's runs, the issued'th of day.
func (t *Tx) SetTriagePassword(mailbox, id, day string, issued int) error {
	_, err := t.tx.Exec("UPDATE triage SET password_id = ?, issue_day = ?, issued = ? WHERE mailbox = ?", id, day, issued, mailbox)
	return err
}

// ErrTriageOff is returned for a mailbox whose triage is off.
var ErrTriageOff = errors.New("daily triage is off for this mailbox")

// RequestTriage records that by asked for a run now. Like a report, it changes no generated
// file, so it needs no generation.
func (s *Store) RequestTriage(mailbox, by string, at time.Time) error {
	tx, err := s.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := onlyOne(tx.tx.Exec("UPDATE triage SET requested = ? WHERE mailbox = ?", at.UTC().Format(time.RFC3339), mailbox)); err != nil {
		return err
	}
	if err := tx.Log(at, by, "triage.run", mailbox); err != nil {
		return err
	}
	return tx.Commit()
}

// ReportTriage records how a run went. It is not in the change log: it changes no setting.
// postbox-mcp sends a report again when it saw no answer, so the same run may come twice.
func (s *Store) ReportTriage(mailbox string, r TriageReport) error {
	tx, err := s.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	at := r.Time.UTC().Format(time.RFC3339)
	if err := onlyOne(tx.tx.Exec("UPDATE triage SET reported = ?, moved = ?, kept = ?, problem = ? WHERE mailbox = ?",
		at, r.Moved, r.Kept, r.Problem, mailbox)); err != nil {
		return err
	}
	if _, err := tx.tx.Exec("INSERT OR REPLACE INTO triage_runs (mailbox, time, moved, kept, problem) VALUES (?, ?, ?, ?, ?)",
		mailbox, at, r.Moved, r.Kept, r.Problem); err != nil {
		return err
	}
	if _, err := tx.tx.Exec(`DELETE FROM triage_runs WHERE mailbox = ?1 AND time NOT IN
		(SELECT time FROM triage_runs WHERE mailbox = ?1 ORDER BY time DESC LIMIT ?2)`, mailbox, TriageRunsKept); err != nil {
		return err
	}
	return tx.Commit()
}

// TriageRuns returns the runs kept for a mailbox, newest first, also when its triage is off.
func (s *Store) TriageRuns(mailbox string) ([]TriageReport, error) {
	var out []TriageReport
	err := scan(s.db, "SELECT time, moved, kept, problem FROM triage_runs WHERE mailbox = ? ORDER BY time DESC", func(rows *sql.Rows) error {
		var r TriageReport
		var at string
		if err := rows.Scan(&at, &r.Moved, &r.Kept, &r.Problem); err != nil {
			return err
		}
		var err error
		r.Time, err = time.Parse(time.RFC3339, at)
		out = append(out, r)
		return err
	}, mailbox)
	return out, err
}

func onlyOne(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(err, ErrTriageOff)
	}
	return nil
}
