package store

import (
	"database/sql"
	"errors"
	"time"
)

// One text per mailbox, kept when triage is switched off. suggested is empty when no suggestion waits.
const instructionsSchema = `
CREATE TABLE triage_instructions (
	mailbox    TEXT PRIMARY KEY REFERENCES mailboxes(address) ON DELETE CASCADE,
	version    INTEGER NOT NULL,
	text       TEXT NOT NULL DEFAULT '',
	changed    TEXT NOT NULL DEFAULT '',
	changed_by TEXT NOT NULL DEFAULT '',
	suggestion TEXT NOT NULL DEFAULT '',
	suggested  TEXT NOT NULL DEFAULT ''
);`

// Instructions are what a mailbox's triage follows, and the text Claude suggests in their place.
type Instructions struct {
	// Version grows with every change to either text; 0 when nothing was ever saved.
	Version    int
	Text       string
	Changed    time.Time // zero when only a suggestion was ever saved
	ChangedBy  string
	Suggestion string
	Suggested  time.Time // zero when no suggestion waits
}

func (s *Store) Instructions(mailbox string) (Instructions, error) {
	return instructions(s.db, mailbox)
}

func (t *Tx) Instructions(mailbox string) (Instructions, error) {
	return instructions(t.tx, mailbox)
}

func instructions(q querier, mailbox string) (Instructions, error) {
	var in Instructions
	var changed, suggested string
	err := q.QueryRow("SELECT version, text, changed, changed_by, suggestion, suggested FROM triage_instructions WHERE mailbox = ?", mailbox).
		Scan(&in.Version, &in.Text, &changed, &in.ChangedBy, &in.Suggestion, &suggested)
	if errors.Is(err, sql.ErrNoRows) {
		return Instructions{}, nil
	}
	if err != nil {
		return Instructions{}, err
	}
	for _, v := range []struct {
		text string
		into *time.Time
	}{{changed, &in.Changed}, {suggested, &in.Suggested}} {
		if v.text == "" {
			continue
		}
		if *v.into, err = time.Parse(time.RFC3339, v.text); err != nil {
			return Instructions{}, err
		}
	}
	return in, nil
}

// SetInstructions replaces a mailbox's row with in.
func (t *Tx) SetInstructions(mailbox string, in Instructions) error {
	stamp := func(at time.Time) string {
		if at.IsZero() {
			return ""
		}
		return at.UTC().Format(time.RFC3339)
	}
	_, err := t.tx.Exec(`INSERT OR REPLACE INTO triage_instructions (mailbox, version, text, changed, changed_by, suggestion, suggested)
		VALUES (?, ?, ?, ?, ?, ?, ?)`, mailbox, in.Version, in.Text, stamp(in.Changed), in.ChangedBy, in.Suggestion, stamp(in.Suggested))
	return err
}
