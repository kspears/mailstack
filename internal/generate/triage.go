package generate

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/kspears/mailstack/internal/store"
	"github.com/kspears/mailstack/internal/validate"
)

const (
	triagePasswordName = "Daily triage"
	// maxTriageIssues is how many passwords a mailbox's runs may be given in a UTC day. Its
	// client keeps one until it restarts, so only a crash loop asks for more.
	maxTriageIssues = 4
)

// ErrTooManyIssued is wrapped when a mailbox's runs were already given maxTriageIssues
// passwords today.
var ErrTooManyIssued = errors.New("too many passwords issued today")

// ErrTriageUnchanged is wrapped when triage is already on, or already off, as asked.
var ErrTriageUnchanged = errors.New("daily triage is already set that way")

// StartTriage switches daily triage on for an active mailbox. The app password it needs is
// made when the first run asks for it, but its place among the ten is held from now.
func (a *Admin) StartTriage(actor, address string) (string, error) {
	addr, err := validate.Address(address)
	if err != nil {
		return "", err
	}
	return a.change(actor, func(tx *store.Tx, snap store.Snapshot) (change, error) {
		if !hasMailbox(snap, addr) {
			return change{}, fmt.Errorf("no mailbox %s", addr)
		}
		if _, ok := ActiveMailbox(snap, addr); !ok {
			return change{}, fmt.Errorf("%s cannot sign in, so daily triage cannot run; set it to active first", addr)
		}
		if _, on := snap.TriageOf(addr); on {
			return change{}, kindError{ErrTriageUnchanged, "daily triage is already on for " + addr}
		}
		if appPasswordsHeld(snap, addr) >= store.MaxAppPasswords {
			return change{}, limitReached(addr)
		}
		if err := tx.StartTriage(addr, actor, a.cfg.Now()); err != nil {
			return change{}, err
		}
		return change{"triage.on", addr, "daily triage is on for " + addr}, nil
	})
}

// StopTriage switches daily triage off and revokes its app password.
func (a *Admin) StopTriage(actor, address string) (string, error) {
	addr, err := validate.Address(address)
	if err != nil {
		return "", err
	}
	return a.changeMany(actor, func(tx *store.Tx, snap store.Snapshot) (changes, error) {
		t, on := snap.TriageOf(addr)
		if !on {
			return changes{}, kindError{ErrTriageUnchanged, "daily triage is already off for " + addr}
		}
		c := changes{"daily triage is off for " + addr, nil}
		if i := slices.IndexFunc(snap.AppPasswords, func(p store.AppPassword) bool { return p.ID == t.PasswordID }); i >= 0 {
			if err := tx.RemoveAppPassword(t.PasswordID); err != nil {
				return changes{}, err
			}
			c.log = append(c.log, logLine{"apppassword.revoke", addr + " " + snap.AppPasswords[i].Name})
		}
		off, err := stopTriage(tx, snap, addr)
		c.log = append(c.log, off...)
		return c, err
	})
}

// stopTriage switches triage off for addr, if it is on, and returns the change-log entry.
func stopTriage(tx *store.Tx, snap store.Snapshot, addr string) ([]logLine, error) {
	if _, on := snap.TriageOf(addr); !on {
		return nil, nil
	}
	return []logLine{{"triage.off", addr}}, tx.StopTriage(addr)
}

// IssueTriagePassword makes the app password a mailbox's runs sign in with, in place of the one
// made before. It may delete, which moving mail needs, and never send.
func (a *Admin) IssueTriagePassword(actor, address string) (string, error) {
	addr, err := validate.Address(address)
	if err != nil {
		return "", store.ErrTriageOff
	}
	secret := store.NewAppPasswordSecret()
	_, err = a.changeMany(actor, func(tx *store.Tx, snap store.Snapshot) (changes, error) {
		t, on := snap.TriageOf(addr)
		if _, active := ActiveMailbox(snap, addr); !on || !active {
			return changes{}, store.ErrTriageOff
		}
		now := a.cfg.Now()
		day := now.UTC().Format(time.DateOnly)
		if t.IssueDay != day {
			t.Issued = 0
		}
		if t.Issued >= maxTriageIssues {
			return changes{}, kindError{ErrTooManyIssued, fmt.Sprintf("%s was already given %d passwords today", addr, maxTriageIssues)}
		}
		mine := slices.DeleteFunc(appPasswordsOf(snap, addr), func(p store.AppPassword) bool { return p.ID == t.PasswordID })
		if len(mine) < len(appPasswordsOf(snap, addr)) {
			if err := tx.RemoveAppPassword(t.PasswordID); err != nil {
				return changes{}, err
			}
		}
		if len(mine) >= store.MaxAppPasswords {
			return changes{}, limitReached(addr)
		}
		name := triagePasswordName
		for n := 2; nameTaken(mine, name); n++ {
			name = fmt.Sprintf("%s %d", triagePasswordName, n)
		}
		p := store.AppPassword{
			ID: store.NewAppPasswordID(), Mailbox: addr, Slot: freeSlot(mine), Name: name,
			Hash: store.HashAppPassword(secret), CanDelete: true, Created: now, CreatedBy: actor,
		}
		if err := tx.AddAppPassword(p); err != nil {
			return changes{}, err
		}
		if err := tx.SetTriagePassword(addr, p.ID, day, t.Issued+1); err != nil {
			return changes{}, err
		}
		return changes{"", []logLine{{"triage.password", addr}}}, nil
	})
	if err != nil {
		return "", err
	}
	return secret, nil
}

// RequestTriage asks for a run at the next opportunity, outside the daily time.
func (a *Admin) RequestTriage(actor, address string) (string, error) {
	addr, err := validate.Address(address)
	if err != nil {
		return "", err
	}
	if err := a.st.RequestTriage(addr, actor, a.cfg.Now()); err != nil {
		return "", err
	}
	return "asked for a triage run of " + addr + "; it starts within a few minutes", nil
}

// TriageToRun lists the mailboxes whose triage is on and can run.
func (a *Admin) TriageToRun() ([]store.Triage, error) {
	snap, err := a.st.Snapshot()
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(snap.Triage, func(t store.Triage) bool {
		_, active := ActiveMailbox(snap, t.Mailbox)
		return !active
	}), nil
}

// ReportTriage records how a run went.
func (a *Admin) ReportTriage(address string, r store.TriageReport) error {
	addr, err := validate.Address(address)
	if err != nil {
		return store.ErrTriageOff
	}
	return a.st.ReportTriage(addr, r)
}

// TriageRuns returns the runs kept for a mailbox, newest first.
func (a *Admin) TriageRuns(address string) ([]store.TriageReport, error) {
	return a.st.TriageRuns(address)
}

// appPasswordsHeld counts the places among the ten that are taken, one held for a triage
// password not made yet included.
func appPasswordsHeld(snap store.Snapshot, addr string) int {
	mine := appPasswordsOf(snap, addr)
	t, on := snap.TriageOf(addr)
	if on && !slices.ContainsFunc(mine, func(p store.AppPassword) bool { return p.ID == t.PasswordID }) {
		return len(mine) + 1
	}
	return len(mine)
}

func limitReached(addr string) error {
	return kindError{ErrLimitReached, fmt.Sprintf("%s already has %d app passwords; revoke one first", addr, store.MaxAppPasswords)}
}

func nameTaken(ps []store.AppPassword, name string) bool {
	return slices.ContainsFunc(ps, func(p store.AppPassword) bool { return store.NameKey(p.Name) == store.NameKey(name) })
}

func freeSlot(ps []store.AppPassword) int {
	slot := 1
	for slices.ContainsFunc(ps, func(p store.AppPassword) bool { return p.Slot == slot }) {
		slot++
	}
	return slot
}
