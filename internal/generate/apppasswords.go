package generate

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/kspears/mailstack/internal/store"
	"github.com/kspears/mailstack/internal/validate"
)

// The kinds of app password refusal a caller may need to tell apart; each error the
// operations below return for one wraps it.
var (
	ErrNameTaken     = errors.New("app password name taken")
	ErrLimitReached  = errors.New("app password limit reached")
	ErrNoAppPassword = errors.New("no such app password")
	ErrInvalidName   = validate.ErrAppPasswordName
)

type kindError struct {
	kind error
	msg  string
}

func (e kindError) Error() string { return e.msg }
func (e kindError) Unwrap() error { return e.kind }

// AddAppPassword creates an app password for a mailbox in its lowest free slot and
// returns the summary and the password, which exists nowhere else afterwards.
func (a *Admin) AddAppPassword(actor, address, name string, canSend, canDelete bool) (summary string, added store.AppPassword, secret string, err error) {
	addr, err := validate.Address(address)
	if err != nil {
		return "", added, "", err
	}
	name, err = validate.AppPasswordName(name)
	if err != nil {
		return "", added, "", err
	}
	secret = store.NewAppPasswordSecret()
	summary, err = a.change(actor, func(tx *store.Tx, snap store.Snapshot) (change, error) {
		if !hasMailbox(snap, addr) {
			return change{}, fmt.Errorf("no mailbox %s", addr)
		}
		mine := appPasswordsOf(snap, addr)
		if nameTaken(mine, name) {
			return change{}, kindError{ErrNameTaken, fmt.Sprintf("%s already has an app password named %q", addr, name)}
		}
		if appPasswordsHeld(snap, addr) >= store.MaxAppPasswords {
			return change{}, limitReached(addr)
		}
		p := store.AppPassword{
			ID: store.NewAppPasswordID(), Mailbox: addr, Slot: freeSlot(mine), Name: name,
			Hash: store.HashAppPassword(secret), CanSend: canSend, CanDelete: canDelete,
			Created: a.cfg.Now(), CreatedBy: actor,
		}
		if err := tx.AddAppPassword(p); err != nil {
			return change{}, err
		}
		added = p
		return change{"apppassword.add", fmt.Sprintf("%s %s (%s)", addr, name, p.Access()),
			fmt.Sprintf("added app password %q for %s (%s)", name, addr, p.Access())}, nil
	})
	if err != nil {
		return "", store.AppPassword{}, "", err
	}
	return summary, added, secret, nil
}

// RevokeAppPassword removes the mailbox's app password with that name, case ignored.
func (a *Admin) RevokeAppPassword(actor, address, name string) (string, error) {
	key := store.NameKey(strings.TrimSpace(name))
	return a.revoke(actor, address, func(p store.AppPassword) bool { return store.NameKey(p.Name) == key },
		func(addr string) string { return fmt.Sprintf("%s has no app password named %q", addr, name) })
}

// RevokeAppPasswordByID removes the mailbox's app password with that id.
func (a *Admin) RevokeAppPasswordByID(actor, address, id string) (string, error) {
	return a.revoke(actor, address, func(p store.AppPassword) bool { return p.ID == id },
		func(addr string) string { return fmt.Sprintf("%s has no such app password", addr) })
}

func (a *Admin) revoke(actor, address string, match func(store.AppPassword) bool, missing func(addr string) string) (string, error) {
	addr, err := validate.Address(address)
	if err != nil {
		return "", err
	}
	return a.changeMany(actor, func(tx *store.Tx, snap store.Snapshot) (changes, error) {
		mine := appPasswordsOf(snap, addr)
		i := slices.IndexFunc(mine, match)
		if i < 0 {
			return changes{}, kindError{ErrNoAppPassword, missing(addr)}
		}
		p := mine[i]
		if err := tx.RemoveAppPassword(p.ID); err != nil {
			return changes{}, err
		}
		c := changes{fmt.Sprintf("revoked app password %q of %s", p.Name, addr), []logLine{{"apppassword.revoke", addr + " " + p.Name}}}
		if t, on := snap.TriageOf(addr); on && t.PasswordID == p.ID {
			// Left on, triage would only ask for another.
			off, err := stopTriage(tx, snap, addr)
			if err != nil {
				return changes{}, err
			}
			c.summary += "; daily triage is now off"
			c.log = append(c.log, off...)
		}
		return c, nil
	})
}

// RevokeAllAppPasswords removes every app password of a mailbox in one change, logging
// one entry for each.
func (a *Admin) RevokeAllAppPasswords(actor, address string) (string, error) {
	addr, err := validate.Address(address)
	if err != nil {
		return "", err
	}
	return a.changeMany(actor, func(tx *store.Tx, snap store.Snapshot) (changes, error) {
		if !hasMailbox(snap, addr) {
			return changes{}, fmt.Errorf("no mailbox %s", addr)
		}
		n, logs, err := removeAppPasswords(tx, snap, addr)
		return changes{fmt.Sprintf("revoked %d app passwords of %s", n, addr), logs}, err
	})
}

// removeAppPasswords removes every app password of addr, and switches off its triage, which
// would otherwise ask for a new one. It returns how many it removed and the change-log entries.
func removeAppPasswords(tx *store.Tx, snap store.Snapshot, addr string) (int, []logLine, error) {
	var logs []logLine
	for _, p := range appPasswordsOf(snap, addr) {
		if err := tx.RemoveAppPassword(p.ID); err != nil {
			return 0, nil, err
		}
		logs = append(logs, logLine{"apppassword.revoke", addr + " " + p.Name})
	}
	n := len(logs)
	off, err := stopTriage(tx, snap, addr)
	return n, append(logs, off...), err
}

// AppPasswords lists a mailbox's app passwords, newest first.
func (a *Admin) AppPasswords(address string) ([]store.AppPassword, error) {
	addr, err := validate.Address(address)
	if err != nil {
		return nil, err
	}
	snap, err := a.st.Snapshot()
	if err != nil {
		return nil, err
	}
	if !hasMailbox(snap, addr) {
		return nil, fmt.Errorf("no mailbox %s", addr)
	}
	return newestFirst(appPasswordsOf(snap, addr)), nil
}

func appPasswordsOf(snap store.Snapshot, addr string) []store.AppPassword {
	var out []store.AppPassword
	for _, p := range snap.AppPasswords {
		if p.Mailbox == addr {
			out = append(out, p)
		}
	}
	return out
}

func newestFirst(ps []store.AppPassword) []store.AppPassword {
	slices.SortStableFunc(ps, func(x, y store.AppPassword) int {
		if c := y.Created.Compare(x.Created); c != 0 {
			return c
		}
		return y.Slot - x.Slot
	})
	return ps
}
