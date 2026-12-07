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
		if slices.ContainsFunc(mine, func(p store.AppPassword) bool { return store.NameKey(p.Name) == store.NameKey(name) }) {
			return change{}, kindError{ErrNameTaken, fmt.Sprintf("%s already has an app password named %q", addr, name)}
		}
		if len(mine) >= store.MaxAppPasswords {
			return change{}, kindError{ErrLimitReached, fmt.Sprintf("%s already has %d app passwords; revoke one first", addr, store.MaxAppPasswords)}
		}
		slot := 1
		for slices.ContainsFunc(mine, func(p store.AppPassword) bool { return p.Slot == slot }) {
			slot++
		}
		p := store.AppPassword{
			ID: store.NewAppPasswordID(), Mailbox: addr, Slot: slot, Name: name,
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
	return a.change(actor, func(tx *store.Tx, snap store.Snapshot) (change, error) {
		mine := appPasswordsOf(snap, addr)
		i := slices.IndexFunc(mine, match)
		if i < 0 {
			return change{}, kindError{ErrNoAppPassword, missing(addr)}
		}
		p := mine[i]
		if err := tx.RemoveAppPassword(p.ID); err != nil {
			return change{}, err
		}
		return change{"apppassword.revoke", addr + " " + p.Name, fmt.Sprintf("revoked app password %q of %s", p.Name, addr)}, nil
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
		logs, err := removeAppPasswords(tx, snap, addr)
		return changes{fmt.Sprintf("revoked %d app passwords of %s", len(logs), addr), logs}, err
	})
}

// removeAppPasswords removes every app password of addr and returns one change-log
// entry for each.
func removeAppPasswords(tx *store.Tx, snap store.Snapshot, addr string) ([]logLine, error) {
	var logs []logLine
	for _, p := range appPasswordsOf(snap, addr) {
		if err := tx.RemoveAppPassword(p.ID); err != nil {
			return nil, err
		}
		logs = append(logs, logLine{"apppassword.revoke", addr + " " + p.Name})
	}
	return logs, nil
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
