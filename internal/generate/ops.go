package generate

import (
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/kspears/mailstack/internal/store"
	"github.com/kspears/mailstack/internal/validate"
)

// Every operation below takes an actor for the change log (for example
// "cli:alex" or an email), validates, applies atomically, and returns the
// text that follows "ok: ". On error nothing has changed.

func (a *Admin) AddDomain(actor, domain string) (string, error) {
	d, err := validate.Domain(domain)
	if err != nil {
		return "", err
	}
	return a.change(actor, func(tx *store.Tx, snap store.Snapshot) (change, error) {
		if slices.Contains(snap.Domains, d) {
			return change{}, fmt.Errorf("domain %s already exists", d)
		}
		if err := tx.AddDomain(d); err != nil {
			return change{}, err
		}
		return change{"domain.add", d, "added " + d + "; it cannot send or receive until DNS and SES are set up"}, nil
	})
}

func (a *Admin) RemoveDomain(actor, domain string) (string, error) {
	d, err := validate.Domain(domain)
	if err != nil {
		return "", err
	}
	return a.change(actor, func(tx *store.Tx, snap store.Snapshot) (change, error) {
		if !slices.Contains(snap.Domains, d) {
			return change{}, fmt.Errorf("domain %s does not exist", d)
		}
		inDomain := func(address string) bool { _, dom := validate.Split(address); return dom == d }
		var mailboxes, aliases, grants int
		for _, m := range snap.Mailboxes {
			if inDomain(m.Address) {
				mailboxes++
			}
		}
		for _, al := range snap.Aliases {
			if inDomain(al.Address) {
				aliases++
			}
		}
		for _, g := range snap.Grants {
			if inDomain(g.Address) {
				grants++
			}
		}
		if mailboxes+aliases+grants > 0 {
			return change{}, fmt.Errorf("domain %s still has %d mailboxes, %d aliases and %d send-as grants; remove them first", d, mailboxes, aliases, grants)
		}
		if err := tx.RemoveDomain(d); err != nil {
			return change{}, err
		}
		return change{"domain.remove", d, "removed domain " + d}, nil
	})
}

// AddMailbox creates an active mailbox with a bcrypt-hashed password. It refuses
// an address whose mail directory already exists unless adoptExisting is set.
func (a *Admin) AddMailbox(actor, address, name, password string, adoptExisting bool) (string, error) {
	addr, err := validate.HostedName(address)
	if err != nil {
		return "", err
	}
	hash, err := hashChecked(password)
	if err != nil {
		return "", err
	}
	return a.change(actor, func(tx *store.Tx, snap store.Snapshot) (change, error) {
		if hasMailbox(snap, addr) {
			return change{}, fmt.Errorf("mailbox %s already exists", addr)
		}
		if hasAlias(snap, addr) {
			return change{}, fmt.Errorf("%s is already an alias, so a mailbox cannot use that address", addr)
		}
		path := a.MailPath(addr)
		if _, err := os.Stat(path); err == nil && !adoptExisting {
			return change{}, fmt.Errorf("mail for %s still exists at %s", addr, path)
		}
		if err := tx.AddMailbox(store.Mailbox{Address: addr, Hash: hash, State: store.Active, Name: name}); err != nil {
			return change{}, err
		}
		return change{"mailbox.add", addr, "added mailbox " + addr}, nil
	})
}

// SetPassword is an admin's reset. App passwords outlive it unless revokeAll is set, and
// the summary says how many were revoked or left.
func (a *Admin) SetPassword(actor, address, password string, revokeAll bool) (string, error) {
	summary, _, err := a.setPassword(actor, address, password, revokeAll)
	return summary, err
}

// ChangeOwnPassword is an owner's own password change: SetPassword, returning how many
// app passwords it revoked.
func (a *Admin) ChangeOwnPassword(actor, address, password string, revokeAll bool) (int, error) {
	_, revoked, err := a.setPassword(actor, address, password, revokeAll)
	return revoked, err
}

// setPassword sets the password and, with revokeAll, revokes every app password of the
// mailbox, in one change.
func (a *Admin) setPassword(actor, address, password string, revokeAll bool) (summary string, revoked int, err error) {
	addr, err := validate.Address(address)
	if err != nil {
		return "", 0, err
	}
	hash, err := hashChecked(password)
	if err != nil {
		return "", 0, err
	}
	summary, err = a.changeMany(actor, func(tx *store.Tx, snap store.Snapshot) (changes, error) {
		if !hasMailbox(snap, addr) {
			return changes{}, fmt.Errorf("no mailbox %s", addr)
		}
		if err := tx.SetHash(addr, hash); err != nil {
			return changes{}, err
		}
		c := changes{"changed password for " + addr, []logLine{{"mailbox.passwd", addr}}}
		if !revokeAll {
			if n := len(appPasswordsOf(snap, addr)); n > 0 {
				c.summary += "; not revoked: " + countAppPasswords(n)
			}
			return c, nil
		}
		logs, err := removeAppPasswords(tx, snap, addr)
		if err != nil {
			return changes{}, err
		}
		if revoked = len(logs); revoked > 0 {
			c.summary += "; revoked " + countAppPasswords(revoked)
		}
		c.log = append(c.log, logs...)
		return c, nil
	})
	if err != nil {
		return "", 0, err
	}
	return summary, revoked, nil
}

func countAppPasswords(n int) string {
	if n == 1 {
		return "1 app password"
	}
	return fmt.Sprintf("%d app passwords", n)
}

func (a *Admin) SetMailboxState(actor, address string, state store.State) (string, error) {
	addr, err := validate.Address(address)
	if err != nil {
		return "", err
	}
	if _, err := store.ParseState(string(state)); err != nil {
		return "", err
	}
	return a.change(actor, func(tx *store.Tx, snap store.Snapshot) (change, error) {
		if !hasMailbox(snap, addr) {
			return change{}, fmt.Errorf("no mailbox %s", addr)
		}
		if by := validate.AliasesTargeting(snap, addr); state == store.Disabled && len(by) > 0 {
			return change{}, fmt.Errorf("cannot set %s to disabled: alias %s still delivers to it; set it to receive-only to stop sign-ins now, or remove or retarget the alias first", addr, strings.Join(by, ", "))
		}
		if err := tx.SetState(addr, state); err != nil {
			return change{}, err
		}
		return change{"mailbox.state", addr + " " + string(state), fmt.Sprintf("set %s to %s", addr, state)}, nil
	})
}

// RemoveMailbox removes the account and its send-as grants. Mail on disk is left alone.
func (a *Admin) RemoveMailbox(actor, address string) (string, error) {
	addr, err := validate.Address(address)
	if err != nil {
		return "", err
	}
	return a.change(actor, func(tx *store.Tx, snap store.Snapshot) (change, error) {
		if !hasMailbox(snap, addr) {
			return change{}, fmt.Errorf("no mailbox %s", addr)
		}
		if err := refuseIfTargeted(snap, addr); err != nil {
			return change{}, err
		}
		if err := tx.RemoveMailbox(addr); err != nil {
			return change{}, err
		}
		return change{"mailbox.remove", addr, fmt.Sprintf("removed %s; mail left in place at %s; mailbox purge-removed deletes it after %d days", addr, a.MailPath(addr), purgeAfterDays)}, nil
	})
}

func (a *Admin) AddAlias(actor, address string, targets []string) (string, error) {
	return a.addAlias(actor, address, targets, store.Alias{}, "alias")
}

// AddGroup creates a distribution group: an alias whose members may send as it only when
// memberSend is set.
func (a *Admin) AddGroup(actor, address string, members []string, memberSend bool) (string, error) {
	return a.addAlias(actor, address, members, store.Alias{Group: true, NoMemberSend: !memberSend}, "group")
}

// addAlias creates an alias with like's settings; kind is what messages and the log call it.
func (a *Admin) addAlias(actor, address string, targets []string, like store.Alias, kind string) (string, error) {
	addr, err := validate.HostedName(address)
	if err != nil {
		return "", err
	}
	norm, err := aliasTargets(kind, addr, targets)
	if err != nil {
		return "", err
	}
	return a.change(actor, func(tx *store.Tx, snap store.Snapshot) (change, error) {
		if hasMailbox(snap, addr) {
			return change{}, fmt.Errorf("%s is already a mailbox, so %s cannot use that address", addr, withArticle(kind))
		}
		if old, ok := findAlias(snap, addr); ok {
			return change{}, fmt.Errorf("%s %s already exists", aliasKind(old), addr)
		}
		like.Address, like.Targets = addr, norm
		if err := tx.AddAlias(like); err != nil {
			return change{}, err
		}
		list := strings.Join(norm, ",")
		return change{kind + ".add", addr + " -> " + list + sendNote(like), fmt.Sprintf("added %s %s -> %s", kind, addr, list)}, nil
	})
}

// SetAliasTargets replaces the targets of an alias or group in one change, so the address
// never stops existing the way it would across a remove and an add.
func (a *Admin) SetAliasTargets(actor, address string, targets []string) (string, error) {
	return a.setAlias(actor, address, targets, func(*store.Alias) {})
}

// SetGroup replaces a group's members and whether they may send as it, in one change. An
// ordinary alias becomes a group.
func (a *Admin) SetGroup(actor, address string, members []string, memberSend bool) (string, error) {
	return a.setAlias(actor, address, members, func(al *store.Alias) { al.Group, al.NoMemberSend = true, !memberSend })
}

func (a *Admin) setAlias(actor, address string, targets []string, edit func(*store.Alias)) (string, error) {
	addr, err := validate.Address(address)
	if err != nil {
		return "", err
	}
	return a.change(actor, func(tx *store.Tx, snap store.Snapshot) (change, error) {
		al, ok := findAlias(snap, addr)
		if !ok {
			return change{}, fmt.Errorf("no alias %s", addr)
		}
		edit(&al)
		kind := aliasKind(al)
		if al.Targets, err = aliasTargets(kind, addr, targets); err != nil {
			return change{}, err
		}
		if err := tx.RemoveAlias(addr); err != nil {
			return change{}, err
		}
		if err := tx.AddAlias(al); err != nil {
			return change{}, err
		}
		list := strings.Join(al.Targets, ",")
		return change{kind + ".set", addr + " -> " + list + sendNote(al), fmt.Sprintf("%s %s now delivers to %s", kind, addr, list)}, nil
	})
}

func aliasKind(a store.Alias) string {
	if a.Group {
		return "group"
	}
	return "alias"
}

func withArticle(kind string) string {
	if kind == "alias" {
		return "an alias"
	}
	return "a " + kind
}

// sendNote is the change log's record of a group's sending setting.
func sendNote(a store.Alias) string {
	switch {
	case !a.Group:
		return ""
	case a.NoMemberSend:
		return " (members cannot send as it)"
	}
	return " (members can send as it)"
}

func aliasTargets(kind, address string, targets []string) ([]string, error) {
	if len(targets) == 0 {
		return nil, fmt.Errorf("%s %s needs at least one %s", kind, address, map[string]string{"alias": "target", "group": "member"}[kind])
	}
	norm := make([]string, len(targets))
	var err error
	for i, t := range targets {
		if norm[i], err = validate.Address(t); err != nil {
			return nil, err
		}
	}
	return norm, nil
}

func (a *Admin) RemoveAlias(actor, address string) (string, error) {
	addr, err := validate.Address(address)
	if err != nil {
		return "", err
	}
	return a.change(actor, func(tx *store.Tx, snap store.Snapshot) (change, error) {
		al, ok := findAlias(snap, addr)
		if !ok {
			return change{}, fmt.Errorf("no alias %s", addr)
		}
		if err := refuseIfTargeted(snap, addr); err != nil {
			return change{}, err
		}
		if err := tx.RemoveAlias(addr); err != nil {
			return change{}, err
		}
		kind := aliasKind(al)
		return change{kind + ".remove", addr, "removed " + kind + " " + addr}, nil
	})
}

func (a *Admin) AddSendAs(actor, mailbox, address string) (string, error) {
	g, err := grant(mailbox, address)
	if err != nil {
		return "", err
	}
	return a.change(actor, func(tx *store.Tx, snap store.Snapshot) (change, error) {
		if !hasMailbox(snap, g.Mailbox) {
			return change{}, fmt.Errorf("no mailbox %s", g.Mailbox)
		}
		if slices.Contains(snap.Grants, g) {
			return change{}, fmt.Errorf("%s may already send as %s", g.Mailbox, g.Address)
		}
		if err := tx.AddGrant(g); err != nil {
			return change{}, err
		}
		return change{"sendas.add", g.Mailbox + " -> " + g.Address, fmt.Sprintf("%s may now send as %s", g.Mailbox, g.Address)}, nil
	})
}

func (a *Admin) RemoveSendAs(actor, mailbox, address string) (string, error) {
	g, err := grant(mailbox, address)
	if err != nil {
		return "", err
	}
	return a.change(actor, func(tx *store.Tx, snap store.Snapshot) (change, error) {
		if !slices.Contains(snap.Grants, g) {
			return change{}, fmt.Errorf("%s has no send-as grant for %s", g.Mailbox, g.Address)
		}
		if err := tx.RemoveGrant(g); err != nil {
			return change{}, err
		}
		return change{"sendas.remove", g.Mailbox + " -> " + g.Address, fmt.Sprintf("%s may no longer send as %s", g.Mailbox, g.Address)}, nil
	})
}

func grant(mailbox, address string) (store.Grant, error) {
	m, err := validate.Address(mailbox)
	if err != nil {
		return store.Grant{}, err
	}
	addr, err := validate.Address(address)
	if err != nil {
		return store.Grant{}, err
	}
	return store.Grant{Mailbox: m, Address: addr}, nil
}

func hashChecked(password string) (string, error) {
	if err := validate.MailboxPassword(password); err != nil {
		return "", err
	}
	return store.HashPassword(password)
}

func refuseIfTargeted(snap store.Snapshot, address string) error {
	if by := validate.AliasesTargeting(snap, address); len(by) > 0 {
		return fmt.Errorf("cannot remove %s: alias %s still delivers to it; remove or retarget the alias first", address, strings.Join(by, ", "))
	}
	return nil
}

// ActiveMailbox returns the mailbox at address when it is active, the one state in which
// its owner may log in or use the account API.
func ActiveMailbox(snap store.Snapshot, address string) (store.Mailbox, bool) {
	i := slices.IndexFunc(snap.Mailboxes, func(m store.Mailbox) bool { return m.Address == address })
	if i < 0 || snap.Mailboxes[i].State != store.Active {
		return store.Mailbox{}, false
	}
	return snap.Mailboxes[i], true
}

func hasMailbox(snap store.Snapshot, address string) bool {
	return slices.ContainsFunc(snap.Mailboxes, func(m store.Mailbox) bool { return m.Address == address })
}

func hasAlias(snap store.Snapshot, address string) bool {
	_, ok := findAlias(snap, address)
	return ok
}

func findAlias(snap store.Snapshot, address string) (store.Alias, bool) {
	i := slices.IndexFunc(snap.Aliases, func(al store.Alias) bool { return al.Address == address })
	if i < 0 {
		return store.Alias{}, false
	}
	return snap.Aliases[i], true
}
