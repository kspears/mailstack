// Package generate renders the lookup files postfix and dovecot read, and
// applies them all-or-nothing.
package generate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/kspears/mailstack/internal/store"
)

const (
	FileUsers       = "dovecot/users"
	FileDomains     = "postfix/domains"
	FileMailboxes   = "postfix/mailboxes"
	FileAliases     = "postfix/aliases"
	FileSenderLogin = "postfix/sender_login"
)

// The app password files: one pair per slot. dovecot has a passdb per slot reading
// dovecot/app/<protocol>.<slot>; postfix asks dovecot with protocol "smtp", so an app
// password that may not send is in the imap file only.
const appDir = "dovecot/app"

// AppFile is the file of one slot for one protocol, "imap" or "smtp".
func AppFile(protocol string, slot int) string {
	return appDir + "/" + protocol + "." + strconv.Itoa(slot)
}

// appFiles are optional in the generation in use: one written before app passwords
// existed lacks them, and that means "no app passwords".
var appFiles = func() []string {
	var names []string
	for slot := 1; slot <= store.MaxAppPasswords; slot++ {
		names = append(names, AppFile("imap", slot), AppFile("smtp", slot))
	}
	return names
}()

var fileNames = append([]string{FileUsers, FileDomains, FileMailboxes, FileAliases, FileSenderLogin}, appFiles...)

// isSecretFile reports whether a file holds password hashes: 0400, owned by dovecot's auth user.
func isSecretFile(name string) bool { return name == FileUsers || strings.HasPrefix(name, appDir+"/") }

// Files maps a path relative to a generation directory to its content.
type Files map[string]string

// Render produces every generated file for snap, from the store alone. snap must be
// consistent. dovecot/users leaves uid, gid and home empty: dovecot's own settings
// supply them.
func Render(snap store.Snapshot) Files {
	var users, domains, mailboxes, aliases []string
	active := map[string]bool{} // the mailboxes that may log in
	for _, d := range snap.Domains {
		domains = append(domains, d+" OK")
	}
	for _, m := range snap.Mailboxes {
		if m.State == store.Disabled {
			continue
		}
		line := m.Address + ":" + m.Hash + "::::::"
		if m.State == store.ReceiveOnly {
			line += "nologin=y"
		}
		users = append(users, line)
		mailboxes = append(mailboxes, m.Address+" OK")
		active[m.Address] = m.State == store.Active
	}
	for _, a := range snap.Aliases {
		aliases = append(aliases, a.Address+" "+strings.Join(a.Targets, ","))
	}
	files := Files{
		FileUsers:       join(users),
		FileDomains:     join(domains),
		FileMailboxes:   join(mailboxes),
		FileAliases:     join(aliases),
		FileSenderLogin: join(senderLogin(snap, active)),
	}
	maps.Copy(files, renderAppPasswords(snap, active))
	return files
}

// renderAppPasswords writes every slot file, empty when unused. Only active mailboxes'
// app passwords are listed. A password without "can delete" carries
// userdb_acl_groups=nodelete on its imap line, which puts the session in the group
// dovecot's acl entry strips of the delete, expunge and folder-delete rights.
func renderAppPasswords(snap store.Snapshot, active map[string]bool) Files {
	lines := map[string][]string{}
	for _, p := range snap.AppPasswords {
		if !active[p.Mailbox] {
			continue
		}
		line := p.Mailbox + ":" + p.Hash + "::::::"
		imap := line
		if !p.CanDelete {
			imap += "userdb_acl_groups=nodelete"
		}
		lines[AppFile("imap", p.Slot)] = append(lines[AppFile("imap", p.Slot)], imap)
		if p.CanSend {
			lines[AppFile("smtp", p.Slot)] = append(lines[AppFile("smtp", p.Slot)], line)
		}
	}
	files := Files{}
	for _, name := range appFiles {
		files[name] = join(lines[name])
	}
	return files
}

func senderLogin(snap store.Snapshot, active map[string]bool) []string {
	// An alias whose members may not send as it is left out, which also stops an alias
	// that delivers through it from giving them that right.
	targets := map[string][]string{}
	for _, a := range snap.Aliases {
		if !a.NoMemberSend {
			targets[a.Address] = a.Targets
		}
	}
	logins := map[string]map[string]bool{}
	allow := func(sender, login string) {
		if !active[login] {
			return
		}
		if logins[sender] == nil {
			logins[sender] = map[string]bool{}
		}
		logins[sender][login] = true
	}
	for m := range active {
		allow(m, m)
	}
	for _, g := range snap.Grants {
		allow(g.Address, g.Mailbox)
	}
	for _, a := range snap.Aliases {
		for _, m := range deliversTo(a.Address, targets, active, map[string]bool{}) {
			allow(a.Address, m)
		}
	}
	var lines []string
	for _, s := range slices.Sorted(maps.Keys(logins)) {
		lines = append(lines, s+" "+strings.Join(slices.Sorted(maps.Keys(logins[s])), ","))
	}
	return lines
}

// deliversTo returns the active mailboxes reachable from alias through chains of aliases.
func deliversTo(alias string, targets map[string][]string, active, seen map[string]bool) []string {
	if seen[alias] {
		return nil
	}
	seen[alias] = true
	var out []string
	for _, t := range targets[alias] {
		if active[t] {
			out = append(out, t)
			continue
		}
		out = append(out, deliversTo(t, targets, active, seen)...)
	}
	return out
}

func join(lines []string) string {
	slices.Sort(lines)
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

// ID names a generation: a sortable UTC timestamp plus a short content hash.
func (f Files) ID(at time.Time) string {
	h := sha256.New()
	for _, name := range fileNames {
		fmt.Fprintf(h, "%s\x00%s\x00", name, f[name])
	}
	return at.UTC().Format("20060102T150405.000000Z") + "-" + hex.EncodeToString(h.Sum(nil))[:8]
}

// Equal reports whether two file sets have identical content.
func (f Files) Equal(g Files) bool {
	return len(f) == len(g) && !slices.ContainsFunc(fileNames, func(n string) bool { return f[n] != g[n] })
}
