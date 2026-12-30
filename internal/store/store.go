// Package store keeps accounts and the change log in one SQLite file.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

type State string

const (
	Active      State = "active"
	ReceiveOnly State = "receive-only"
	Disabled    State = "disabled"
)

// HashPrefix starts every password hash: dovecot's bcrypt scheme.
const HashPrefix = "{BLF-CRYPT}"

func ParseState(s string) (State, error) {
	switch st := State(s); st {
	case Active, ReceiveOnly, Disabled:
		return st, nil
	}
	return "", fmt.Errorf("unknown state %q; use active, receive-only or disabled", s)
}

type Mailbox struct {
	Address string
	Hash    string
	State   State
	Name    string
}

// Alias delivers to its targets. The active mailboxes it reaches may also send as it,
// unless NoMemberSend is set. Group marks one managed as a distribution group; it changes
// where the alias is shown, not how it delivers.
type Alias struct {
	Address      string
	Targets      []string
	Group        bool
	NoMemberSend bool
}

type Grant struct {
	Mailbox string
	Address string
}

type LogEntry struct {
	Time    time.Time
	Actor   string
	Action  string
	Subject string
}

// Snapshot is the whole account set, every slice sorted by address; app passwords
// by mailbox, then slot.
type Snapshot struct {
	Domains      []string
	Mailboxes    []Mailbox
	Aliases      []Alias
	Grants       []Grant
	AppPasswords []AppPassword
	Triage       []Triage
}

// HoldsAccounts reports whether the snapshot has any domain, mailbox or alias.
func (s Snapshot) HoldsAccounts() bool {
	return len(s.Domains)+len(s.Mailboxes)+len(s.Aliases) > 0
}

// ReplacedName is where a file or directory that is being replaced at path is
// kept: path.replaced-<UTC timestamp>.
func ReplacedName(path string, at time.Time) string {
	return path + ".replaced-" + at.UTC().Format("20060102T150405Z")
}

// HashPassword returns a bcrypt hash in dovecot's {BLF-CRYPT} form with the $2y$ prefix.
func HashPassword(password string) (string, error) {
	h, err := bcrypt.GenerateFromPassword([]byte(password), 10)
	if err != nil {
		return "", fmt.Errorf("hash password: %w", err)
	}
	return HashPrefix + "$2y" + strings.TrimPrefix(string(h), "$2a"), nil
}

// CheckPassword reports whether password matches a {BLF-CRYPT} hash, whichever bcrypt
// variant ($2a, $2b or $2y) it carries. A hash of any other form, and a password bcrypt
// cannot take (over 72 bytes), never match.
func CheckPassword(hash, password string) bool {
	h, ok := strings.CutPrefix(hash, HashPrefix)
	if !ok || len(h) < 4 || h[:2] != "$2" || !strings.ContainsRune("aby", rune(h[2])) {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte("$2a"+h[3:]), []byte(password)) == nil
}

const schema = `
CREATE TABLE domains (name TEXT PRIMARY KEY);
CREATE TABLE mailboxes (
	address TEXT PRIMARY KEY,
	hash    TEXT NOT NULL,
	state   TEXT NOT NULL CHECK (state IN ('active','receive-only','disabled')),
	name    TEXT NOT NULL DEFAULT ''
);
CREATE TABLE aliases (address TEXT PRIMARY KEY);
CREATE TABLE alias_targets (
	alias    TEXT NOT NULL REFERENCES aliases(address) ON DELETE CASCADE,
	position INTEGER NOT NULL,
	target   TEXT NOT NULL,
	PRIMARY KEY (alias, position)
);
CREATE TABLE sendas (
	mailbox TEXT NOT NULL REFERENCES mailboxes(address) ON DELETE CASCADE,
	address TEXT NOT NULL,
	PRIMARY KEY (mailbox, address)
);
CREATE TABLE log (
	id      INTEGER PRIMARY KEY AUTOINCREMENT,
	time    TEXT NOT NULL,
	actor   TEXT NOT NULL,
	action  TEXT NOT NULL,
	subject TEXT NOT NULL
);`

const groupSchema = `
ALTER TABLE aliases ADD COLUMN is_group INTEGER NOT NULL DEFAULT 0;
ALTER TABLE aliases ADD COLUMN no_member_send INTEGER NOT NULL DEFAULT 0;`

// migrations are applied in order; a store's user_version counts how many it has.
// Append only.
var migrations = []string{schema, authSchema, appPasswordSchema, groupSchema, triageSchema, triageRunSchema, instructionsSchema}

type Store struct{ db *sql.DB }

// Open opens the existing database at path and migrates its schema. It never
// creates one: a missing file is an error, see Create.
func Open(path string) (*Store, error) {
	if err := restrict(path); err != nil {
		return nil, err
	}
	return open(path)
}

// Create makes a new empty database at path, which must not exist, with mode 0600:
// the file holds every password hash.
func Create(path string) (*Store, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return open(path)
}

func open(path string) (*Store, error) {
	q := url.Values{}
	// An account change holds the write lock while it waits for postfix to accept
	// the new files, 30 seconds by default. A sign-in arriving meanwhile has to
	// write too (a spent code, a session), and must wait that out, not fail.
	// Every transaction here writes, so each takes the write lock at BEGIN, where
	// the busy timeout applies: a deferred one that read first would get
	// SQLITE_BUSY at once when it came to write.
	q.Add("_txlock", "immediate")
	q.Add("_pragma", "busy_timeout(45000)")
	q.Add("_pragma", "foreign_keys(1)")
	db, err := sql.Open("sqlite", "file:"+url.PathEscape(path)+"?"+q.Encode())
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, fmt.Errorf("migrate %s: %w", path, err)
	}
	return s, nil
}

// restrict tightens an existing database to mode 0600 if it is looser.
func restrict(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o077 == 0 {
		return nil
	}
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("restrict %s to its owner: %w", path, err)
	}
	return nil
}

// migrate brings the schema up to date. Two processes can open an old store at
// once (the admin UI and a mailctl command), so the version is read again inside
// the transaction, which holds the write lock from BEGIN: the one that waited
// finds the migrations done. The first read takes no lock, so opening a current
// store never waits behind an account change.
func (s *Store) migrate() error {
	v, err := schemaVersion(s.db)
	if err != nil {
		return err
	}
	if v == len(migrations) {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if v, err = schemaVersion(tx); err != nil {
		return err
	}
	for ; v < len(migrations); v++ {
		if _, err := tx.Exec(migrations[v]); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", len(migrations))); err != nil {
		return err
	}
	return tx.Commit()
}

// schemaVersion reads the store's user_version and refuses one newer than this
// binary knows.
func schemaVersion(q querier) (int, error) {
	var v int
	if err := q.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		return 0, err
	}
	if v > len(migrations) {
		return 0, fmt.Errorf("the account store is at schema version %d but this mailctl knows only %d; it was written by a newer mailctl, so use that one (or restore a backup made by this one)", v, len(migrations))
	}
	return v, nil
}

func (s *Store) Close() error { return s.db.Close() }

// CopyTo writes a consistent copy of the whole database, change log included, to
// path, which must not exist. VACUUM INTO takes WAL and journal state into account.
func (s *Store) CopyTo(path string) error {
	if _, err := s.db.Exec("VACUUM INTO ?", path); err != nil {
		return fmt.Errorf("copy the account store to %s: %w", path, err)
	}
	return os.Chmod(path, 0o600)
}

type querier interface {
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

// Snapshot reads the current account set.
func (s *Store) Snapshot() (Snapshot, error) { return snapshot(s.db) }

// Log returns the change log, oldest first.
func (s *Store) Log() ([]LogEntry, error) {
	var out []LogEntry
	err := scan(s.db, "SELECT time, actor, action, subject FROM log ORDER BY id", func(r *sql.Rows) error {
		var e LogEntry
		var ts string
		if err := r.Scan(&ts, &e.Actor, &e.Action, &e.Subject); err != nil {
			return err
		}
		var err error
		if e.Time, err = time.Parse(time.RFC3339, ts); err != nil {
			return err
		}
		out = append(out, e)
		return nil
	})
	return out, err
}

func snapshot(q querier) (Snapshot, error) {
	var snap Snapshot
	if err := scan(q, "SELECT name FROM domains ORDER BY name", func(r *sql.Rows) error {
		var d string
		if err := r.Scan(&d); err != nil {
			return err
		}
		snap.Domains = append(snap.Domains, d)
		return nil
	}); err != nil {
		return snap, err
	}
	if err := scan(q, "SELECT address, hash, state, name FROM mailboxes ORDER BY address", func(r *sql.Rows) error {
		var m Mailbox
		if err := r.Scan(&m.Address, &m.Hash, &m.State, &m.Name); err != nil {
			return err
		}
		snap.Mailboxes = append(snap.Mailboxes, m)
		return nil
	}); err != nil {
		return snap, err
	}
	byAlias := map[string]*Alias{}
	if err := scan(q, "SELECT address, is_group, no_member_send FROM aliases ORDER BY address", func(r *sql.Rows) error {
		var a Alias
		if err := r.Scan(&a.Address, &a.Group, &a.NoMemberSend); err != nil {
			return err
		}
		snap.Aliases = append(snap.Aliases, a)
		return nil
	}); err != nil {
		return snap, err
	}
	for i := range snap.Aliases {
		byAlias[snap.Aliases[i].Address] = &snap.Aliases[i]
	}
	if err := scan(q, "SELECT alias, target FROM alias_targets ORDER BY alias, position", func(r *sql.Rows) error {
		var alias, target string
		if err := r.Scan(&alias, &target); err != nil {
			return err
		}
		byAlias[alias].Targets = append(byAlias[alias].Targets, target)
		return nil
	}); err != nil {
		return snap, err
	}
	if err := scan(q, "SELECT mailbox, address FROM sendas ORDER BY mailbox, address", func(r *sql.Rows) error {
		var g Grant
		if err := r.Scan(&g.Mailbox, &g.Address); err != nil {
			return err
		}
		snap.Grants = append(snap.Grants, g)
		return nil
	}); err != nil {
		return snap, err
	}
	var err error
	if snap.AppPasswords, err = appPasswords(q); err != nil {
		return snap, err
	}
	snap.Triage, err = triages(q)
	return snap, err
}

func scan(q querier, query string, each func(*sql.Rows) error, args ...any) error {
	rows, err := q.Query(query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := each(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// Tx is a write transaction. Nothing it does is visible until Commit.
type Tx struct{ tx *sql.Tx }

func (s *Store) Begin() (*Tx, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	return &Tx{tx}, nil
}

func (t *Tx) Commit() error { return t.tx.Commit() }

// Rollback is a no-op after Commit.
func (t *Tx) Rollback() {
	if err := t.tx.Rollback(); err != nil && !errors.Is(err, sql.ErrTxDone) {
		fmt.Fprintln(os.Stderr, "warning: rollback:", err)
	}
}

func (t *Tx) Snapshot() (Snapshot, error) { return snapshot(t.tx) }

// Clear deletes every domain, mailbox, alias, send-as grant and app password, and switches
// triage off everywhere. The change log stays.
func (t *Tx) Clear() error {
	for _, table := range []string{"triage", "app_passwords", "sendas", "alias_targets", "aliases", "mailboxes", "domains"} {
		if _, err := t.tx.Exec("DELETE FROM " + table); err != nil {
			return err
		}
	}
	return nil
}

func (t *Tx) AddDomain(name string) error {
	_, err := t.tx.Exec("INSERT INTO domains (name) VALUES (?)", name)
	return err
}

func (t *Tx) RemoveDomain(name string) error {
	_, err := t.tx.Exec("DELETE FROM domains WHERE name = ?", name)
	return err
}

// AddMailbox stores m.Hash verbatim.
func (t *Tx) AddMailbox(m Mailbox) error {
	_, err := t.tx.Exec("INSERT INTO mailboxes (address, hash, state, name) VALUES (?, ?, ?, ?)",
		m.Address, m.Hash, m.State, m.Name)
	return err
}

func (t *Tx) SetHash(address, hash string) error {
	_, err := t.tx.Exec("UPDATE mailboxes SET hash = ? WHERE address = ?", hash, address)
	return err
}

func (t *Tx) SetState(address string, state State) error {
	_, err := t.tx.Exec("UPDATE mailboxes SET state = ? WHERE address = ?", state, address)
	return err
}

// RemoveMailbox also removes the mailbox's send-as grants, app passwords and triage.
func (t *Tx) RemoveMailbox(address string) error {
	_, err := t.tx.Exec("DELETE FROM mailboxes WHERE address = ?", address)
	return err
}

func (t *Tx) AddAlias(a Alias) error {
	if _, err := t.tx.Exec("INSERT INTO aliases (address, is_group, no_member_send) VALUES (?, ?, ?)",
		a.Address, a.Group, a.NoMemberSend); err != nil {
		return err
	}
	for i, target := range a.Targets {
		if _, err := t.tx.Exec("INSERT INTO alias_targets (alias, position, target) VALUES (?, ?, ?)",
			a.Address, i, target); err != nil {
			return err
		}
	}
	return nil
}

func (t *Tx) RemoveAlias(address string) error {
	_, err := t.tx.Exec("DELETE FROM aliases WHERE address = ?", address)
	return err
}

func (t *Tx) AddGrant(g Grant) error {
	_, err := t.tx.Exec("INSERT INTO sendas (mailbox, address) VALUES (?, ?)", g.Mailbox, g.Address)
	return err
}

func (t *Tx) RemoveGrant(g Grant) error {
	_, err := t.tx.Exec("DELETE FROM sendas WHERE mailbox = ? AND address = ?", g.Mailbox, g.Address)
	return err
}

// Log records a change. Subject must never carry a password or hash.
func (t *Tx) Log(at time.Time, actor, action, subject string) error {
	_, err := t.tx.Exec("INSERT INTO log (time, actor, action, subject) VALUES (?, ?, ?, ?)",
		at.UTC().Format(time.RFC3339), actor, action, subject)
	return err
}
