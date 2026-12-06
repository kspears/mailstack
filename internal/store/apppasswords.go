package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"math/big"
	"strings"
	"time"
)

// MaxAppPasswords is how many app passwords a mailbox may hold. Each one is a numbered
// slot, and dovecot has one passdb per slot.
const MaxAppPasswords = 10

const appPasswordSchema = `
CREATE TABLE app_passwords (
	id         TEXT PRIMARY KEY,
	mailbox    TEXT NOT NULL REFERENCES mailboxes(address) ON DELETE CASCADE,
	slot       INTEGER NOT NULL CHECK (slot BETWEEN 1 AND 10),
	name       TEXT NOT NULL,
	name_key   TEXT NOT NULL,
	hash       TEXT NOT NULL,
	can_send   INTEGER NOT NULL CHECK (can_send IN (0, 1)),
	can_delete INTEGER NOT NULL CHECK (can_delete IN (0, 1)),
	created    TEXT NOT NULL,
	created_by TEXT NOT NULL,
	UNIQUE (mailbox, slot),
	UNIQUE (mailbox, name_key)
);`

// AppPassword is one extra password of a mailbox, for one mail app or tool. Hash is a
// dovecot {SSHA256} hash; the password itself is never stored.
type AppPassword struct {
	ID        string
	Mailbox   string
	Slot      int
	Name      string
	Hash      string
	CanSend   bool
	CanDelete bool
	Created   time.Time
	CreatedBy string
}

// Access describes the two permissions, in the words the CLI and the change log use.
func (p AppPassword) Access() string {
	switch {
	case p.CanSend && p.CanDelete:
		return "can send and delete"
	case p.CanSend:
		return "can send"
	case p.CanDelete:
		return "can delete"
	}
	return "cannot send or delete"
}

// NameKey is what makes two app password names the same: Unicode lower case.
func NameKey(name string) string { return strings.ToLower(name) }

func appPasswords(q querier) ([]AppPassword, error) {
	var out []AppPassword
	err := scan(q, `SELECT id, mailbox, slot, name, hash, can_send, can_delete, created, created_by
		FROM app_passwords ORDER BY mailbox, slot`, func(r *sql.Rows) error {
		var p AppPassword
		var created string
		if err := r.Scan(&p.ID, &p.Mailbox, &p.Slot, &p.Name, &p.Hash, &p.CanSend, &p.CanDelete, &created, &p.CreatedBy); err != nil {
			return err
		}
		var err error
		if p.Created, err = time.Parse(time.RFC3339, created); err != nil {
			return err
		}
		out = append(out, p)
		return nil
	})
	return out, err
}

// AddAppPassword stores p as given; the caller picks its id, slot and hash.
func (t *Tx) AddAppPassword(p AppPassword) error {
	_, err := t.tx.Exec(`INSERT INTO app_passwords
		(id, mailbox, slot, name, name_key, hash, can_send, can_delete, created, created_by)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.Mailbox, p.Slot, p.Name, NameKey(p.Name), p.Hash, p.CanSend, p.CanDelete,
		p.Created.UTC().Format(time.RFC3339), p.CreatedBy)
	return err
}

func (t *Tx) RemoveAppPassword(id string) error {
	_, err := t.tx.Exec("DELETE FROM app_passwords WHERE id = ?", id)
	return err
}

// NewAppPasswordID returns a random id for an app password.
func NewAppPasswordID() string { return strings.ToLower(rand.Text()) }

// NewAppPasswordSecret returns 16 random lower-case letters in four groups of four
// joined by hyphens, the only form an app password takes.
func NewAppPasswordSecret() (string, error) {
	var b strings.Builder
	for i := range 16 {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		n, err := rand.Int(rand.Reader, big.NewInt(26))
		if err != nil {
			return "", err
		}
		b.WriteByte(byte('a' + n.Int64()))
	}
	return b.String(), nil
}

// HashAppPassword returns a dovecot {SSHA256} hash with a 16-byte salt. The password is
// random and long, so a fast salted hash is enough, and it keeps a failed login cheap
// across ten slots.
func HashAppPassword(secret string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	sum := sha256.Sum256(append([]byte(secret), salt...))
	return "{SSHA256}" + base64.StdEncoding.EncodeToString(append(sum[:], salt...))
}
