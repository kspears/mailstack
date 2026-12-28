package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestAppPasswordSecretAndHash(t *testing.T) {
	form := regexp.MustCompile(`^[a-z]{4}(-[a-z]{4}){3}$`)
	seen := map[string]bool{}
	for range 50 {
		s := NewAppPasswordSecret()
		if !form.MatchString(s) || seen[s] {
			t.Fatalf("secret %q: wrong form or repeated", s)
		}
		seen[s] = true
	}
	h := HashAppPassword("abcd-efgh-ijkl-mnop")
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(h, "{SSHA256}"))
	if !strings.HasPrefix(h, "{SSHA256}") || err != nil || len(raw) != 32+16 {
		t.Fatalf("hash %q is not {SSHA256} with a 16-byte salt", h)
	}
	sum := sha256.Sum256(append([]byte("abcd-efgh-ijkl-mnop"), raw[32:]...))
	if string(sum[:]) != string(raw[:32]) {
		t.Error("hash does not verify the way dovecot's SSHA256 does")
	}
	if HashAppPassword("abcd-efgh-ijkl-mnop") == h {
		t.Error("two hashes of one password share a salt")
	}
}

func TestAccess(t *testing.T) {
	for _, c := range []struct {
		send, del bool
		want      string
	}{
		{false, false, "cannot send or delete"},
		{true, false, "can send"},
		{false, true, "can delete"},
		{true, true, "can send and delete"},
	} {
		if got := (AppPassword{CanSend: c.send, CanDelete: c.del}).Access(); got != c.want {
			t.Errorf("send=%v delete=%v: %q, want %q", c.send, c.del, got, c.want)
		}
	}
}

func TestAppPasswordsInStore(t *testing.T) {
	s, err := Create(filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tx, err := s.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(tx.AddDomain("example.test"))
	must(tx.AddMailbox(Mailbox{Address: "a@example.test", Hash: "h", State: Active}))
	at := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	p := AppPassword{ID: "id1", Mailbox: "a@example.test", Slot: 1, Name: "Claude MCP", Hash: "{SSHA256}x", CanSend: true, Created: at, CreatedBy: "cli:alex"}
	must(tx.AddAppPassword(p))
	if err := tx.AddAppPassword(AppPassword{ID: "id2", Mailbox: "a@example.test", Slot: 2, Name: "claude mcp", Created: at}); err == nil {
		t.Error("a second name differing only in case was stored")
	}
	if err := tx.AddAppPassword(AppPassword{ID: "id3", Mailbox: "a@example.test", Slot: 1, Name: "Other", Created: at}); err == nil {
		t.Error("a second password in slot 1 was stored")
	}
	if err := tx.AddAppPassword(AppPassword{ID: "id4", Mailbox: "a@example.test", Slot: 11, Name: "Eleven", Created: at}); err == nil {
		t.Error("slot 11 was stored")
	}
	snap, err := tx.Snapshot()
	must(err)
	if len(snap.AppPasswords) != 1 || snap.AppPasswords[0] != p {
		t.Fatalf("snapshot app passwords = %+v, want [%+v]", snap.AppPasswords, p)
	}
	must(tx.RemoveMailbox("a@example.test"))
	snap, err = tx.Snapshot()
	must(err)
	if len(snap.AppPasswords) != 0 {
		t.Errorf("removing the mailbox left %+v", snap.AppPasswords)
	}
}

// A store made before app passwords (schema version 2) gains the table and keeps its
// accounts; a store from a newer mailctl is refused.
func TestMigrationFromVersion2AndNewerRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{schema, authSchema, "INSERT INTO domains VALUES ('example.test')", "PRAGMA user_version = 2"} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	db.Close()
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	snap, err := s.Snapshot()
	if err != nil || len(snap.Domains) != 1 {
		t.Fatalf("after migrating: %+v, %v", snap, err)
	}
	var v int
	s.db.QueryRow("PRAGMA user_version").Scan(&v)
	if v != len(migrations) {
		t.Errorf("user_version = %d, want %d", v, len(migrations))
	}
	s.db.Exec(fmt.Sprintf("PRAGMA user_version = %d", len(migrations)+1))
	s.Close()
	if _, err := Open(path); err == nil || !strings.Contains(err.Error(), "newer mailctl") {
		t.Errorf("opening a store one version ahead: %v, want a refusal naming a newer mailctl", err)
	}
}

// Aliases made before groups (schema version 3) stay ordinary aliases whose recipients may
// send as them.
func TestMigrationKeepsAliasesAsTheyWere(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{schema, authSchema, appPasswordSchema, "INSERT INTO aliases (address) VALUES ('info@example.test')",
		"INSERT INTO alias_targets VALUES ('info@example.test', 0, 'a@example.test'), ('info@example.test', 1, 'b@example.test')", "PRAGMA user_version = 3"} {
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
	snap, err := s.Snapshot()
	if err != nil || len(snap.Aliases) != 1 || len(snap.Aliases[0].Targets) != 2 || snap.Aliases[0].Group || snap.Aliases[0].NoMemberSend {
		t.Fatalf("after migrating: %+v, %v", snap.Aliases, err)
	}
}
