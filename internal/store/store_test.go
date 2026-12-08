package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestHashPassword(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "{BLF-CRYPT}$2y$10$") {
		t.Fatalf("hash = %q", h)
	}
	if err := bcrypt.CompareHashAndPassword([]byte("$2a$"+strings.TrimPrefix(h, "{BLF-CRYPT}$2y$")), []byte("correct horse battery")); err != nil {
		t.Errorf("hash does not verify: %v", err)
	}
}

func TestReopenAndVerbatimHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	const imported = "{BLF-CRYPT}$2y$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ012345"
	s, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := s.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.AddDomain("example.test"); err != nil {
		t.Fatal(err)
	}
	if err := tx.AddMailbox(Mailbox{Address: "a@example.test", Hash: imported, State: Active}); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s, err = Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer s.Close()
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Mailboxes) != 1 || snap.Mailboxes[0].Hash != imported {
		t.Errorf("snapshot = %+v", snap)
	}
}

func TestRollbackDiscards(t *testing.T) {
	s, err := Create(filepath.Join(t.TempDir(), "store.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tx, _ := s.Begin()
	if err := tx.AddDomain("example.test"); err != nil {
		t.Fatal(err)
	}
	tx.Rollback()
	if snap, _ := s.Snapshot(); len(snap.Domains) != 0 {
		t.Errorf("rolled-back domain visible: %+v", snap)
	}
}

func TestOpenNeverCreatesAndCreateNeverReplaces(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	if _, err := Open(path); err == nil {
		t.Fatal("Open succeeded on a missing file")
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("Open created the file")
	}
	s, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("created file: %v %v", st, err)
	}
	if _, err := Create(path); err == nil {
		t.Error("Create succeeded on an existing file")
	}
}

func TestCheckPassword(t *testing.T) {
	h, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if !CheckPassword(h, "correct horse battery") || CheckPassword(h, "correct horse batterx") {
		t.Fatal("a $2y hash does not check")
	}
	for _, variant := range []string{"$2a", "$2b"} {
		if !CheckPassword(HashPrefix+variant+strings.TrimPrefix(h, HashPrefix+"$2y"), "correct horse battery") {
			t.Errorf("a %s hash does not check", variant)
		}
	}
	for _, bad := range []string{"", strings.TrimPrefix(h, HashPrefix), "{SSHA256}x", HashPrefix + "$2x" + h[len(HashPrefix)+3:], HashPrefix} {
		if CheckPassword(bad, "correct horse battery") {
			t.Errorf("hash %q matched", bad)
		}
	}
	if CheckPassword(h, strings.Repeat("x", 73)) {
		t.Error("a 73-byte password matched")
	}
}

func TestConcurrentOpenMigratesOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	s, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	s.Close()
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("DROP TABLE app_passwords; PRAGMA user_version = 2"); err != nil {
		t.Fatal(err)
	}
	db.Close()

	const openers = 8
	start := make(chan struct{})
	errs := make(chan error, openers)
	var wg sync.WaitGroup
	for range openers {
		wg.Go(func() {
			<-start
			s, err := Open(path)
			if err == nil {
				s.Close()
			}
			errs <- err
		})
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("concurrent Open: %v", err)
		}
	}

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var v int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		t.Fatal(err)
	}
	if v != len(migrations) {
		t.Errorf("user_version = %d, want %d", v, len(migrations))
	}
}
