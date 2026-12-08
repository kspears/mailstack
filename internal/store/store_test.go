package store

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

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
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	old := len(migrations) - 1
	for _, q := range migrations[:old] {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.Exec(fmt.Sprintf("PRAGMA user_version = %d", old)); err != nil {
		t.Fatal(err)
	}
	db.Close()

	start := make(chan struct{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			<-start
			s, err := Open(path)
			if err != nil {
				t.Errorf("concurrent Open: %v", err)
				return
			}
			s.Close()
		})
	}
	close(start)
	wg.Wait()

	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if v, err := schemaVersion(s.db); err != nil || v != len(migrations) {
		t.Errorf("user_version = %d, %v; want %d", v, err, len(migrations))
	}
}

// A transaction that reads before it writes waits for another writer instead of
// failing with SQLITE_BUSY when it comes to write.
func TestReadThenWriteWaitsForWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "store.db")
	s1, err := Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s1.Close()
	s2, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()

	tx1, err := s1.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx1.Rollback()
	if err := tx1.AddDomain("one.test"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error)
	go func() {
		tx2, err := s2.Begin()
		if err != nil {
			done <- err
			return
		}
		defer tx2.Rollback()
		if _, err := tx2.Snapshot(); err != nil {
			done <- err
			return
		}
		if err := tx2.AddDomain("two.test"); err != nil {
			done <- err
			return
		}
		done <- tx2.Commit()
	}()
	time.Sleep(200 * time.Millisecond)
	if err := tx1.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("second writer: %v", err)
	}
	if snap, _ := s1.Snapshot(); len(snap.Domains) != 2 {
		t.Errorf("domains = %v, want both", snap.Domains)
	}
}
