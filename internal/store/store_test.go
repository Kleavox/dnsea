package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kleavox/dnsea/internal/seal"
)

func key(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func open(t *testing.T, dir string, k []byte) *Store {
	t.Helper()
	s, err := Open(dir, k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAMissingFileReadsAsAnEmptyState(t *testing.T) {
	state, err := open(t, t.TempDir(), key(1)).Read()
	if err != nil || state.Admin != nil || state.Provider != nil || len(state.People) != 0 || state.People == nil {
		t.Fatalf("got %+v, %v", state, err)
	}
}

func TestTheFileOnDiskIsNotReadableText(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, key(1))
	err := s.Update(func(state *State) error {
		state.People = append(state.People, Person{ID: "p1", Email: "mum@example.com", ClientIDs: []string{"0123456789abcdef0123456789abcdef"}})
		state.Admin = &Admin{Username: "root"}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(dir, File))
	if err != nil {
		t.Fatal(err)
	}
	for _, plain := range []string{"people", "mum@example.com", "0123456789abcdef", "root"} {
		if strings.Contains(string(body), plain) {
			t.Errorf("the file shows %q", plain)
		}
	}
	state, err := open(t, dir, key(1)).Read()
	if err != nil || len(state.People) != 1 || state.People[0].Email != "mum@example.com" || state.Admin.Username != "root" {
		t.Fatalf("got %+v, %v", state, err)
	}
	if _, err := os.Stat(filepath.Join(dir, File+".tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a temporary file was left behind")
	}
}

func TestAnotherKeyIsRefusedAndTheFileIsLeftAlone(t *testing.T) {
	dir := t.TempDir()
	if err := open(t, dir, key(1)).Update(func(state *State) error {
		state.Made = []string{"x"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, File))
	other := open(t, dir, key(2))
	if _, err := other.Read(); !errors.Is(err, ErrKey) {
		t.Fatalf("read with another key: %v", err)
	}
	if err := other.Update(func(state *State) error { return nil }); !errors.Is(err, ErrKey) {
		t.Fatalf("update with another key: %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, File))
	if !bytes.Equal(before, after) {
		t.Fatal("the file changed")
	}
}

func TestAFileSealedUnderTheOldLabelDoesNotOpen(t *testing.T) {
	dir := t.TempDir()
	box, err := seal.New(seal.Derive(key(1), "adns-enroll state"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, File)
	if err := os.WriteFile(path, box.Seal([]byte(`{"people":[]}`), []byte("adns-enroll state v1")), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	if _, err := open(t, dir, key(1)).Read(); !errors.Is(err, ErrKey) {
		t.Fatalf("read: %v", err)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Fatal("the file changed")
	}
}

func TestAFailedChangeWritesNothing(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, key(1))
	s.Update(func(state *State) error {
		state.Made = []string{"kept"}
		return nil
	})
	s.Update(func(state *State) error {
		state.Made = nil
		return errors.New("no")
	})
	state, _ := s.Read()
	if len(state.Made) != 1 {
		t.Fatalf("got %v", state.Made)
	}
}

func TestTidyRunsAfterTheChangeAndBeforeTheStateIsSealed(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, key(1))
	s.Tidy = func(state *State) {
		state.Invites = nil
		state.Ended = slices.DeleteFunc(state.Ended, func(entry Ended) bool { return entry.Sub == "old" })
	}
	err := s.Update(func(state *State) error {
		state.Invites = append(state.Invites, Invite{ID: "i1"})
		state.Ended = append(state.Ended, Ended{Issuer: "https://id.example", Sub: "old"}, Ended{Issuer: "https://id.example", Sub: "new"})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	state, err := open(t, dir, key(1)).Read()
	if err != nil || len(state.Invites) != 0 || len(state.Ended) != 1 || state.Ended[0].Sub != "new" {
		t.Fatalf("got %+v, %v", state, err)
	}
}

func TestAFailedChangeIsNotTidiedOrWritten(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, key(1))
	tidied := false
	s.Tidy = func(*State) { tidied = true }
	if err := s.Update(func(state *State) error {
		state.Made = []string{"lost"}
		return errors.New("no")
	}); err == nil {
		t.Fatal("expected the error")
	}
	if tidied {
		t.Fatal("a failed change was tidied")
	}
	if _, err := os.Stat(filepath.Join(dir, File)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a failed change wrote the file")
	}
}

func TestEndedStartsEmptyAndTheNewFieldsSurviveTheFile(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir, key(1))
	state, err := s.Read()
	if err != nil || state.Ended == nil || len(state.Ended) != 0 {
		t.Fatalf("got %+v, %v", state, err)
	}
	at := time.Date(2026, 12, 15, 9, 0, 0, 0, time.UTC)
	err = s.Update(func(state *State) error {
		state.Admin = &Admin{Username: "root", Link: &Identity{Issuer: "https://id.example", Sub: "s1", Linked: at}, LocalOff: true}
		state.Pending = &Provider{Issuer: "https://next.example"}
		state.Invites = append(state.Invites, Invite{ID: "i1", Email: "ibu@gmail.com"})
		state.Ended = append(state.Ended, Ended{Issuer: "https://id.example", Sub: "s1", SID: "sid1", At: at})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	state, err = open(t, dir, key(1)).Read()
	if err != nil || state.Admin.Link == nil || *state.Admin.Link != (Identity{Issuer: "https://id.example", Sub: "s1", Linked: at}) || !state.Admin.LocalOff {
		t.Fatalf("admin %+v, %v", state.Admin, err)
	}
	if state.Pending == nil || state.Pending.Issuer != "https://next.example" || state.Invites[0].Email != "ibu@gmail.com" {
		t.Fatalf("got %+v", state)
	}
	if len(state.Ended) != 1 || state.Ended[0] != (Ended{Issuer: "https://id.example", Sub: "s1", SID: "sid1", At: at}) {
		t.Fatalf("ended %+v", state.Ended)
	}
}

func TestAShortKeyIsRefused(t *testing.T) {
	if _, err := Open(t.TempDir(), []byte("short")); err == nil {
		t.Fatal("opened with a short key")
	}
}
