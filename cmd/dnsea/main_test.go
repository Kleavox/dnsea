package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Kleavox/dnsea/internal/store"
)

func TestAFailedReconcileIsTriedAgainSoon(t *testing.T) {
	if wait := pause(errors.New("adguard clients: timeout")); wait != 30*time.Second {
		t.Fatalf("after a failure: %v", wait)
	}
	if wait := pause(nil); wait != 10*time.Minute {
		t.Fatalf("after a success: %v", wait)
	}
}

func TestResetAdminRemovesOnlyTheAdmin(t *testing.T) {
	dir := t.TempDir()
	saved, _ := store.Open(dir, bytes.Repeat([]byte{9}, 32))
	saved.Update(func(state *store.State) error {
		state.Admin = &store.Admin{Username: "root"}
		state.Provider = &store.Provider{Issuer: "https://id.example"}
		state.People = []store.Person{{ID: "p1", Status: store.Active, ClientIDs: []string{"abc"}}}
		return nil
	})
	var out strings.Builder
	if err := resetAdmin(env(map[string]string{"DATA_DIR": dir}), &out); err != nil {
		t.Fatal(err)
	}
	state, err := saved.Read()
	if err != nil || state.Admin != nil || state.Provider == nil || len(state.People) != 1 {
		t.Fatalf("got %+v, %v", state, err)
	}
	if !strings.Contains(out.String(), "setup code") {
		t.Fatalf("said %q", out.String())
	}
}

func TestResetAdminWithAnotherKeyChangesNothing(t *testing.T) {
	dir := t.TempDir()
	saved, _ := store.Open(dir, bytes.Repeat([]byte{1}, 32))
	saved.Update(func(state *store.State) error {
		state.Admin = &store.Admin{Username: "root"}
		return nil
	})
	if err := resetAdmin(env(map[string]string{"DATA_DIR": dir}), &strings.Builder{}); !errors.Is(err, store.ErrKey) {
		t.Fatalf("got %v", err)
	}
	if state, _ := saved.Read(); state.Admin == nil {
		t.Fatal("the admin was removed")
	}
}

func TestResetAdminClearsTheLinkAndLocalOff(t *testing.T) {
	dir := t.TempDir()
	saved, _ := store.Open(dir, bytes.Repeat([]byte{9}, 32))
	saved.Update(func(state *store.State) error {
		state.Admin = &store.Admin{Username: "root", LocalOff: true, Link: &store.Identity{Issuer: "https://id.example", Sub: "sub-1"}}
		state.Provider = &store.Provider{Issuer: "https://id.example"}
		state.People = []store.Person{{ID: "p1", Status: store.Active, ClientIDs: []string{"abc"}}}
		return nil
	})
	if err := resetAdmin(env(map[string]string{"DATA_DIR": dir}), &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	state, err := saved.Read()
	if err != nil || state.Admin != nil || state.Provider == nil || len(state.People) != 1 {
		t.Fatalf("got %+v, %v", state, err)
	}
}

func TestResetAdminDropsAWaitingProviderChange(t *testing.T) {
	dir := t.TempDir()
	saved, _ := store.Open(dir, bytes.Repeat([]byte{9}, 32))
	saved.Update(func(state *store.State) error {
		state.Admin = &store.Admin{Username: "root", LocalOff: true}
		state.Provider = &store.Provider{Issuer: "https://id.example", ClientID: "c1"}
		state.Pending = &store.Provider{Issuer: "https://other.example", ClientID: "c2"}
		return nil
	})
	if err := resetAdmin(env(map[string]string{"DATA_DIR": dir}), &strings.Builder{}); err != nil {
		t.Fatal(err)
	}
	state, err := saved.Read()
	if err != nil || state.Pending != nil || state.Provider == nil || state.Provider.ClientID != "c1" {
		t.Fatalf("got %+v, %v", state, err)
	}
}
