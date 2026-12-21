package enroll

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kleavox/dnsea/internal/adguard"
	"github.com/Kleavox/dnsea/internal/oidc"
	"github.com/Kleavox/dnsea/internal/store"
)

var boom = errors.New("boom")

type memory struct {
	mu      sync.Mutex
	clients map[string][]string
	allowed []string
	fail    map[string]bool
	calls   []string
}

func newMemory() *memory {
	return &memory{clients: map[string][]string{"Laptop by hand": {"manual0123"}}, allowed: []string{"198.51.100.0/24", "manual0123"}, fail: map[string]bool{}}
}

func (m *memory) step(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, name)
	if m.fail[name] {
		return boom
	}
	return nil
}

func (m *memory) owner(id string) string {
	for name, ids := range m.clients {
		if slices.Contains(ids, id) {
			return name
		}
	}
	return ""
}

func (m *memory) Clients(context.Context) ([]adguard.Entry, error) {
	if err := m.step("clients"); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var entries []adguard.Entry
	for name, ids := range m.clients {
		entries = append(entries, adguard.Entry{Name: name, IDs: slices.Clone(ids)})
	}
	slices.SortFunc(entries, func(a, b adguard.Entry) int { return strings.Compare(a.Name, b.Name) })
	return entries, nil
}

func (m *memory) Add(_ context.Context, name, id string) error {
	if err := m.step("add"); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, taken := m.clients[name]; taken {
		return errors.New("taken")
	}
	if holder := m.owner(id); holder != "" {
		return errors.New("id already belongs to " + holder)
	}
	m.clients[name] = []string{id}
	return nil
}

func (m *memory) SetIDs(_ context.Context, name string, ids []string) error {
	if err := m.step("setids"); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, found := m.clients[name]; !found {
		return errors.New("missing")
	}
	for _, id := range ids {
		if holder := m.owner(id); holder != "" && holder != name {
			return errors.New("id already belongs to " + holder)
		}
	}
	m.clients[name] = slices.Clone(ids)
	return nil
}

func (m *memory) Delete(_ context.Context, name string) error {
	if err := m.step("delete"); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.clients, name)
	return nil
}

func (m *memory) Allowed(context.Context) ([]string, error) {
	if err := m.step("allowed"); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.allowed), nil
}

func (m *memory) Allow(_ context.Context, id string) error {
	if err := m.step("allow"); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !slices.Contains(m.allowed, id) {
		m.allowed = append(m.allowed, id)
	}
	return nil
}

func (m *memory) Disallow(_ context.Context, ids ...string) error {
	if err := m.step("disallow"); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.allowed = slices.DeleteFunc(m.allowed, func(item string) bool { return slices.Contains(ids, item) })
	return nil
}

var ctx = context.Background()

var clientID = regexp.MustCompile(`^[0-9a-f]{32}$`)

const issuer = "https://id.example"

var (
	alice = oidc.Person{Sub: "pairwise-alice", Email: "alice@example.com", Name: "Alice"}
	carol = oidc.Person{Sub: "pairwise-carol", Email: "carol@example.com"}
)

type clock struct{ at time.Time }

func (c *clock) now() time.Time { return c.at }

func newService(t *testing.T) (*Service, *memory, *clock) {
	t.Helper()
	saved, err := store.Open(t.TempDir(), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	dns := newMemory()
	c := &clock{at: time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)}
	service := &Service{Store: saved, DNS: dns, Now: c.now}
	saved.Tidy = service.Tidy
	return service, dns, c
}

func invite(t *testing.T, service *Service, note string) string {
	t.Helper()
	code, err := service.Invite(note, "", DefaultLast)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func inviteFor(t *testing.T, service *Service, email string) string {
	t.Helper()
	code, err := service.Invite("", email, DefaultLast)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

type lockingDNS struct {
	*memory
	onAdd func()
}

func (l *lockingDNS) Add(ctx context.Context, name, id string) error {
	l.onAdd()
	return l.memory.Add(ctx, name, id)
}

func joined(t *testing.T, service *Service, who oidc.Person) store.Person {
	t.Helper()
	person, err := service.Join(ctx, issuer, who, invite(t, service, ""))
	if err != nil {
		t.Fatal(err)
	}
	return person
}

func find(t *testing.T, service *Service, id string) store.Person {
	t.Helper()
	state, err := service.Store.Read()
	if err != nil {
		t.Fatal(err)
	}
	for _, person := range state.People {
		if person.ID == id {
			return person
		}
	}
	t.Fatalf("no person %s", id)
	return store.Person{}
}

func untouched(t *testing.T, dns *memory) {
	t.Helper()
	if !slices.Equal(dns.clients["Laptop by hand"], []string{"manual0123"}) || !slices.Contains(dns.allowed, "manual0123") || !slices.Contains(dns.allowed, "198.51.100.0/24") {
		t.Fatalf("hand-made entries changed: %v %v", dns.clients, dns.allowed)
	}
}

func TestAnInviteMakesAnActivePersonWithAWorkingAddress(t *testing.T) {
	service, dns, _ := newService(t)
	code := invite(t, service, "  Alice's phone  ")
	if len(code) != 32 || !service.ValidInvite(code) {
		t.Fatalf("code %q", code)
	}
	person, err := service.Join(ctx, issuer, alice, code)
	if err != nil {
		t.Fatal(err)
	}
	if person.Status != store.Active || person.Issuer != issuer || person.Sub != alice.Sub || person.Email != alice.Email || person.Note != "Alice's phone" || len(person.ClientIDs) != 1 || !clientID.MatchString(person.ClientIDs[0]) {
		t.Fatalf("person %#v", person)
	}
	if !slices.Equal(dns.clients[person.ClientName], person.ClientIDs) || !slices.Contains(dns.allowed, person.ClientIDs[0]) {
		t.Fatalf("clients %v allowed %v", dns.clients, dns.allowed)
	}
	if person.ClientName != "alice@example.com · "+person.ID {
		t.Fatalf("client name %q", person.ClientName)
	}
	state, _ := service.Store.Read()
	if len(state.Invites) != 0 || !slices.Contains(state.Made, person.ClientName) {
		t.Fatalf("state %#v", state)
	}
	if service.ValidInvite(code) {
		t.Fatal("an invite worked twice")
	}
	if _, err := service.Join(ctx, issuer, carol, code); !errors.Is(err, ErrInvite) {
		t.Fatalf("second use: %v", err)
	}
	untouched(t, dns)
}

func TestTheInviteCodeIsNotStored(t *testing.T) {
	service, _, _ := newService(t)
	code := invite(t, service, "")
	state, _ := service.Store.Read()
	if len(state.Invites) != 1 || state.Invites[0].Hash == code || strings.Contains(state.Invites[0].Hash, code) {
		t.Fatalf("invites %#v", state.Invites)
	}
}

func TestAnExpiredOrCancelledInviteDoesNothing(t *testing.T) {
	service, dns, c := newService(t)
	expired := invite(t, service, "")
	c.at = c.at.Add(7*24*time.Hour + time.Second)
	if service.ValidInvite(expired) {
		t.Fatal("an expired invite is valid")
	}
	if _, err := service.Join(ctx, issuer, alice, expired); !errors.Is(err, ErrInvite) {
		t.Fatalf("expired: %v", err)
	}
	cancelled := invite(t, service, "")
	state, _ := service.Store.Read()
	if len(state.Invites) != 1 {
		t.Fatalf("an expired invite was kept: %#v", state.Invites)
	}
	if err := service.CancelInvite(state.Invites[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Join(ctx, issuer, alice, cancelled); !errors.Is(err, ErrInvite) {
		t.Fatalf("cancelled: %v", err)
	}
	if err := service.CancelInvite("nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cancel unknown: %v", err)
	}
	state, _ = service.Store.Read()
	if len(state.People) != 0 || len(dns.calls) != 0 {
		t.Fatalf("people %v calls %v", state.People, dns.calls)
	}
}

func TestAnActivePersonWithAnInviteKeepsTheInvite(t *testing.T) {
	service, _, _ := newService(t)
	first := joined(t, service, alice)
	code := invite(t, service, "")
	again, err := service.Join(ctx, issuer, oidc.Person{Sub: alice.Sub, Email: "new@example.com"}, code)
	if err != nil || again.ID != first.ID || !slices.Equal(again.ClientIDs, first.ClientIDs) || again.Email != "new@example.com" {
		t.Fatalf("got %#v, %v", again, err)
	}
	if !service.ValidInvite(code) {
		t.Fatal("the invite was used up")
	}
}

func TestTheSameSubjectFromAnotherIssuerIsSomeoneElse(t *testing.T) {
	service, _, _ := newService(t)
	first := joined(t, service, alice)
	other, err := service.Join(ctx, "https://other.example", alice, invite(t, service, ""))
	if err != nil || other.ID == first.ID {
		t.Fatalf("got %#v, %v", other, err)
	}
}

func TestSignInWithoutAnInviteRecordsNobody(t *testing.T) {
	service, _, _ := newService(t)
	if _, err := service.SignIn(issuer, alice); !errors.Is(err, ErrNotInvited) {
		t.Fatalf("stranger: %v", err)
	}
	state, _ := service.Store.Read()
	if len(state.People) != 0 {
		t.Fatal("a stranger was recorded")
	}
	person := joined(t, service, alice)
	got, err := service.SignIn(issuer, oidc.Person{Sub: alice.Sub, Name: "Alice S"})
	if err != nil || got.ID != person.ID || got.Name != "Alice S" || got.Email != alice.Email {
		t.Fatalf("got %#v, %v", got, err)
	}
	if err := service.Revoke(ctx, person.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := service.SignIn(issuer, alice); !errors.Is(err, ErrState) {
		t.Fatalf("revoked: %v", err)
	}
}

func TestAJoinWhileAdGuardFailsLeavesNothingAndKeepsTheInvite(t *testing.T) {
	for _, step := range []string{"add", "allow"} {
		service, dns, _ := newService(t)
		code := invite(t, service, "")
		dns.fail[step] = true
		if _, err := service.Join(ctx, issuer, alice, code); err == nil || errors.Is(err, ErrInvite) {
			t.Fatalf("%s: %v", step, err)
		}
		state, _ := service.Store.Read()
		if len(state.People) != 0 || len(dns.clients) != 1 || len(dns.allowed) != 2 || !service.ValidInvite(code) {
			t.Fatalf("%s: people %v clients %v allowed %v", step, state.People, dns.clients, dns.allowed)
		}
	}
}

func TestTwoJoinsWithOneInviteMakeOnePerson(t *testing.T) {
	service, dns, _ := newService(t)
	code := invite(t, service, "")
	var wait sync.WaitGroup
	errs := make([]error, 2)
	for i, who := range []oidc.Person{alice, carol} {
		wait.Go(func() { _, errs[i] = service.Join(ctx, issuer, who, code) })
	}
	wait.Wait()
	state, _ := service.Store.Read()
	if len(state.People) != 1 || (errs[0] == nil) == (errs[1] == nil) {
		t.Fatalf("people %v errors %v", state.People, errs)
	}
	if !errors.Is(errors.Join(errs...), ErrInvite) {
		t.Fatalf("errors %v", errs)
	}
	if len(dns.clients) != 2 || len(dns.allowed) != 3 {
		t.Fatalf("the loser left %v %v", dns.clients, dns.allowed)
	}
}

func TestRevokingStopsTheAddressAndANewInviteBringsANewOne(t *testing.T) {
	service, dns, _ := newService(t)
	person := joined(t, service, alice)
	dns.calls = nil
	if err := service.Revoke(ctx, person.ID); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(dns.calls, []string{"disallow", "delete"}) {
		t.Fatalf("calls %v", dns.calls)
	}
	got := find(t, service, person.ID)
	if got.Status != store.Revoked || len(got.ClientIDs) != 0 || slices.Contains(dns.allowed, person.ClientIDs[0]) || dns.clients[person.ClientName] != nil {
		t.Fatalf("person %#v clients %v allowed %v", got, dns.clients, dns.allowed)
	}
	if err := service.Revoke(ctx, person.ID); !errors.Is(err, ErrState) {
		t.Fatalf("revoke twice: %v", err)
	}
	back, err := service.Join(ctx, issuer, alice, invite(t, service, ""))
	if err != nil || back.ID != person.ID || back.Status != store.Active || back.ClientIDs[0] == person.ClientIDs[0] {
		t.Fatalf("got %#v, %v", back, err)
	}
	state, _ := service.Store.Read()
	if !slices.Contains(state.Retired, person.ClientIDs[0]) {
		t.Fatal("the old address is not retired")
	}
	untouched(t, dns)
}

func TestOnlyARevokedPersonCanBeRemoved(t *testing.T) {
	service, _, _ := newService(t)
	person := joined(t, service, alice)
	if err := service.Remove(person.ID); !errors.Is(err, ErrState) {
		t.Fatalf("remove active: %v", err)
	}
	service.Revoke(ctx, person.ID)
	if err := service.Remove(person.ID); err != nil {
		t.Fatal(err)
	}
	state, _ := service.Store.Read()
	if len(state.People) != 0 {
		t.Fatal("not removed")
	}
	if err := service.Remove(person.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("remove twice: %v", err)
	}
}

func TestANewAddressNeverLeavesAMomentWithoutOne(t *testing.T) {
	service, dns, _ := newService(t)
	person := joined(t, service, alice)
	old := person.ClientIDs[0]
	dns.calls = nil
	if err := service.Renew(ctx, person.ID); err != nil {
		t.Fatal(err)
	}
	got := find(t, service, person.ID)
	fresh := got.ClientIDs[0]
	if fresh == old || len(got.ClientIDs) != 1 || !slices.Equal(dns.clients[got.ClientName], []string{fresh}) {
		t.Fatalf("person %#v clients %v", got, dns.clients)
	}
	if slices.Contains(dns.allowed, old) || !slices.Contains(dns.allowed, fresh) {
		t.Fatalf("allowed %v", dns.allowed)
	}
	if allow, disallow := slices.Index(dns.calls, "allow"), slices.Index(dns.calls, "disallow"); allow < 0 || disallow < allow {
		t.Fatalf("calls %v", dns.calls)
	}
	untouched(t, dns)
}

func TestARenewalThatFailsKeepsTheOldAddress(t *testing.T) {
	service, dns, _ := newService(t)
	person := joined(t, service, alice)
	dns.fail["allow"] = true
	if err := service.Renew(ctx, person.ID); err == nil {
		t.Fatal("expected the renewal to fail")
	}
	got := find(t, service, person.ID)
	if !slices.Equal(got.ClientIDs, person.ClientIDs) || !slices.Equal(dns.clients[got.ClientName], person.ClientIDs) {
		t.Fatalf("person %#v clients %v", got, dns.clients)
	}
}

func TestEachDurationIsKeptAndOthersRefused(t *testing.T) {
	service, _, c := newService(t)
	for _, d := range Lasts {
		code, err := service.Invite("", "", d)
		if err != nil {
			t.Fatalf("%v: %v", d, err)
		}
		state, _ := service.Store.Read()
		index := slices.IndexFunc(state.Invites, func(invite store.Invite) bool { return invite.Hash == hash(code) })
		if index < 0 || !state.Invites[index].Expires.Equal(c.at.Add(d)) {
			t.Fatalf("%v: invites %#v", d, state.Invites)
		}
	}
	for _, d := range []time.Duration{30 * time.Minute, 0, -time.Hour, 7 * 24 * time.Hour} {
		if _, err := service.Invite("", "", d); !errors.Is(err, ErrLasts) {
			t.Fatalf("%v: %v", d, err)
		}
	}
	state, _ := service.Store.Read()
	if len(state.Invites) != len(Lasts) {
		t.Fatalf("invites %#v", state.Invites)
	}
	if DefaultLast != 24*time.Hour || EndedFor != 12*time.Hour || !slices.Contains(Lasts, DefaultLast) {
		t.Fatalf("%v %v %v", Lasts, DefaultLast, EndedFor)
	}
}

func TestEmailsAreNormalisedAndChecked(t *testing.T) {
	service, _, _ := newService(t)
	code, err := service.Invite("", " Iris@Gmail.COM ", DefaultLast)
	if err != nil {
		t.Fatal(err)
	}
	state, _ := service.Store.Read()
	if len(state.Invites) != 1 || state.Invites[0].Email != "iris@gmail.com" || state.Invites[0].Hash != hash(code) {
		t.Fatalf("invites %#v", state.Invites)
	}
	if _, err := service.Invite("", "   ", DefaultLast); err != nil {
		t.Fatalf("a blank address means no lock: %v", err)
	}
	if state, _ = service.Store.Read(); len(state.Invites) != 2 || state.Invites[1].Email != "" {
		t.Fatalf("invites %#v", state.Invites)
	}
	longest := strings.Repeat("a", 254-len("@b.co")) + "@b.co"
	if _, err := service.Invite("", longest, DefaultLast); err != nil {
		t.Fatalf("254 bytes: %v", err)
	}
	for _, bad := range []string{"iris", "iris@gmail", "a@b@c.d", "irüs@gmail.com", "@gmail.com", "iris@.com", "iris@gmail.com.", "i ris@gmail.com", "ir\nis@gmail.com", strings.Repeat("a", 255-len("@b.co")) + "@b.co"} {
		if _, err := service.Invite("", bad, DefaultLast); !errors.Is(err, ErrEmail) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	if state, _ = service.Store.Read(); len(state.Invites) != 3 {
		t.Fatalf("a refused address stored an invite: %#v", state.Invites)
	}
	if NormalEmail(" IRIS@Gmail.COM ") != "iris@gmail.com" || !ValidEmail("bob@example.com") || ValidEmail("") {
		t.Fatal("NormalEmail or ValidEmail")
	}
	for _, kept := range []string{"İris@gmail.com", "Kris@gmail.com", "irüs@gmail.com"} {
		if got := NormalEmail(kept); got != kept {
			t.Fatalf("NormalEmail(%q) = %q, want it untouched", kept, got)
		}
	}
}

func TestALookalikeAddressIsNotTheLockedAddress(t *testing.T) {
	service, dns, _ := newService(t)
	iris := inviteFor(t, service, "iris@gmail.com")
	kris := inviteFor(t, service, "kris@gmail.com")
	for _, tried := range []struct{ code, email string }{
		{iris, "İris@gmail.com"},
		{kris, "Kris@gmail.com"},
	} {
		if _, err := service.Join(ctx, issuer, oidc.Person{Sub: "pairwise-fake", Email: tried.email}, tried.code); !errors.Is(err, ErrForOther) {
			t.Fatalf("%q: %v", tried.email, err)
		}
	}
	state, _ := service.Store.Read()
	if len(state.People) != 0 || len(dns.calls) != 0 || !service.ValidInvite(iris) || !service.ValidInvite(kris) {
		t.Fatalf("people %v calls %v invites %v", state.People, dns.calls, state.Invites)
	}
	untouched(t, dns)
}

func TestALockedInviteJoinsOnlyItsAddress(t *testing.T) {
	service, dns, _ := newService(t)
	code := inviteFor(t, service, "iris@gmail.com")
	for _, who := range []oidc.Person{{Sub: "pairwise-bob", Email: "bob@gmail.com"}, {Sub: "pairwise-bob"}} {
		if _, err := service.Join(ctx, issuer, who, code); !errors.Is(err, ErrForOther) {
			t.Fatalf("%q: %v", who.Email, err)
		}
	}
	state, _ := service.Store.Read()
	if len(state.People) != 0 || len(dns.calls) != 0 || !service.ValidInvite(code) || len(state.Invites) != 1 {
		t.Fatalf("people %v calls %v invites %v", state.People, dns.calls, state.Invites)
	}
	untouched(t, dns)
	person, err := service.Join(ctx, issuer, oidc.Person{Sub: "pairwise-iris", Email: "IRIS@gmail.com"}, code)
	if err != nil || person.Status != store.Active || person.Email != "iris@gmail.com" {
		t.Fatalf("got %#v, %v", person, err)
	}
	if service.ValidInvite(code) {
		t.Fatal("a locked invite worked twice")
	}
}

func TestALockAppliedWhileAdGuardWorksStillStopsTheJoin(t *testing.T) {
	service, dns, _ := newService(t)
	code := invite(t, service, "")
	service.DNS = &lockingDNS{memory: dns, onAdd: func() {
		err := service.Store.Update(func(state *store.State) error {
			state.Invites[0].Email = "iris@gmail.com"
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}}
	if _, err := service.Join(ctx, issuer, oidc.Person{Sub: "pairwise-bob", Email: "bob@gmail.com"}, code); !errors.Is(err, ErrForOther) {
		t.Fatalf("got %v", err)
	}
	state, _ := service.Store.Read()
	if len(state.People) != 0 || len(state.Invites) != 1 || len(dns.clients) != 1 || len(dns.allowed) != 2 {
		t.Fatalf("people %v invites %v clients %v allowed %v", state.People, state.Invites, dns.clients, dns.allowed)
	}
	untouched(t, dns)
}

func TestAnActivePersonKeepsALockedInviteForSomeoneElse(t *testing.T) {
	service, _, _ := newService(t)
	first := joined(t, service, alice)
	code := inviteFor(t, service, "iris@gmail.com")
	again, err := service.Join(ctx, issuer, alice, code)
	if err != nil || again.ID != first.ID || !slices.Equal(again.ClientIDs, first.ClientIDs) {
		t.Fatalf("got %#v, %v", again, err)
	}
	if !service.ValidInvite(code) {
		t.Fatal("the locked invite was used up")
	}
}

func TestAnUnrelatedWriteDropsExpiredInvitesAndOldEndedEntries(t *testing.T) {
	service, _, c := newService(t)
	start := c.at
	if _, err := service.Invite("", "", time.Hour); err != nil {
		t.Fatal(err)
	}
	later := invite(t, service, "")
	err := service.Store.Update(func(state *store.State) error {
		state.Ended = append(state.Ended,
			store.Ended{Issuer: issuer, Sub: "old", At: start},
			store.Ended{Issuer: issuer, Sub: "kept", At: start.Add(time.Hour)},
		)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	state, _ := service.Store.Read()
	if len(state.Invites) != 2 || len(state.Ended) != 2 {
		t.Fatalf("seeded %#v %#v", state.Invites, state.Ended)
	}
	c.at = start.Add(EndedFor)
	if err := service.Store.Update(func(state *store.State) error {
		state.Provider = &store.Provider{Issuer: issuer}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	state, _ = service.Store.Read()
	if state.Provider == nil || len(state.Invites) != 1 || state.Invites[0].Hash != hash(later) {
		t.Fatalf("invites %#v", state.Invites)
	}
	if len(state.Ended) != 1 || state.Ended[0].Sub != "kept" {
		t.Fatalf("ended %#v", state.Ended)
	}
	c.at = start.Add(time.Hour + EndedFor - time.Second)
	if err := service.Store.Update(func(state *store.State) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if state, _ = service.Store.Read(); len(state.Ended) != 1 {
		t.Fatalf("an entry just under 12 hours old went: %#v", state.Ended)
	}
	c.at = start.Add(time.Hour + EndedFor)
	if err := service.Store.Update(func(state *store.State) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if state, _ = service.Store.Read(); len(state.Ended) != 0 {
		t.Fatalf("an entry 12 hours old stayed: %#v", state.Ended)
	}
}

func TestReconcileRepairsDriftBothWaysAndNothingElse(t *testing.T) {
	service, dns, _ := newService(t)
	person := joined(t, service, alice)
	revoked := joined(t, service, carol)
	if err := service.Revoke(ctx, revoked.ID); err != nil {
		t.Fatal(err)
	}
	delete(dns.clients, person.ClientName)
	dns.allowed = slices.DeleteFunc(dns.allowed, func(id string) bool { return id == person.ClientIDs[0] })
	dns.allowed = append(dns.allowed, revoked.ClientIDs...)
	dns.clients[revoked.ClientName] = revoked.ClientIDs
	if err := service.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(dns.clients[person.ClientName], person.ClientIDs) || !slices.Contains(dns.allowed, person.ClientIDs[0]) {
		t.Fatalf("clients %v allowed %v", dns.clients, dns.allowed)
	}
	if slices.Contains(dns.allowed, revoked.ClientIDs[0]) || dns.clients[revoked.ClientName] != nil {
		t.Fatalf("a revoked address still works: %v %v", dns.clients, dns.allowed)
	}
	untouched(t, dns)
}
