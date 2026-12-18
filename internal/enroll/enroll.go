package enroll

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Kleavox/dnsea/internal/adguard"
	"github.com/Kleavox/dnsea/internal/oidc"
	"github.com/Kleavox/dnsea/internal/secret"
	"github.com/Kleavox/dnsea/internal/store"
)

const (
	NoteLimit   = 40
	DefaultLast = 24 * time.Hour
	EndedFor    = 12 * time.Hour
	emailLimit  = 254
)

var Lasts = []time.Duration{time.Hour, 24 * time.Hour, 72 * time.Hour}

type AdGuard interface {
	Clients(ctx context.Context) ([]adguard.Entry, error)
	Add(ctx context.Context, name, id string) error
	SetIDs(ctx context.Context, name string, ids []string) error
	Delete(ctx context.Context, name string) error
	Allowed(ctx context.Context) ([]string, error)
	Allow(ctx context.Context, id string) error
	Disallow(ctx context.Context, ids ...string) error
}

type Service struct {
	Store *store.Store
	DNS   AdGuard
	Now   func() time.Time
}

var (
	ErrNotFound   = errors.New("there is no such person or invite")
	ErrState      = errors.New("the person is not in a state that allows this")
	ErrInvite     = errors.New("the invite has expired or was already used")
	ErrNotInvited = errors.New("this person has not been invited")
	ErrForOther   = errors.New("the invite is for another account")
	ErrLasts      = errors.New("the invite must last one hour, one day or three days")
	ErrEmail      = errors.New("that is not an email address")
)

func NormalEmail(email string) string {
	letters := []byte(strings.TrimSpace(email))
	for i, b := range letters {
		if b >= 'A' && b <= 'Z' {
			letters[i] = b + 'a' - 'A'
		}
	}
	return string(letters)
}

func ValidEmail(email string) bool {
	if len(email) > emailLimit || strings.Count(email, "@") != 1 {
		return false
	}
	for i := 0; i < len(email); i++ {
		if email[i] <= ' ' || email[i] >= 0x7f {
			return false
		}
	}
	local, domain, _ := strings.Cut(email, "@")
	return local != "" && strings.Contains(domain, ".") && !strings.HasPrefix(domain, ".") && !strings.HasSuffix(domain, ".")
}

func hash(code string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(code)))
	return hex.EncodeToString(sum[:])
}

func cut(text string, limit int) string {
	text = strings.TrimSpace(text)
	for utf8.RuneCountInString(text) > limit {
		_, size := utf8.DecodeLastRuneInString(text)
		text = strings.TrimSpace(text[:len(text)-size])
	}
	return text
}

func clientNameFor(person store.Person) string {
	who := person.Email
	if who == "" {
		who = person.Name
	}
	if who == "" {
		who = "person"
	}
	return who + " · " + person.ID
}

func remember(state *store.State, name string) {
	if !slices.Contains(state.Made, name) {
		state.Made = append(state.Made, name)
	}
}

func retire(state *store.State, ids []string) {
	for _, id := range ids {
		if !slices.Contains(state.Retired, id) {
			state.Retired = append(state.Retired, id)
		}
	}
}

func (s *Service) Tidy(state *store.State) {
	now := s.Now()
	state.Invites = slices.DeleteFunc(state.Invites, func(invite store.Invite) bool { return !now.Before(invite.Expires) })
	state.Ended = slices.DeleteFunc(state.Ended, func(entry store.Ended) bool { return now.Sub(entry.At) >= EndedFor })
}

func forOther(invite store.Invite, who oidc.Person) bool {
	return invite.Email != "" && invite.Email != NormalEmail(who.Email)
}

func (s *Service) validIn(state store.State, code string) int {
	given, now := hash(code), s.Now()
	return slices.IndexFunc(state.Invites, func(invite store.Invite) bool {
		return invite.Hash == given && now.Before(invite.Expires)
	})
}

func (s *Service) Invite(note, email string, lasts time.Duration) (string, error) {
	if !slices.Contains(Lasts, lasts) {
		return "", ErrLasts
	}
	email = NormalEmail(email)
	if email != "" && !ValidEmail(email) {
		return "", ErrEmail
	}
	code := secret.Token(16)
	err := s.Store.Update(func(state *store.State) error {
		now := s.Now()
		state.Invites = append(state.Invites, store.Invite{
			ID:      secret.Token(8),
			Hash:    hash(code),
			Note:    cut(note, NoteLimit),
			Email:   email,
			Created: now,
			Expires: now.Add(lasts),
		})
		return nil
	})
	return code, err
}

func (s *Service) CancelInvite(id string) error {
	return s.Store.Update(func(state *store.State) error {
		index := slices.IndexFunc(state.Invites, func(invite store.Invite) bool { return invite.ID == id })
		if index < 0 {
			return ErrNotFound
		}
		state.Invites = slices.Delete(state.Invites, index, index+1)
		return nil
	})
}

func (s *Service) ValidInvite(code string) bool {
	state, err := s.Store.Read()
	return err == nil && code != "" && s.validIn(state, code) >= 0
}

func same(issuer string, who oidc.Person) func(store.Person) bool {
	return func(person store.Person) bool { return person.Issuer == issuer && person.Sub == who.Sub }
}

func refresh(person *store.Person, who oidc.Person) {
	if email := NormalEmail(who.Email); email != "" {
		person.Email = email
	}
	if name := strings.TrimSpace(who.Name); name != "" {
		person.Name = name
	}
}

func (s *Service) SignIn(issuer string, who oidc.Person) (store.Person, error) {
	var found store.Person
	err := s.Store.Update(func(state *store.State) error {
		index := slices.IndexFunc(state.People, same(issuer, who))
		if index < 0 {
			return ErrNotInvited
		}
		person := &state.People[index]
		if person.Status != store.Active {
			return ErrState
		}
		refresh(person, who)
		found = *person
		return nil
	})
	return found, err
}

func (s *Service) Join(ctx context.Context, issuer string, who oidc.Person, code string) (store.Person, error) {
	if strings.TrimSpace(who.Sub) == "" {
		return store.Person{}, errors.New("a person needs a subject")
	}
	if person, err := s.SignIn(issuer, who); !errors.Is(err, ErrNotInvited) && !errors.Is(err, ErrState) {
		return person, err
	}
	state, err := s.Store.Read()
	if err != nil {
		return store.Person{}, err
	}
	used := s.validIn(state, code)
	if used < 0 {
		return store.Person{}, ErrInvite
	}
	if forOther(state.Invites[used], who) {
		return store.Person{}, ErrForOther
	}
	draft := store.Person{ID: secret.Token(8), Issuer: issuer, Sub: who.Sub}
	if index := slices.IndexFunc(state.People, same(issuer, who)); index >= 0 {
		draft = state.People[index]
	}
	refresh(&draft, who)
	clientID, name := secret.Token(16), clientNameFor(draft)
	if err := s.DNS.Add(ctx, name, clientID); err != nil {
		if s.DNS.SetIDs(ctx, name, []string{clientID}) != nil {
			return store.Person{}, err
		}
	}
	if err := s.DNS.Allow(ctx, clientID); err != nil {
		s.DNS.Delete(ctx, name)
		return store.Person{}, err
	}
	var joined store.Person
	err = s.Store.Update(func(state *store.State) error {
		used := s.validIn(*state, code)
		if used < 0 {
			return ErrInvite
		}
		if forOther(state.Invites[used], who) {
			return ErrForOther
		}
		index := slices.IndexFunc(state.People, same(issuer, who))
		if index >= 0 && state.People[index].Status == store.Active {
			return ErrState
		}
		now := s.Now()
		person := draft
		person.Status = store.Active
		person.ClientIDs = []string{clientID}
		person.ClientName = name
		person.Note = state.Invites[used].Note
		person.Changed = now
		if index < 0 {
			person.Joined = now
			state.People = append(state.People, person)
		} else {
			state.People[index] = person
		}
		state.Invites = slices.Delete(state.Invites, used, used+1)
		remember(state, name)
		joined = person
		return nil
	})
	if err != nil {
		s.DNS.Disallow(ctx, clientID)
		s.DNS.Delete(ctx, name)
		if errors.Is(err, ErrState) {
			return s.SignIn(issuer, who)
		}
		return store.Person{}, err
	}
	return joined, nil
}

func (s *Service) person(id string) (store.Person, error) {
	state, err := s.Store.Read()
	if err != nil {
		return store.Person{}, err
	}
	index := slices.IndexFunc(state.People, func(person store.Person) bool { return person.ID == id })
	if index < 0 {
		return store.Person{}, ErrNotFound
	}
	return state.People[index], nil
}

func (s *Service) change(id string, edit func(*store.State, *store.Person) error) error {
	return s.Store.Update(func(state *store.State) error {
		index := slices.IndexFunc(state.People, func(person store.Person) bool { return person.ID == id })
		if index < 0 {
			return ErrNotFound
		}
		return edit(state, &state.People[index])
	})
}

func (s *Service) Revoke(ctx context.Context, id string) error {
	person, err := s.person(id)
	if err != nil {
		return err
	}
	if person.Status != store.Active {
		return ErrState
	}
	if len(person.ClientIDs) > 0 {
		if err := s.DNS.Disallow(ctx, person.ClientIDs...); err != nil {
			return err
		}
		s.DNS.Delete(ctx, person.ClientName)
	}
	return s.change(id, func(state *store.State, person *store.Person) error {
		retire(state, person.ClientIDs)
		person.Status = store.Revoked
		person.ClientIDs = nil
		person.Changed = s.Now()
		return nil
	})
}

func (s *Service) Remove(id string) error {
	return s.Store.Update(func(state *store.State) error {
		index := slices.IndexFunc(state.People, func(person store.Person) bool { return person.ID == id })
		if index < 0 {
			return ErrNotFound
		}
		if state.People[index].Status != store.Revoked {
			return ErrState
		}
		state.People = slices.Delete(state.People, index, index+1)
		return nil
	})
}

func (s *Service) Renew(ctx context.Context, id string) error {
	person, err := s.person(id)
	if err != nil {
		return err
	}
	if person.Status != store.Active || len(person.ClientIDs) == 0 {
		return ErrState
	}
	old, fresh, name := person.ClientIDs, secret.Token(16), person.ClientName
	if err := s.DNS.SetIDs(ctx, name, append(slices.Clone(old), fresh)); err != nil {
		return err
	}
	if err := s.DNS.Allow(ctx, fresh); err != nil {
		s.DNS.SetIDs(ctx, name, old)
		return err
	}
	err = s.change(id, func(state *store.State, person *store.Person) error {
		if !slices.Equal(person.ClientIDs, old) {
			return ErrState
		}
		person.ClientIDs = []string{fresh}
		person.Changed = s.Now()
		retire(state, old)
		return nil
	})
	if err != nil {
		s.DNS.Disallow(ctx, fresh)
		s.DNS.SetIDs(ctx, name, old)
		return err
	}
	s.DNS.SetIDs(ctx, name, []string{fresh})
	s.DNS.Disallow(ctx, old...)
	return nil
}

func (s *Service) Reconcile(ctx context.Context) error {
	state, err := s.Store.Read()
	if err != nil {
		return err
	}
	clients, err := s.DNS.Clients(ctx)
	if err != nil {
		return err
	}
	allowed, err := s.DNS.Allowed(ctx)
	if err != nil {
		return err
	}
	desired := map[string][]string{}
	var wanted, dropped []string
	for _, person := range state.People {
		if person.Status == store.Active && person.ClientName != "" && len(person.ClientIDs) > 0 {
			desired[person.ClientName] = person.ClientIDs
			wanted = append(wanted, person.ClientIDs...)
		} else {
			dropped = append(dropped, person.ClientIDs...)
		}
	}
	dropped = append(dropped, state.Retired...)
	var problems []error
	present := map[string][]string{}
	for _, client := range clients {
		if _, keep := desired[client.Name]; !keep && slices.Contains(state.Made, client.Name) {
			problems = append(problems, s.DNS.Delete(ctx, client.Name))
			continue
		}
		present[client.Name] = client.IDs
	}
	for _, name := range slices.Sorted(maps.Keys(desired)) {
		ids := desired[name]
		current, found := present[name]
		switch {
		case !found:
			if err := s.DNS.Add(ctx, name, ids[0]); err != nil {
				problems = append(problems, err)
				continue
			}
			if len(ids) > 1 {
				problems = append(problems, s.DNS.SetIDs(ctx, name, ids))
			}
		case !slices.Equal(current, ids):
			problems = append(problems, s.DNS.SetIDs(ctx, name, ids))
		}
	}
	for _, id := range wanted {
		if !slices.Contains(allowed, id) {
			problems = append(problems, s.DNS.Allow(ctx, id))
		}
	}
	if stale := slices.DeleteFunc(slices.Clone(allowed), func(id string) bool {
		return !slices.Contains(dropped, id) || slices.Contains(wanted, id)
	}); len(stale) > 0 {
		problems = append(problems, s.DNS.Disallow(ctx, stale...))
	}
	return errors.Join(problems...)
}
