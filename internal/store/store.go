package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Kleavox/dnsea/internal/seal"
)

const File = "state.enc"

var (
	ErrKey = errors.New("the data file does not open with this ENCRYPTION_KEY")
	extra  = []byte("dnsea state v1")
)

type Status string

const (
	Active  Status = "active"
	Revoked Status = "revoked"
)

type Identity struct {
	Issuer string    `json:"issuer"`
	Sub    string    `json:"sub"`
	Linked time.Time `json:"linked"`
}

type Admin struct {
	Username   string    `json:"username"`
	Password   []byte    `json:"password"`
	Salt       []byte    `json:"salt"`
	Iterations int       `json:"iterations"`
	TOTP       []byte    `json:"totp"`
	LastStep   int64     `json:"lastStep"`
	Backup     []string  `json:"backup"`
	Epoch      int64     `json:"epoch"`
	Link       *Identity `json:"link,omitempty"`
	LocalOff   bool      `json:"localOff,omitempty"`
}

type Provider struct {
	Issuer       string `json:"issuer"`
	ClientID     string `json:"clientId"`
	ClientSecret string `json:"clientSecret"`
	Name         string `json:"name"`
}

type Person struct {
	ID         string    `json:"id"`
	Issuer     string    `json:"issuer"`
	Sub        string    `json:"sub"`
	Email      string    `json:"email,omitempty"`
	Name       string    `json:"name,omitempty"`
	Note       string    `json:"note,omitempty"`
	Status     Status    `json:"status"`
	ClientIDs  []string  `json:"clientIds,omitempty"`
	ClientName string    `json:"clientName,omitempty"`
	Joined     time.Time `json:"joined"`
	Changed    time.Time `json:"changed"`
}

type Invite struct {
	ID      string    `json:"id"`
	Hash    string    `json:"hash"`
	Note    string    `json:"note,omitempty"`
	Email   string    `json:"email,omitempty"`
	Created time.Time `json:"created"`
	Expires time.Time `json:"expires"`
}

type Ended struct {
	Issuer string    `json:"issuer"`
	Sub    string    `json:"sub"`
	SID    string    `json:"sid,omitempty"`
	At     time.Time `json:"at"`
}

type State struct {
	Admin    *Admin    `json:"admin,omitempty"`
	Provider *Provider `json:"provider,omitempty"`
	Pending  *Provider `json:"pending,omitempty"`
	People   []Person  `json:"people"`
	Invites  []Invite  `json:"invites"`
	Made     []string  `json:"made"`
	Retired  []string  `json:"retired"`
	Ended    []Ended   `json:"ended"`
}

type Store struct {
	Tidy func(*State)
	path string
	box  *seal.Box
	mu   sync.Mutex
}

func Open(dir string, key []byte) (*Store, error) {
	box, err := seal.New(seal.Derive(key, "dnsea state"))
	if err != nil || len(key) != 32 {
		return nil, errors.New("the encryption key must be 32 bytes")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{path: filepath.Join(dir, File), box: box}, nil
}

func (s *Store) Read() (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.read()
}

func (s *Store) read() (State, error) {
	state := State{People: []Person{}, Invites: []Invite{}, Made: []string{}, Retired: []string{}, Ended: []Ended{}}
	sealed, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	body, err := s.box.Open(sealed, extra)
	if err != nil {
		return state, ErrKey
	}
	if err := json.Unmarshal(body, &state); err != nil {
		return state, err
	}
	return state, nil
}

func (s *Store) Update(change func(*State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.read()
	if err != nil {
		return err
	}
	if err := change(&state); err != nil {
		return err
	}
	if s.Tidy != nil {
		s.Tidy(&state)
	}
	body, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return s.write(s.box.Seal(body, extra))
}

func (s *Store) write(body []byte) error {
	temporary := s.path + ".tmp"
	file, err := os.OpenFile(temporary, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = file.Write(body)
	if err == nil {
		err = file.Sync()
	}
	if closeErr := file.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(temporary, s.path)
	}
	if err != nil {
		os.Remove(temporary)
	}
	return err
}
