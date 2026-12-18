package web

import (
	"mime"
	"net/http"
	"time"

	"github.com/Kleavox/dnsea/internal/store"
)

const (
	backchannelPath = "/auth/backchannel"
	replayFor       = 10 * time.Minute
)

func ended(state store.State, issuer, sub, sid string, made time.Time) bool {
	if issuer == "" {
		return false
	}
	for _, entry := range state.Ended {
		if entry.Issuer != issuer || entry.At.Before(made) {
			continue
		}
		if (sid != "" && entry.SID == sid) || (entry.SID == "" && sub != "" && entry.Sub == sub) {
			return true
		}
	}
	return false
}

func refuse(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	w.Write([]byte(`{"error":"invalid_request"}`))
}

func (s *Server) backchannel(w http.ResponseWriter, r *http.Request) {
	refused := func(class string) {
		s.Log("a back-channel logout was refused: %s", class)
		refuse(w)
	}
	kind, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if kind != "application/x-www-form-urlencoded" || r.ParseForm() != nil {
		refused("not a form")
		return
	}
	state, err := s.Service.Store.Read()
	if err != nil {
		s.Log("read the data file: %v", err)
		refuse(w)
		return
	}
	if state.Provider == nil {
		refused("no provider")
		return
	}
	issuer := state.Provider.Issuer
	out, err := s.connect(*state.Provider).Logout(r.Context(), r.PostForm.Get("logout_token"))
	if err != nil {
		refused("token")
		return
	}
	now := s.Now()
	s.mu.Lock()
	for jti, at := range s.seen {
		if now.Sub(at) >= replayFor {
			delete(s.seen, jti)
		}
	}
	_, replayed := s.seen[out.JTI]
	if !replayed {
		s.seen[out.JTI] = now
	}
	s.mu.Unlock()
	if replayed {
		refused("replay")
		return
	}
	err = s.Service.Store.Update(func(next *store.State) error {
		next.Ended = append(next.Ended, store.Ended{Issuer: issuer, Sub: out.Sub, SID: out.SID, At: now})
		if admin := next.Admin; out.Sub != "" && admin != nil && admin.Link != nil && admin.Link.Issuer == issuer && admin.Link.Sub == out.Sub {
			admin.Epoch++
		}
		return nil
	})
	if err != nil {
		s.mu.Lock()
		delete(s.seen, out.JTI)
		s.mu.Unlock()
		s.Log("save a back-channel logout: %v", err)
		refused("not saved")
		return
	}
	s.Log("a back-channel logout was accepted")
	w.WriteHeader(http.StatusOK)
}
