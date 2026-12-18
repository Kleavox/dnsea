package web

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"time"
)

const (
	sessionCookie = "__Host-dnsea"
	adminCookie   = "__Host-dnsea-admin"
	stepCookie    = "__Host-dnsea-step"
	signinCookie  = "__Host-dnsea-signin"
	sessionFor    = 12 * time.Hour
	stepFor       = 5 * time.Minute
	setupFor      = 10 * time.Minute
	signinFor     = 10 * time.Minute
)

type sealed struct {
	Step       string `json:"step,omitempty"`
	Person     string `json:"person,omitempty"`
	Epoch      int64  `json:"epoch,omitempty"`
	Username   string `json:"username,omitempty"`
	Password   []byte `json:"password,omitempty"`
	Salt       []byte `json:"salt,omitempty"`
	Iterations int    `json:"iterations,omitempty"`
	TOTP       []byte `json:"totp,omitempty"`
	State      string `json:"state,omitempty"`
	Nonce      string `json:"nonce,omitempty"`
	Verifier   string `json:"verifier,omitempty"`
	Invite     string `json:"invite,omitempty"`
	Issuer     string `json:"issuer,omitempty"`
	Purpose    string `json:"purpose,omitempty"`
	Started    int64  `json:"started,omitempty"`
	ClientID   string `json:"clientId,omitempty"`
	Pending    bool   `json:"pending,omitempty"`
	Sub        string `json:"sub,omitempty"`
	SID        string `json:"sid,omitempty"`
	Made       int64  `json:"made,omitempty"`
	Via        string `json:"via,omitempty"`
	Fresh      int64  `json:"fresh,omitempty"`
	Expires    int64  `json:"exp"`
}

func (s *Server) sealCookie(value sealed, name string) string {
	raw, _ := json.Marshal(value)
	return base64.RawURLEncoding.EncodeToString(s.Cookies.Seal(raw, []byte(name)))
}

func (s *Server) openCookie(text, name string) (sealed, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		return sealed{}, false
	}
	plain, err := s.Cookies.Open(raw, []byte(name))
	if err != nil {
		return sealed{}, false
	}
	var value sealed
	if json.Unmarshal(plain, &value) != nil || s.Now().Unix() >= value.Expires {
		return sealed{}, false
	}
	return value, true
}

func (s *Server) keep(w http.ResponseWriter, name string, value sealed, lasting time.Duration) {
	value.Expires = s.Now().Add(lasting).Unix()
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    s.sealCookie(value, name),
		Path:     "/",
		MaxAge:   int(lasting / time.Second),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func forget(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func (s *Server) read(r *http.Request, name string) (sealed, bool) {
	cookie, err := r.Cookie(name)
	if err != nil {
		return sealed{}, false
	}
	return s.openCookie(cookie.Value, name)
}
