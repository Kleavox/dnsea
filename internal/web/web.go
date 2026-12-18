package web

import (
	"context"
	"embed"
	"html/template"
	"io/fs"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Kleavox/dnsea/internal/adguard"
	"github.com/Kleavox/dnsea/internal/enroll"
	"github.com/Kleavox/dnsea/internal/oidc"
	"github.com/Kleavox/dnsea/internal/qr"
	"github.com/Kleavox/dnsea/internal/secret"
	"github.com/Kleavox/dnsea/internal/store"
)

//go:embed templates/*.html
var templates embed.FS

//go:embed static
var static embed.FS

var views = parse()

func parse() map[string]*template.Template {
	base := template.Must(template.ParseFS(templates, "templates/*.html"))
	out := map[string]*template.Template{}
	for _, t := range base.Templates() {
		name, found := strings.CutPrefix(t.Name(), "view-")
		if !found {
			continue
		}
		view := template.Must(base.Clone())
		template.Must(view.Parse(`{{define "body"}}{{template "view-` + name + `" .}}{{end}}`))
		out[name] = view
	}
	return out
}

const policy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self' https:; frame-ancestors 'none'; base-uri 'none'"

type OIDC interface {
	Discover(ctx context.Context) (oidc.Features, error)
	AuthorizeURL(ctx context.Context, state, nonce, challenge string, fresh bool) (string, error)
	CheckIssuer(ctx context.Context, iss string) error
	Exchange(ctx context.Context, code, verifier, nonce string) (oidc.Person, error)
	Logout(ctx context.Context, token string) (oidc.Logout, error)
}

type AdGuard interface {
	Encryption(ctx context.Context) (adguard.Encryption, error)
	QueryLog(ctx context.Context) (bool, error)
}

type Server struct {
	Service *enroll.Service
	AdGuard AdGuard
	Origin  string
	Cookies interface {
		Seal(plain, extra []byte) []byte
		Open(sealed, extra []byte) ([]byte, error)
	}
	Trusted []netip.Prefix
	Version string
	Log     func(format string, args ...any)
	Now     func() time.Time
	Connect func(settings store.Provider, redirect string) OIDC

	ForceLocal bool

	mu         sync.Mutex
	setupCode  string
	failures   map[string][]time.Time
	seen       map[string]time.Time
	current    OIDC
	currentFor store.Provider
}

type page struct {
	View    string
	Heading string
	Message string
	Notice  string
	Problem string
	Admin   bool
	Email   string

	Button      string
	HasProvider bool

	Status      string
	Address     string
	AddressQR   template.HTML
	Hostname    string
	Unavailable string
	ClientID    string
	LogNote     bool

	Username string
	QR       template.HTML
	Key      string
	Link     template.URL
	Action   string
	Codes    []string
	Next     string
	Back     string
	Again    string

	Code string

	People     []store.Person
	Invites    []listedInvite
	NewLink    string
	LinkQR     template.HTML
	InviteOpen bool

	Provider       store.Provider
	HasSecret      bool
	Account        *store.Identity
	Pending        *store.Provider
	Local          bool
	LocalOff       bool
	ForceLocal     bool
	Fresh          bool
	SignIn         string
	Redirect       string
	Backchannel    string
	NoBackchannel  bool
	AdGuardProblem string
	AdGuardDown    bool
	ServerName     string
	Example        string
	Version        string
}

type listedInvite struct {
	store.Invite
	Left string
}

func (s *Server) Handler() http.Handler {
	s.failures = map[string][]time.Time{}
	s.seen = map[string]time.Time{}
	mux := http.NewServeMux()
	assets, _ := fs.Sub(static, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(assets)))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("ok"))
	})
	mux.HandleFunc("GET /{$}", s.home)
	mux.HandleFunc("GET /setup", s.setupPage)
	mux.HandleFunc("POST /setup", s.setupAccount)
	mux.HandleFunc("POST /setup/authenticator", s.setupAuthenticator)
	mux.HandleFunc("GET /admin/login", s.loginPage)
	mux.HandleFunc("POST /admin/login", s.login)
	mux.HandleFunc("POST /admin/login/code", s.loginCode)
	mux.HandleFunc("POST /admin/login/provider", s.loginProvider)
	mux.HandleFunc("POST /admin/logout", s.logout)
	mux.HandleFunc("GET /admin", s.admin(s.adminPage))
	mux.HandleFunc("POST /admin/invites", s.admin(s.newInvite))
	mux.HandleFunc("POST /admin/invites/{id}/cancel", s.admin(s.cancelInvite))
	mux.HandleFunc("POST /admin/people/{id}/{action}", s.admin(s.changePerson))
	mux.HandleFunc("GET /admin/settings", s.admin(s.settingsPage))
	mux.HandleFunc("POST /admin/settings/provider", s.admin(s.saveProvider))
	mux.HandleFunc("POST /admin/settings/connect", s.admin(s.connectProvider))
	mux.HandleFunc("POST /admin/settings/disconnect", s.admin(s.disconnectProvider))
	mux.HandleFunc("POST /admin/settings/fresh", s.admin(s.signInAgain))
	mux.HandleFunc("POST /admin/settings/local-off", s.admin(s.turnLocalOff))
	mux.HandleFunc("POST /admin/settings/local-on", s.admin(s.turnLocalOn))
	mux.HandleFunc("POST /admin/settings/pending/discard", s.admin(s.discardPending))
	mux.HandleFunc("POST /admin/settings/password", s.admin(s.changePassword))
	mux.HandleFunc("POST /admin/settings/authenticator", s.admin(s.newAuthenticator))
	mux.HandleFunc("POST /admin/settings/authenticator/confirm", s.admin(s.confirmAuthenticator))
	mux.HandleFunc("POST /admin/settings/backup", s.admin(s.newBackupCodes))
	mux.HandleFunc("POST /admin/settings/signout", s.admin(s.signOutEverywhere))
	mux.HandleFunc("GET /invite/{code}", s.invitePage)
	mux.HandleFunc("POST /invite/{code}", s.inviteSignIn)
	mux.HandleFunc("POST /auth/signin", s.signin)
	mux.HandleFunc("GET /auth/callback", s.callback)
	mux.HandleFunc("POST /auth/signout", s.signout)
	mux.HandleFunc("POST "+backchannelPath, s.backchannel)
	return s.headers(mux)
}

func (s *Server) headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", policy)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		if !strings.HasPrefix(r.URL.Path, "/static/") {
			h.Set("Cache-Control", "no-store")
		}
		if r.Method == http.MethodPost && r.URL.Path != backchannelPath && !s.sameOrigin(r) {
			http.Error(w, "This change has to come from this site.", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin"
	}
	from, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || from.Host == "" || (from.Scheme != "https" && from.Scheme != "http") {
		return false
	}
	return from.Host == r.Host || from.Scheme+"://"+from.Host == s.Origin
}

func (s *Server) render(w http.ResponseWriter, status int, data page) {
	view, found := views[data.View]
	if !found {
		s.Log("render: no view %s", data.View)
		http.Error(w, "This page is missing.", http.StatusInternalServerError)
		return
	}
	if data.Admin {
		data.Version = s.Version
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := view.ExecuteTemplate(w, "layout", data); err != nil {
		s.Log("render %s: %v", data.View, err)
	}
}

func (s *Server) message(w http.ResponseWriter, status int, heading, message string) {
	s.render(w, status, page{View: "message", Heading: heading, Message: message})
}

func (s *Server) state(w http.ResponseWriter) (store.State, bool) {
	state, err := s.Service.Store.Read()
	if err != nil {
		s.Log("read the data file: %v", err)
		http.Error(w, "The data file could not be read.", http.StatusInternalServerError)
		return state, false
	}
	return state, true
}

func (s *Server) Prepare() {
	if state, err := s.Service.Store.Read(); err == nil {
		s.needsSetup(state)
	}
}

func (s *Server) needsSetup(state store.State) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if state.Admin != nil {
		s.setupCode = ""
		return false
	}
	if s.setupCode == "" {
		s.setupCode = secret.Token(12)
		s.Log("setup code: %s (open %s/setup)", s.setupCode, s.Origin)
	}
	return true
}

func (s *Server) connect(settings store.Provider) OIDC {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.current == nil || s.currentFor != settings {
		s.current, s.currentFor = s.dial(settings), settings
	}
	return s.current
}

func (s *Server) dial(settings store.Provider) OIDC {
	redirect := s.Origin + "/auth/callback"
	if s.Connect != nil {
		return s.Connect(settings, redirect)
	}
	return oidc.New(settings.Issuer, settings.ClientID, settings.ClientSecret, redirect)
}

func qrOf(text string) template.HTML {
	matrix, err := qr.Encode(text)
	if err != nil {
		return ""
	}
	return qr.SVG(matrix)
}

func button(provider *store.Provider) string {
	if provider == nil || provider.Name == "" {
		return "Sign In"
	}
	return "Sign In with " + provider.Name
}
