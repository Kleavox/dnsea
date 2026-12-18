package web

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"html/template"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Kleavox/dnsea/internal/enroll"
	"github.com/Kleavox/dnsea/internal/oidc"
	"github.com/Kleavox/dnsea/internal/secret"
	"github.com/Kleavox/dnsea/internal/store"
)

const (
	noMatch      = "That did not match."
	tooMany      = "Too many tries. Wait 15 minutes."
	passwordMin  = 12
	passwordMax  = 128
	providerName = 30
	issuerName   = "dnsea"
	freshFor     = 5 * time.Minute
	notFreshNow  = "Sign in again with your provider first."
	notLinked    = "Connect OIDC first."
)

var usernamePattern = regexp.MustCompile(`^[a-z0-9._-]{1,32}$`)

var notices = map[string]string{
	"revoked":   "Revoked. Their address has stopped working.",
	"renewed":   "They have a new address; the old one has stopped working. Let them know.",
	"removed":   "Removed.",
	"canceled":  "The invite was cancelled.",
	"provider":  "Sign-in settings saved.",
	"password":  "Your password was changed. Every other session was signed out.",
	"totp":      "Your new authenticator works. The old one no longer does.",
	"linked":    "Your provider account can now sign in as the admin.",
	"unlinked":  "The provider account is no longer linked.",
	"fresh":     "Signed in again. For the next 5 minutes you can turn local sign-in off or on.",
	"localoff":  "Local sign-in is off. Sign in with your provider from now on.",
	"localon":   "Local sign-in is on again.",
	"pending":   "Connect OIDC to finish this change.",
	"discarded": "The change was discarded.",
}

type adminHandler func(w http.ResponseWriter, r *http.Request, state store.State)

func (s *Server) admin(next adminHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		state, ok := s.state(w)
		if !ok {
			return
		}
		if s.needsSetup(state) {
			http.Redirect(w, r, "/setup", http.StatusFound)
			return
		}
		if _, found := s.adminSession(r, state); !found {
			http.Redirect(w, r, "/admin/login", http.StatusFound)
			return
		}
		next(w, r, state)
	}
}

func (s *Server) localOn(admin *store.Admin) bool {
	return admin == nil || !admin.LocalOff || s.ForceLocal
}

func (s *Server) adminSession(r *http.Request, state store.State) (sealed, bool) {
	session, found := s.read(r, adminCookie)
	if !found || state.Admin == nil || session.Epoch != state.Admin.Epoch || ended(state, session.Issuer, session.Sub, session.SID, time.Unix(session.Made, 0)) {
		return sealed{}, false
	}
	return session, session.Via == "provider" || (session.Via == "local" && s.localOn(state.Admin))
}

func (s *Server) proved(session sealed) bool {
	age := s.Now().Unix() - session.Fresh
	return session.Via == "provider" && session.Fresh > 0 && age >= 0 && age <= int64(freshFor/time.Second)
}

func (s *Server) signInAdmin(w http.ResponseWriter, session sealed, lasting time.Duration) {
	s.keep(w, adminCookie, sealed{Epoch: session.Epoch, Via: session.Via, Fresh: min(session.Fresh, s.Now().Unix()), Issuer: session.Issuer, Sub: session.Sub, SID: session.SID, Made: session.Made}, lasting)
}

func (s *Server) viaProvider(w http.ResponseWriter, epoch int64, issuer string, who oidc.Person) {
	s.signInAdmin(w, sealed{Epoch: epoch, Via: "provider", Fresh: who.AuthTime.Unix(), Issuer: issuer, Sub: who.Sub, SID: who.SID, Made: s.Now().Unix()}, sessionFor)
}

func (s *Server) reissue(w http.ResponseWriter, r *http.Request, epoch int64, stale bool) {
	session, _ := s.read(r, adminCookie)
	session.Epoch = epoch
	if stale {
		session.Fresh = 0
	}
	s.signInAdmin(w, session, time.Unix(session.Expires, 0).Sub(s.Now()))
}

func (s *Server) authenticatorPage(username string, key []byte, action string) page {
	uri := secret.URI(issuerName, username, key)
	data := page{View: "authenticator", Username: username, Link: template.URL(uri), Action: action, QR: qrOf(uri)}
	plain := secret.Base32(key)
	var groups []string
	for i := 0; i < len(plain); i += 4 {
		groups = append(groups, plain[i:min(i+4, len(plain))])
	}
	data.Key = strings.Join(groups, " ")
	return data
}

func (s *Server) setupPage(w http.ResponseWriter, r *http.Request) {
	state, ok := s.state(w)
	if !ok {
		return
	}
	if !s.needsSetup(state) {
		http.NotFound(w, r)
		return
	}
	s.render(w, http.StatusOK, page{View: "setup"})
}

func (s *Server) setupAccount(w http.ResponseWriter, r *http.Request) {
	state, ok := s.state(w)
	if !ok {
		return
	}
	if !s.needsSetup(state) {
		http.NotFound(w, r)
		return
	}
	retry := func(status int, problem string) {
		s.render(w, status, page{View: "setup", Problem: problem, Username: r.PostFormValue("username")})
	}
	if s.blocked(r) {
		retry(http.StatusTooManyRequests, tooMany)
		return
	}
	s.mu.Lock()
	code := s.setupCode
	s.mu.Unlock()
	if subtle.ConstantTimeCompare([]byte(strings.TrimSpace(r.PostFormValue("code"))), []byte(code)) != 1 {
		s.failed(r)
		s.Log("setup refused: a wrong setup code")
		retry(http.StatusBadRequest, noMatch)
		return
	}
	username := strings.ToLower(strings.TrimSpace(r.PostFormValue("username")))
	if !usernamePattern.MatchString(username) {
		retry(http.StatusBadRequest, "A username is 1 to 32 letters, digits, dots, dashes or underscores.")
		return
	}
	if problem := weak(r.PostFormValue("password"), r.PostFormValue("again")); problem != "" {
		retry(http.StatusBadRequest, problem)
		return
	}
	hash, salt, iterations := secret.HashPassword(r.PostFormValue("password"))
	key := secret.NewTOTP()
	s.keep(w, stepCookie, sealed{Step: "setup", Username: username, Password: hash, Salt: salt, Iterations: iterations, TOTP: key}, setupFor)
	s.render(w, http.StatusOK, s.authenticatorPage(username, key, "/setup/authenticator"))
}

func weak(password, again string) string {
	switch length := utf8.RuneCountInString(password); {
	case length < passwordMin:
		return "A password needs at least 12 characters."
	case length > passwordMax:
		return "A password can have at most 128 characters."
	case password != again:
		return "The two passwords are not the same."
	}
	return ""
}

func (s *Server) setupAuthenticator(w http.ResponseWriter, r *http.Request) {
	state, ok := s.state(w)
	if !ok {
		return
	}
	if !s.needsSetup(state) {
		http.NotFound(w, r)
		return
	}
	draft, found := s.read(r, stepCookie)
	if !found || draft.Step != "setup" {
		s.render(w, http.StatusBadRequest, page{View: "setup", Problem: "That took too long. Start again."})
		return
	}
	retry := func(status int, problem string) {
		data := s.authenticatorPage(draft.Username, draft.TOTP, "/setup/authenticator")
		data.Problem = problem
		s.render(w, status, data)
	}
	if s.blocked(r) {
		retry(http.StatusTooManyRequests, tooMany)
		return
	}
	step, right := secret.CheckCode(draft.TOTP, r.PostFormValue("code"), s.Now(), 0)
	if !right {
		s.failed(r)
		retry(http.StatusBadRequest, noMatch)
		return
	}
	shown, hashes := secret.BackupCodes()
	epoch := freshEpoch()
	err := s.Service.Store.Update(func(state *store.State) error {
		if state.Admin != nil {
			return enroll.ErrState
		}
		state.Admin = &store.Admin{
			Username:   draft.Username,
			Password:   draft.Password,
			Salt:       draft.Salt,
			Iterations: draft.Iterations,
			TOTP:       draft.TOTP,
			LastStep:   step,
			Backup:     hashes,
			Epoch:      epoch,
		}
		return nil
	})
	if errors.Is(err, enroll.ErrState) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.Log("save the admin: %v", err)
		retry(http.StatusInternalServerError, "The admin could not be saved. Try again.")
		return
	}
	s.mu.Lock()
	s.setupCode = ""
	s.mu.Unlock()
	s.succeeded(r)
	s.Log("the admin was set up")
	forget(w, stepCookie)
	s.signInAdmin(w, sealed{Epoch: epoch, Via: "local"}, sessionFor)
	s.render(w, http.StatusOK, page{View: "codes", Admin: true, Codes: shown, Next: "/admin"})
}

func (s *Server) loginPage(w http.ResponseWriter, r *http.Request) {
	state, ok := s.state(w)
	if !ok {
		return
	}
	if s.needsSetup(state) {
		http.Redirect(w, r, "/setup", http.StatusFound)
		return
	}
	if _, found := s.adminSession(r, state); found {
		http.Redirect(w, r, "/admin", http.StatusFound)
		return
	}
	s.render(w, http.StatusOK, s.loginData(state, ""))
}

func linked(state store.State) bool {
	return state.Admin != nil && state.Admin.Link != nil && state.Provider != nil && state.Provider.Issuer == state.Admin.Link.Issuer
}

func account(state store.State) *store.Identity {
	if !linked(state) {
		return nil
	}
	return state.Admin.Link
}

func (s *Server) loginData(state store.State, problem string) page {
	return page{View: "login", Problem: problem, Account: account(state), Button: button(state.Provider), Local: s.localOn(state.Admin)}
}

func localOff(provider *store.Provider) string {
	if provider == nil || provider.Name == "" {
		return "Local sign-in is off. Sign in with your provider."
	}
	return "Local sign-in is off. Sign in with " + provider.Name + "."
}

func (s *Server) passwordMatches(admin *store.Admin, password string) bool {
	return secret.CheckPassword(password, admin.Password, admin.Salt, admin.Iterations)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	state, ok := s.state(w)
	if !ok {
		return
	}
	if s.needsSetup(state) {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if !s.localOn(state.Admin) {
		s.render(w, http.StatusForbidden, s.loginData(state, localOff(state.Provider)))
		return
	}
	err := s.tryPassword(r, func() bool {
		right := s.passwordMatches(state.Admin, r.PostFormValue("password"))
		given := strings.ToLower(strings.TrimSpace(r.PostFormValue("username")))
		return subtle.ConstantTimeCompare([]byte(given), []byte(state.Admin.Username)) == 1 && right
	})
	if errors.Is(err, errBlocked) {
		s.render(w, http.StatusTooManyRequests, s.loginData(state, tooMany))
		return
	}
	if err != nil {
		s.Log("admin sign-in refused")
		s.render(w, http.StatusUnauthorized, s.loginData(state, noMatch))
		return
	}
	s.keep(w, stepCookie, sealed{Step: "login", Epoch: state.Admin.Epoch}, stepFor)
	s.render(w, http.StatusOK, page{View: "code"})
}

func (s *Server) loginCode(w http.ResponseWriter, r *http.Request) {
	state, ok := s.state(w)
	if !ok {
		return
	}
	if s.needsSetup(state) {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if !s.localOn(state.Admin) {
		forget(w, stepCookie)
		s.render(w, http.StatusForbidden, s.loginData(state, localOff(state.Provider)))
		return
	}
	step, found := s.read(r, stepCookie)
	if !found || step.Step != "login" || step.Epoch != state.Admin.Epoch {
		s.render(w, http.StatusUnauthorized, s.loginData(state, "That took too long. Sign in again."))
		return
	}
	if s.codesBlocked(r) {
		s.render(w, http.StatusTooManyRequests, page{View: "code", Problem: tooMany})
		return
	}
	err := s.spend(r, step.Epoch, r.PostFormValue("code"))
	if errors.Is(err, errBlocked) {
		s.render(w, http.StatusTooManyRequests, page{View: "code", Problem: tooMany})
		return
	}
	if err != nil {
		if !errors.Is(err, errWrong) {
			s.failed(r)
			if !errors.Is(err, enroll.ErrState) {
				s.Log("admin sign-in: %v", err)
			}
		}
		s.Log("admin sign-in refused")
		s.render(w, http.StatusUnauthorized, page{View: "code", Problem: noMatch})
		return
	}
	s.Log("admin signed in")
	forget(w, stepCookie)
	s.signInAdmin(w, sealed{Epoch: step.Epoch, Via: "local"}, sessionFor)
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (s *Server) spend(r *http.Request, epoch int64, given string) error {
	address := s.address(r)
	return s.Service.Store.Update(func(state *store.State) error {
		admin := state.Admin
		if admin == nil || admin.Epoch != epoch {
			return enroll.ErrState
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(s.recent(address)) >= failuresAllowed || len(s.recent(adminCodes)) >= failuresAllowed {
			return errBlocked
		}
		if at, right := secret.CheckCode(admin.TOTP, given, s.Now(), admin.LastStep); right {
			admin.LastStep = at
			delete(s.failures, address)
			delete(s.failures, adminCodes)
			return nil
		}
		if index := secret.CheckBackup(given, admin.Backup); index >= 0 {
			admin.Backup = slices.Delete(admin.Backup, index, index+1)
			delete(s.failures, address)
			delete(s.failures, adminCodes)
			return nil
		}
		now := s.Now()
		s.failures[address] = append(s.recent(address), now)
		s.failures[adminCodes] = append(s.recent(adminCodes), now)
		return errWrong
	})
}

func (s *Server) loginProvider(w http.ResponseWriter, r *http.Request) {
	state, ok := s.state(w)
	if !ok {
		return
	}
	if s.needsSetup(state) {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	if !linked(state) {
		s.render(w, http.StatusConflict, s.loginData(state, "No provider account is linked to the admin."))
		return
	}
	if s.blocked(r) {
		s.render(w, http.StatusTooManyRequests, s.loginData(state, tooMany))
		return
	}
	s.begin(w, r, *state.Provider, sealed{Purpose: "admin"})
}

func (s *Server) finishAdmin(w http.ResponseWriter, r *http.Request, flow sealed, who oidc.Person) {
	state, ok := s.state(w)
	if !ok {
		return
	}
	if state.Admin == nil {
		s.expired(w, flow)
		return
	}
	if s.blocked(r) {
		s.render(w, http.StatusTooManyRequests, s.loginData(state, tooMany))
		return
	}
	link := state.Admin.Link
	if !linked(state) || link.Issuer != flow.Issuer || subtle.ConstantTimeCompare([]byte(link.Sub), []byte(who.Sub)) != 1 {
		s.failed(r)
		s.Log("admin sign-in refused")
		s.render(w, http.StatusUnauthorized, s.loginData(state, noMatch))
		return
	}
	s.succeeded(r)
	s.Log("admin signed in through the provider")
	s.viaProvider(w, state.Admin.Epoch, flow.Issuer, who)
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (s *Server) finishLink(w http.ResponseWriter, r *http.Request, flow sealed, who oidc.Person) {
	state, ok := s.state(w)
	if !ok {
		return
	}
	if _, found := s.adminSession(r, state); !found || flow.Epoch != state.Admin.Epoch {
		s.expired(w, flow)
		return
	}
	var epoch int64
	err := s.Service.Store.Update(func(state *store.State) error {
		admin, settings := state.Admin, state.Provider
		if flow.Pending {
			settings = state.Pending
		}
		if admin == nil || admin.Epoch != flow.Epoch || settings == nil || settings.Issuer != flow.Issuer || settings.ClientID != flow.ClientID {
			return enroll.ErrState
		}
		if flow.Pending {
			state.Provider, state.Pending = settings, nil
		}
		admin.Link = &store.Identity{Issuer: flow.Issuer, Sub: who.Sub, Linked: s.Now()}
		admin.Epoch++
		epoch = admin.Epoch
		return nil
	})
	if errors.Is(err, enroll.ErrState) {
		s.expired(w, flow)
		return
	}
	if err != nil {
		s.Log("link the provider account: %v", err)
		s.message(w, http.StatusInternalServerError, "Not Linked", "The link could not be saved. Try again.")
		return
	}
	s.Log("admin linked a provider account")
	if flow.Pending {
		s.Log("the waiting sign-in provider change was applied")
	}
	s.viaProvider(w, epoch, flow.Issuer, who)
	http.Redirect(w, r, "/admin/settings?done=linked", http.StatusSeeOther)
}

func (s *Server) finishFresh(w http.ResponseWriter, r *http.Request, flow sealed, who oidc.Person) {
	state, ok := s.state(w)
	if !ok {
		return
	}
	if _, found := s.adminSession(r, state); !found || flow.Epoch != state.Admin.Epoch {
		s.expired(w, flow)
		return
	}
	if s.blocked(r) {
		s.settingsProblem(w, r, state, http.StatusTooManyRequests, tooMany)
		return
	}
	link := state.Admin.Link
	if !linked(state) || link.Issuer != flow.Issuer || subtle.ConstantTimeCompare([]byte(link.Sub), []byte(who.Sub)) != 1 {
		s.failed(r)
		s.Log("admin sign-in refused")
		s.settingsProblem(w, r, state, http.StatusUnauthorized, noMatch)
		return
	}
	s.succeeded(r)
	s.Log("admin signed in again through the provider")
	s.viaProvider(w, state.Admin.Epoch, flow.Issuer, who)
	http.Redirect(w, r, "/admin/settings?done=fresh", http.StatusSeeOther)
}

var (
	errWrong   = errors.New("wrong")
	errBlocked = errors.New("too many tries")
)

func freshEpoch() int64 {
	var buffer [8]byte
	rand.Read(buffer[:])
	return int64(binary.BigEndian.Uint64(buffer[:])>>1) | 1
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	forget(w, adminCookie)
	http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
}

func (s *Server) adminData(state store.State) page {
	data := page{View: "admin", Admin: true, People: state.People}
	now := s.Now()
	for _, invite := range state.Invites {
		if now.Before(invite.Expires) {
			data.Invites = append(data.Invites, listedInvite{Invite: invite, Left: left(invite.Expires.Sub(now))})
		}
	}
	data.InviteOpen = len(data.Invites) == 0
	return data
}

func (s *Server) adminPage(w http.ResponseWriter, r *http.Request, state store.State) {
	data := s.adminData(state)
	data.Notice = notices[r.URL.Query().Get("done")]
	s.render(w, http.StatusOK, data)
}

func (s *Server) newInvite(w http.ResponseWriter, r *http.Request, _ store.State) {
	lasts := enroll.DefaultLast
	if text := strings.TrimSpace(r.PostFormValue("lasts")); text != "" {
		lasts, _ = time.ParseDuration(text)
	}
	code, err := s.Service.Invite(r.PostFormValue("note"), r.PostFormValue("email"), lasts)
	state, ok := s.state(w)
	if !ok {
		return
	}
	data := s.adminData(state)
	data.InviteOpen = true
	switch {
	case errors.Is(err, enroll.ErrLasts):
		data.Problem = "Choose how long the invite lasts."
		s.render(w, http.StatusBadRequest, data)
		return
	case errors.Is(err, enroll.ErrEmail):
		data.Problem = "That is not an email address."
		s.render(w, http.StatusBadRequest, data)
		return
	case err != nil:
		s.Log("make an invite: %v", err)
		data.Problem = "The invite could not be saved. Try again."
		s.render(w, http.StatusInternalServerError, data)
		return
	}
	s.Log("admin made an invite")
	data.NewLink = s.Origin + "/invite/" + code
	data.LinkQR = qrOf(data.NewLink)
	s.render(w, http.StatusOK, data)
}

func (s *Server) cancelInvite(w http.ResponseWriter, r *http.Request, state store.State) {
	if err := s.Service.CancelInvite(r.PathValue("id")); err != nil {
		s.problem(w, r, err)
		return
	}
	s.Log("admin cancelled an invite")
	http.Redirect(w, r, "/admin?done=canceled", http.StatusSeeOther)
}

func (s *Server) changePerson(w http.ResponseWriter, r *http.Request, _ store.State) {
	id := r.PathValue("id")
	var err error
	var done string
	switch r.PathValue("action") {
	case "revoke":
		err, done = s.Service.Revoke(r.Context(), id), "revoked"
	case "renew":
		err, done = s.Service.Renew(r.Context(), id), "renewed"
	case "remove":
		err, done = s.Service.Remove(id), "removed"
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		s.problem(w, r, err)
		return
	}
	s.Log("admin %s a person", done)
	http.Redirect(w, r, "/admin?done="+done, http.StatusSeeOther)
}

func (s *Server) problem(w http.ResponseWriter, r *http.Request, err error) {
	status, message := http.StatusBadGateway, "AdGuard did not take the change, so nothing changed. Try again in a moment."
	switch {
	case errors.Is(err, enroll.ErrNotFound):
		status, message = http.StatusNotFound, "It is not there any more."
	case errors.Is(err, enroll.ErrState):
		status, message = http.StatusConflict, "That does not apply to them now. Look again."
	default:
		s.Log("%s %s: %v", r.Method, r.URL.Path, err)
	}
	state, ok := s.state(w)
	if !ok {
		return
	}
	data := s.adminData(state)
	data.Problem = message
	s.render(w, status, data)
}

func (s *Server) settingsData(r *http.Request, state store.State) page {
	data := page{View: "settings", Admin: true, Redirect: s.Origin + "/auth/callback", Backchannel: s.Origin + backchannelPath}
	if state.Provider != nil {
		data.Provider = *state.Provider
		data.Provider.ClientSecret = ""
		data.HasSecret = state.Provider.ClientSecret != ""
		features, err := s.connect(*state.Provider).Discover(r.Context())
		data.NoBackchannel = err == nil && !features.BackchannelLogout
	}
	data.Account = account(state)
	if state.Pending != nil {
		pending := *state.Pending
		pending.ClientSecret = ""
		data.Pending = &pending
	}
	session, _ := s.adminSession(r, state)
	data.Local, data.LocalOff, data.ForceLocal, data.Fresh = s.localOn(state.Admin), state.Admin.LocalOff, s.ForceLocal, s.proved(session)
	data.SignIn = signInState(linked(state), data.LocalOff, data.ForceLocal)
	encryption, err := s.AdGuard.Encryption(r.Context())
	switch {
	case err != nil:
		s.Log("read AdGuard's encryption settings: %v", err)
		data.AdGuardProblem, data.AdGuardDown = err.Error(), true
	case encryption.DoH("x") == "":
		data.AdGuardProblem = "AdGuard has no server name set."
	default:
		data.ServerName = strings.ToLower(strings.TrimSpace(encryption.ServerName))
		data.Example = encryption.DoH("<ClientID>")
	}
	return data
}

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request, state store.State) {
	data := s.settingsData(r, state)
	data.Notice = notices[r.URL.Query().Get("done")]
	s.render(w, http.StatusOK, data)
}

func (s *Server) settingsProblem(w http.ResponseWriter, r *http.Request, state store.State, status int, problem string) {
	data := s.settingsData(r, state)
	data.Problem = problem
	s.render(w, status, data)
}

func signInState(linked, off, forced bool) string {
	label := "Local Only"
	switch {
	case linked && off:
		label = "Provider Only"
	case linked:
		label = "Local and Provider"
	}
	if off && forced {
		label += ", local sign-in forced on by LOCAL_SIGN_IN"
	}
	return label
}

func validIssuer(text string) (string, bool) {
	text = strings.TrimSuffix(strings.TrimSpace(text), "/")
	parsed, err := url.Parse(text)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return "", false
	}
	return text, true
}

func (s *Server) saveProvider(w http.ResponseWriter, r *http.Request, state store.State) {
	issuer, ok := validIssuer(r.PostFormValue("issuer"))
	if !ok {
		s.settingsProblem(w, r, state, http.StatusBadRequest, "The issuer is an https:// address without a query.")
		return
	}
	candidate := store.Provider{
		Issuer:       issuer,
		ClientID:     strings.TrimSpace(r.PostFormValue("client_id")),
		ClientSecret: strings.TrimSpace(r.PostFormValue("client_secret")),
		Name:         strings.TrimSpace(r.PostFormValue("name")),
	}
	for _, saved := range []*store.Provider{state.Provider, state.Pending} {
		if candidate.ClientSecret == "" && saved != nil && saved.Issuer == candidate.Issuer && saved.ClientID == candidate.ClientID {
			candidate.ClientSecret = saved.ClientSecret
		}
	}
	switch {
	case candidate.ClientID == "":
		s.settingsProblem(w, r, state, http.StatusBadRequest, "The client ID is missing.")
		return
	case candidate.ClientSecret == "":
		s.settingsProblem(w, r, state, http.StatusBadRequest, "The client secret is missing.")
		return
	case utf8.RuneCountInString(candidate.Name) > providerName:
		s.settingsProblem(w, r, state, http.StatusBadRequest, "The name on the button can have at most 30 characters.")
		return
	}
	if _, err := s.dial(candidate).Discover(r.Context()); err != nil {
		s.Log("check the sign-in provider: %v", err)
		s.settingsProblem(w, r, state, http.StatusBadGateway, "The provider did not answer as an OpenID Connect provider at that address, so nothing was saved.")
		return
	}
	var waits, changed, unlinked bool
	var epoch int64
	if err := s.Service.Store.Update(func(state *store.State) error {
		previous, admin := state.Provider, state.Admin
		moved := previous == nil || previous.Issuer != candidate.Issuer || previous.ClientID != candidate.ClientID
		changed = moved || previous.ClientSecret != candidate.ClientSecret
		if changed && previous != nil && admin != nil && !s.localOn(admin) {
			waits = true
			state.Pending = &candidate
			return nil
		}
		if changed {
			state.Pending = nil
		}
		if admin != nil && admin.Link != nil && moved {
			admin.Link, admin.LocalOff = nil, false
			admin.Epoch++
			unlinked = true
		}
		if admin != nil {
			epoch = admin.Epoch
		}
		state.Provider = &candidate
		return nil
	}); err != nil {
		s.Log("save the sign-in provider: %v", err)
		s.settingsProblem(w, r, state, http.StatusInternalServerError, "The settings could not be saved.")
		return
	}
	if waits {
		s.Log("admin saved a sign-in provider change that waits for Connect OIDC")
		http.Redirect(w, r, "/admin/settings?done=pending", http.StatusSeeOther)
		return
	}
	s.Log("admin changed the sign-in provider")
	if unlinked {
		s.Log("the provider account was unlinked because the provider changed")
	}
	if changed {
		s.reissue(w, r, epoch, true)
	}
	http.Redirect(w, r, "/admin/settings?done=provider", http.StatusSeeOther)
}

func (s *Server) checkFactors(w http.ResponseWriter, r *http.Request, state store.State) bool {
	if s.codesBlocked(r) {
		s.settingsProblem(w, r, state, http.StatusTooManyRequests, tooMany)
		return false
	}
	err := s.tryPassword(r, func() bool { return s.passwordMatches(state.Admin, r.PostFormValue("current")) })
	if errors.Is(err, errBlocked) {
		s.settingsProblem(w, r, state, http.StatusTooManyRequests, tooMany)
		return false
	}
	if err != nil {
		s.Log("admin settings refused: the password or code did not match")
		s.settingsProblem(w, r, state, http.StatusUnauthorized, noMatch)
		return false
	}
	err = s.spend(r, state.Admin.Epoch, r.PostFormValue("code"))
	if errors.Is(err, errBlocked) {
		s.settingsProblem(w, r, state, http.StatusTooManyRequests, tooMany)
		return false
	}
	if err != nil {
		if !errors.Is(err, errWrong) {
			s.failed(r)
			if !errors.Is(err, enroll.ErrState) {
				s.Log("check the admin's factors: %v", err)
			}
		}
		s.Log("admin settings refused: the password or code did not match")
		s.settingsProblem(w, r, state, http.StatusUnauthorized, noMatch)
		return false
	}
	return true
}

func (s *Server) connectProvider(w http.ResponseWriter, r *http.Request, state store.State) {
	target, pending := state.Provider, state.Pending != nil
	if pending {
		target = state.Pending
	}
	if target == nil {
		s.settingsProblem(w, r, state, http.StatusConflict, "Save a provider first.")
		return
	}
	if !s.checkFactors(w, r, state) {
		return
	}
	s.begin(w, r, *target, sealed{Purpose: "link", Epoch: state.Admin.Epoch, Pending: pending})
}

func (s *Server) disconnectProvider(w http.ResponseWriter, r *http.Request, state store.State) {
	if !s.localOn(state.Admin) {
		s.settingsProblem(w, r, state, http.StatusConflict, "Turn on local sign-in first.")
		return
	}
	if !s.checkCurrent(w, r, state) {
		return
	}
	epoch, ok := s.changeState(w, r, state, func(next *store.State) error {
		if !s.localOn(next.Admin) {
			return enroll.ErrState
		}
		next.Admin.Link, next.Admin.LocalOff = nil, false
		next.Admin.Epoch++
		return nil
	})
	if !ok {
		return
	}
	s.succeeded(r)
	s.Log("admin unlinked the provider account")
	s.reissue(w, r, epoch, false)
	http.Redirect(w, r, "/admin/settings?done=unlinked", http.StatusSeeOther)
}

func (s *Server) checkCurrent(w http.ResponseWriter, r *http.Request, state store.State) bool {
	err := s.tryPassword(r, func() bool { return s.passwordMatches(state.Admin, r.PostFormValue("current")) })
	if errors.Is(err, errBlocked) {
		s.settingsProblem(w, r, state, http.StatusTooManyRequests, tooMany)
		return false
	}
	if err != nil {
		s.Log("admin settings refused: a wrong password")
		s.settingsProblem(w, r, state, http.StatusUnauthorized, noMatch)
		return false
	}
	return true
}

func (s *Server) signInAgain(w http.ResponseWriter, r *http.Request, state store.State) {
	if !linked(state) {
		s.settingsProblem(w, r, state, http.StatusConflict, notLinked)
		return
	}
	if s.blocked(r) {
		s.settingsProblem(w, r, state, http.StatusTooManyRequests, tooMany)
		return
	}
	s.begin(w, r, *state.Provider, sealed{Purpose: "fresh", Epoch: state.Admin.Epoch})
}

func (s *Server) turnLocalOff(w http.ResponseWriter, r *http.Request, state store.State) {
	session, _ := s.adminSession(r, state)
	switch {
	case !linked(state):
		s.settingsProblem(w, r, state, http.StatusConflict, notLinked)
		return
	case state.Admin.LocalOff:
		s.settingsProblem(w, r, state, http.StatusConflict, "Local sign-in is already off.")
		return
	case !s.proved(session):
		s.settingsProblem(w, r, state, http.StatusForbidden, notFreshNow)
		return
	}
	if !s.checkCurrent(w, r, state) {
		return
	}
	epoch, ok := s.changeState(w, r, state, func(next *store.State) error {
		if !linked(*next) || next.Admin.LocalOff || next.Admin.Epoch != state.Admin.Epoch {
			return enroll.ErrState
		}
		next.Admin.LocalOff = true
		next.Admin.Epoch++
		return nil
	})
	if !ok {
		return
	}
	s.succeeded(r)
	s.Log("admin turned local sign-in off")
	s.reissue(w, r, epoch, false)
	http.Redirect(w, r, "/admin/settings?done=localoff", http.StatusSeeOther)
}

func (s *Server) turnLocalOn(w http.ResponseWriter, r *http.Request, state store.State) {
	if !state.Admin.LocalOff {
		s.settingsProblem(w, r, state, http.StatusConflict, "Local sign-in is already on.")
		return
	}
	if s.ForceLocal {
		if !s.checkFactors(w, r, state) {
			return
		}
	} else {
		if session, _ := s.adminSession(r, state); !s.proved(session) {
			s.settingsProblem(w, r, state, http.StatusForbidden, notFreshNow)
			return
		}
		if !s.checkCurrent(w, r, state) {
			return
		}
	}
	epoch, ok := s.changeState(w, r, state, func(next *store.State) error {
		if !next.Admin.LocalOff || next.Admin.Epoch != state.Admin.Epoch {
			return enroll.ErrState
		}
		next.Admin.LocalOff, next.Pending = false, nil
		next.Admin.Epoch++
		return nil
	})
	if !ok {
		return
	}
	s.succeeded(r)
	s.Log("admin turned local sign-in on")
	s.reissue(w, r, epoch, false)
	http.Redirect(w, r, "/admin/settings?done=localon", http.StatusSeeOther)
}

func (s *Server) discardPending(w http.ResponseWriter, r *http.Request, state store.State) {
	if _, ok := s.changeState(w, r, state, func(next *store.State) error {
		next.Pending = nil
		return nil
	}); !ok {
		return
	}
	s.Log("admin discarded the waiting sign-in provider change")
	http.Redirect(w, r, "/admin/settings?done=discarded", http.StatusSeeOther)
}

func (s *Server) changeState(w http.ResponseWriter, r *http.Request, state store.State, change func(*store.State) error) (int64, bool) {
	var epoch int64
	err := s.Service.Store.Update(func(next *store.State) error {
		if next.Admin == nil {
			return enroll.ErrState
		}
		if err := change(next); err != nil {
			return err
		}
		epoch = next.Admin.Epoch
		return nil
	})
	switch {
	case errors.Is(err, enroll.ErrState):
		s.settingsProblem(w, r, state, http.StatusConflict, "That changed in the meantime. Look again.")
		return 0, false
	case err != nil:
		s.Log("change the admin: %v", err)
		s.settingsProblem(w, r, state, http.StatusInternalServerError, "The change could not be saved.")
		return 0, false
	}
	return epoch, true
}

func (s *Server) changeAdmin(w http.ResponseWriter, r *http.Request, state store.State, change func(*store.Admin)) (int64, bool) {
	return s.changeState(w, r, state, func(next *store.State) error {
		change(next.Admin)
		return nil
	})
}

func (s *Server) changePassword(w http.ResponseWriter, r *http.Request, state store.State) {
	if problem := weak(r.PostFormValue("password"), r.PostFormValue("again")); problem != "" {
		s.settingsProblem(w, r, state, http.StatusBadRequest, problem)
		return
	}
	if !s.checkFactors(w, r, state) {
		return
	}
	hash, salt, iterations := secret.HashPassword(r.PostFormValue("password"))
	epoch, ok := s.changeAdmin(w, r, state, func(admin *store.Admin) {
		admin.Password, admin.Salt, admin.Iterations = hash, salt, iterations
		admin.Epoch++
	})
	if !ok {
		return
	}
	s.succeeded(r)
	s.Log("admin changed the password")
	s.reissue(w, r, epoch, false)
	http.Redirect(w, r, "/admin/settings?done=password", http.StatusSeeOther)
}

func (s *Server) newAuthenticator(w http.ResponseWriter, r *http.Request, state store.State) {
	if !s.checkFactors(w, r, state) {
		return
	}
	key := secret.NewTOTP()
	s.keep(w, stepCookie, sealed{Step: "totp", Epoch: state.Admin.Epoch, TOTP: key}, setupFor)
	data := s.authenticatorPage(state.Admin.Username, key, "/admin/settings/authenticator/confirm")
	data.Admin = true
	s.render(w, http.StatusOK, data)
}

func (s *Server) confirmAuthenticator(w http.ResponseWriter, r *http.Request, state store.State) {
	draft, found := s.read(r, stepCookie)
	if !found || draft.Step != "totp" || draft.Epoch != state.Admin.Epoch {
		s.settingsProblem(w, r, state, http.StatusBadRequest, "That took too long. Start again.")
		return
	}
	retry := func(status int, problem string) {
		data := s.authenticatorPage(state.Admin.Username, draft.TOTP, "/admin/settings/authenticator/confirm")
		data.Admin, data.Problem = true, problem
		s.render(w, status, data)
	}
	if s.blocked(r) {
		retry(http.StatusTooManyRequests, tooMany)
		return
	}
	step, right := secret.CheckCode(draft.TOTP, r.PostFormValue("code"), s.Now(), 0)
	if !right {
		s.failed(r)
		retry(http.StatusBadRequest, noMatch)
		return
	}
	epoch, ok := s.changeAdmin(w, r, state, func(admin *store.Admin) {
		admin.TOTP, admin.LastStep = draft.TOTP, step
		admin.Epoch++
	})
	if !ok {
		return
	}
	s.succeeded(r)
	s.Log("admin set a new authenticator")
	forget(w, stepCookie)
	s.reissue(w, r, epoch, false)
	http.Redirect(w, r, "/admin/settings?done=totp", http.StatusSeeOther)
}

func (s *Server) newBackupCodes(w http.ResponseWriter, r *http.Request, state store.State) {
	if !s.checkFactors(w, r, state) {
		return
	}
	shown, hashes := secret.BackupCodes()
	if _, ok := s.changeState(w, r, state, func(next *store.State) error {
		if next.Admin.Epoch != state.Admin.Epoch {
			return enroll.ErrState
		}
		next.Admin.Backup = hashes
		return nil
	}); !ok {
		return
	}
	s.Log("admin made new backup codes")
	s.render(w, http.StatusOK, page{View: "codes", Admin: true, Codes: shown, Next: "/admin/settings"})
}

func (s *Server) signOutEverywhere(w http.ResponseWriter, r *http.Request, state store.State) {
	if _, ok := s.changeAdmin(w, r, state, func(admin *store.Admin) { admin.Epoch++ }); !ok {
		return
	}
	s.Log("admin signed out everywhere")
	forget(w, adminCookie)
	http.Redirect(w, r, "/admin/login", http.StatusSeeOther)
}
