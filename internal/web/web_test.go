package web

import (
	"context"
	"encoding/base32"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kleavox/dnsea/internal/adguard"
	"github.com/Kleavox/dnsea/internal/enroll"
	"github.com/Kleavox/dnsea/internal/oidc"
	"github.com/Kleavox/dnsea/internal/seal"
	"github.com/Kleavox/dnsea/internal/secret"
	"github.com/Kleavox/dnsea/internal/store"
)

func init() { secret.Iterations = 1000 }

const (
	origin   = "https://dns.example"
	issuer   = "https://id.example"
	password = "correct horse battery"
)

type dns struct {
	clients    map[string][]string
	allowed    []string
	encryption adguard.Encryption
	tlsErr     error
	logged     bool
	real       *adguard.Client
}

func (d *dns) Clients(context.Context) ([]adguard.Entry, error) {
	var out []adguard.Entry
	for name, ids := range d.clients {
		out = append(out, adguard.Entry{Name: name, IDs: ids})
	}
	return out, nil
}
func (d *dns) Add(_ context.Context, name, id string) error {
	d.clients[name] = []string{id}
	return nil
}
func (d *dns) SetIDs(ctx context.Context, name string, ids []string) error {
	if d.real != nil {
		return d.real.SetIDs(ctx, name, ids)
	}
	d.clients[name] = ids
	return nil
}
func (d *dns) Delete(_ context.Context, name string) error {
	delete(d.clients, name)
	return nil
}
func (d *dns) Allowed(context.Context) ([]string, error) { return d.allowed, nil }
func (d *dns) Allow(_ context.Context, id string) error {
	d.allowed = append(d.allowed, id)
	return nil
}
func (d *dns) Disallow(_ context.Context, ids ...string) error {
	d.allowed = slices.DeleteFunc(d.allowed, func(id string) bool { return slices.Contains(ids, id) })
	return nil
}
func (d *dns) Encryption(context.Context) (adguard.Encryption, error) {
	return d.encryption, d.tlsErr
}
func (d *dns) QueryLog(context.Context) (bool, error) { return d.logged, nil }

type provider struct {
	settings    store.Provider
	discoverErr error
	person      oidc.Person
	nonce       string
	verifier    string
	features    oidc.Features
	fresh       bool
	issErr      error
	logout      oidc.Logout
	logoutErr   error
}

func (p *provider) Discover(context.Context) (oidc.Features, error) { return p.features, p.discoverErr }
func (p *provider) CheckIssuer(context.Context, string) error       { return p.issErr }
func (p *provider) Logout(context.Context, string) (oidc.Logout, error) {
	return p.logout, p.logoutErr
}
func (p *provider) AuthorizeURL(_ context.Context, state, nonce, challenge string, fresh bool) (string, error) {
	p.nonce, p.fresh = nonce, fresh
	return p.settings.Issuer + "/authorize?state=" + url.QueryEscape(state) + "&challenge=" + challenge, nil
}
func (p *provider) Exchange(_ context.Context, code, verifier, nonce string) (oidc.Person, error) {
	if code != "good" || nonce != p.nonce || oidc.Challenge(verifier) == "" {
		return oidc.Person{}, oidc.ErrDenied
	}
	p.verifier = verifier
	return p.person, nil
}

type app struct {
	t        *testing.T
	server   *Server
	handler  http.Handler
	dns      *dns
	provider *provider
	jar      map[string]string
	logs     []string
	logMu    sync.Mutex
	now      time.Time
	from     string
	dir      string
}

func newApp(t *testing.T) *app {
	t.Helper()
	key := make([]byte, 32)
	dir := t.TempDir()
	saved, err := store.Open(dir, key)
	if err != nil {
		t.Fatal(err)
	}
	cookies, _ := seal.New(seal.Derive(key, "cookie"))
	a := &app{t: t, dir: dir, dns: &dns{clients: map[string][]string{}, allowed: []string{"198.51.100.0/24"}, encryption: adguard.Encryption{ServerName: "q.example"}, logged: true}, jar: map[string]string{}, now: time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC), from: "192.0.2.10:5000"}
	a.provider = &provider{person: oidc.Person{Sub: "sub-alice", Email: "alice@example.com", Name: "Alice"}}
	now := func() time.Time { return a.now }
	service := &enroll.Service{Store: saved, DNS: a.dns, Now: now}
	saved.Tidy = service.Tidy
	a.server = &Server{
		Service: service,
		AdGuard: a.dns,
		Origin:  origin,
		Cookies: cookies,
		Version: "9.9.9",
		Log: func(format string, args ...any) {
			a.logMu.Lock()
			defer a.logMu.Unlock()
			a.logs = append(a.logs, fmt.Sprintf(format, args...))
		},
		Now: now,
		Connect: func(settings store.Provider, redirect string) OIDC {
			if redirect != origin+"/auth/callback" {
				t.Fatalf("redirect %s", redirect)
			}
			a.provider.settings = settings
			return a.provider
		},
	}
	a.handler = a.server.Handler()
	return a
}

func (a *app) do(method, path string, form url.Values) *httptest.ResponseRecorder {
	a.t.Helper()
	var request *http.Request
	if form != nil {
		request = httptest.NewRequest(method, origin+path, strings.NewReader(form.Encode()))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		request = httptest.NewRequest(method, origin+path, nil)
	}
	if method == http.MethodPost {
		request.Header.Set("Sec-Fetch-Site", "same-origin")
	}
	request.RemoteAddr = a.from
	for name, value := range a.jar {
		request.AddCookie(&http.Cookie{Name: name, Value: value})
	}
	recorder := httptest.NewRecorder()
	a.handler.ServeHTTP(recorder, request)
	for _, cookie := range recorder.Result().Cookies() {
		if cookie.MaxAge < 0 {
			delete(a.jar, cookie.Name)
		} else {
			a.jar[cookie.Name] = cookie.Value
		}
	}
	return recorder
}

func (a *app) get(path string) *httptest.ResponseRecorder { return a.do(http.MethodGet, path, nil) }

func (a *app) post(path string, values ...string) *httptest.ResponseRecorder {
	form := url.Values{}
	for i := 0; i+1 < len(values); i += 2 {
		form.Set(values[i], values[i+1])
	}
	return a.do(http.MethodPost, path, form)
}

func (a *app) state() store.State {
	state, err := a.server.Service.Store.Read()
	if err != nil {
		a.t.Fatal(err)
	}
	return state
}

func has(t *testing.T, r *httptest.ResponseRecorder, status int, parts ...string) {
	t.Helper()
	if r.Code != status {
		t.Fatalf("status %d, want %d: %s", r.Code, status, r.Body.String())
	}
	for _, part := range parts {
		if !strings.Contains(r.Body.String(), part) {
			t.Fatalf("missing %q in %s", part, r.Body.String())
		}
	}
}

var keyPattern = regexp.MustCompile(`<code class="key">([A-Z2-7 ]+)</code>`)

func (a *app) key(r *httptest.ResponseRecorder) []byte {
	a.t.Helper()
	found := keyPattern.FindStringSubmatch(r.Body.String())
	if found == nil {
		a.t.Fatalf("no key in %s", r.Body.String())
	}
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ReplaceAll(found[1], " ", ""))
	if err != nil {
		a.t.Fatal(err)
	}
	return key
}

func (a *app) code(key []byte) string { return secret.Code(key, a.now.Unix()/30) }

func (a *app) setupCode() string {
	a.t.Helper()
	a.get("/setup")
	if a.server.setupCode == "" {
		a.t.Fatal("no setup code")
	}
	return a.server.setupCode
}

var backupPattern = regexp.MustCompile(`<li><code>[a-z2-7]{5}-[a-z2-7]{5}</code></li>`)

func (a *app) setUp() (key []byte, backup []string) {
	a.t.Helper()
	r := a.post("/setup", "code", a.setupCode(), "username", "Root.Admin", "password", password, "again", password)
	has(a.t, r, http.StatusOK, "QR code", "Open in Authenticator")
	key = a.key(r)
	r = a.post("/setup/authenticator", "code", a.code(key))
	has(a.t, r, http.StatusOK, "Backup Codes")
	for _, found := range backupPattern.FindAllString(r.Body.String(), -1) {
		backup = append(backup, found[10:21])
	}
	if len(backup) != 10 {
		a.t.Fatalf("backup codes %v", backup)
	}
	a.now = a.now.Add(time.Minute)
	return key, backup
}

func (a *app) provide() {
	a.t.Helper()
	r := a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c1", "client_secret", "s1", "name", "Acme")
	if r.Code != http.StatusSeeOther {
		a.t.Fatalf("provider: %d %s", r.Code, r.Body.String())
	}
}

func (a *app) inviteLink() string {
	a.t.Helper()
	r := a.post("/admin/invites", "note", "Mum")
	has(a.t, r, http.StatusOK, origin+"/invite/")
	found := regexp.MustCompile(regexp.QuoteMeta(origin) + `/invite/([0-9a-f]{32})`).FindStringSubmatch(r.Body.String())
	return "/invite/" + found[1]
}

func (a *app) callback() *httptest.ResponseRecorder {
	a.t.Helper()
	return a.get("/auth/callback?code=good&state=" + url.QueryEscape(a.lastState()))
}

func (a *app) lastState() string {
	a.t.Helper()
	opened, ok := a.server.openCookie(a.jar[signinCookie], signinCookie)
	if !ok {
		a.t.Fatal("no sign-in cookie")
	}
	return opened.State
}

func TestWithoutAnAdminEveryPageLeadsToSetupAndTheCodeIsLogged(t *testing.T) {
	a := newApp(t)
	for _, path := range []string{"/", "/admin", "/admin/login"} {
		if r := a.get(path); r.Code != http.StatusFound || r.Header().Get("Location") != "/setup" {
			t.Fatalf("%s: %d %s", path, r.Code, r.Header().Get("Location"))
		}
	}
	code := a.setupCode()
	if len(code) != 24 || !slices.ContainsFunc(a.logs, func(line string) bool { return strings.Contains(line, "setup code") }) {
		t.Fatalf("code %q logs %v", code, a.logs)
	}
	has(t, a.get("/setup"), http.StatusOK, "Setup Code", "Username", "Password")
}

func TestSetupRefusesAWrongCodeAndWeakEntries(t *testing.T) {
	a := newApp(t)
	code := a.setupCode()
	for _, form := range [][]string{
		{"code", "000000000000000000000000", "username", "root", "password", password, "again", password},
		{"code", code, "username", "has space", "password", password, "again", password},
		{"code", code, "username", strings.Repeat("a", 33), "password", password, "again", password},
		{"code", code, "username", "root", "password", "short", "again", "short"},
		{"code", code, "username", "root", "password", password, "again", password + "x"},
	} {
		if r := a.post("/setup", form...); r.Code != http.StatusBadRequest {
			t.Fatalf("%v: %d", form, r.Code)
		}
	}
	if a.state().Admin != nil {
		t.Fatal("an admin was made")
	}
}

func TestSetupMakesTheAdminOnceAndThenCloses(t *testing.T) {
	a := newApp(t)
	a.setUp()
	admin := a.state().Admin
	if admin == nil || admin.Username != "root.admin" || len(admin.Backup) != 10 || admin.Epoch == 0 || a.server.setupCode != "" {
		t.Fatalf("admin %#v", admin)
	}
	if r := a.get("/admin"); r.Code != http.StatusOK {
		t.Fatalf("not signed in after setup: %d", r.Code)
	}
	for _, r := range []*httptest.ResponseRecorder{a.get("/setup"), a.post("/setup", "code", "x"), a.post("/setup/authenticator", "code", "1")} {
		if r.Code != http.StatusNotFound {
			t.Fatalf("setup still open: %d", r.Code)
		}
	}
}

func TestSetupRefusesAWrongAuthenticatorCode(t *testing.T) {
	a := newApp(t)
	r := a.post("/setup", "code", a.setupCode(), "username", "root", "password", password, "again", password)
	key := a.key(r)
	r = a.post("/setup/authenticator", "code", "000000")
	has(t, r, http.StatusBadRequest, "That did not match.")
	if a.state().Admin != nil {
		t.Fatal("made with a wrong code")
	}
	if !strings.Contains(r.Body.String(), secret.Base32(key)[:4]) {
		t.Fatal("the same key is not shown again")
	}
}

func signOut(a *app) {
	a.post("/admin/logout")
	if _, found := a.jar[adminCookie]; found {
		a.t.Fatal("still signed in")
	}
}

func TestCookiesAreNamedDnsea(t *testing.T) {
	a := newApp(t)
	a.setUp()
	if _, found := a.jar["__Host-dnsea-admin"]; !found {
		t.Fatalf("no admin cookie in %v", a.jar)
	}
	for name := range a.jar {
		if !strings.HasPrefix(name, "__Host-dnsea-") {
			t.Fatalf("cookie %s", name)
		}
	}
	a.jar = map[string]string{}
	has(t, a.get("/"), http.StatusOK, "<title>dnsea</title>")
}

func TestTheSetupAuthenticatorIsNamedDnsea(t *testing.T) {
	a := newApp(t)
	r := a.post("/setup", "code", a.setupCode(), "username", "Root.Admin", "password", password, "again", password)
	has(t, r, http.StatusOK, "otpauth://totp/dnsea:root.admin?issuer=dnsea")
}

func TestSignInNeedsThePasswordAndACode(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	signOut(a)
	if r := a.get("/admin"); r.Code != http.StatusFound || r.Header().Get("Location") != "/admin/login" {
		t.Fatalf("admin without session: %d", r.Code)
	}
	wrongUser := a.post("/admin/login", "username", "someone", "password", password)
	wrongPass := a.post("/admin/login", "username", "root.admin", "password", "nope nope nope")
	has(t, wrongUser, http.StatusUnauthorized, "That did not match.")
	has(t, wrongPass, http.StatusUnauthorized, "That did not match.")
	if a.post("/admin/login/code", "code", a.code(key)).Code != http.StatusUnauthorized {
		t.Fatal("a code was taken without the password step")
	}
	has(t, a.post("/admin/login", "username", "ROOT.ADMIN", "password", password), http.StatusOK, "Authenticator Code")
	has(t, a.post("/admin/login/code", "code", "000000"), http.StatusUnauthorized, "That did not match.")
	if r := a.post("/admin/login/code", "code", a.code(key)); r.Code != http.StatusSeeOther {
		t.Fatalf("code: %d %s", r.Code, r.Body.String())
	}
	has(t, a.get("/admin"), http.StatusOK, "People", "Invites")
	signOut(a)
	a.post("/admin/login", "username", "root.admin", "password", password)
	if r := a.post("/admin/login/code", "code", a.code(key)); r.Code != http.StatusUnauthorized {
		t.Fatal("the same code worked twice")
	}
}

func TestABackupCodeSignsInOnce(t *testing.T) {
	a := newApp(t)
	_, backup := a.setUp()
	signOut(a)
	a.post("/admin/login", "username", "root.admin", "password", password)
	if r := a.post("/admin/login/code", "code", strings.ToUpper(backup[2])); r.Code != http.StatusSeeOther {
		t.Fatalf("backup: %d", r.Code)
	}
	if len(a.state().Admin.Backup) != 9 {
		t.Fatal("the used code was kept")
	}
	signOut(a)
	a.post("/admin/login", "username", "root.admin", "password", password)
	if r := a.post("/admin/login/code", "code", backup[2]); r.Code != http.StatusUnauthorized {
		t.Fatal("a backup code worked twice")
	}
}

func TestTenFailuresLockTheAddressOut(t *testing.T) {
	a := newApp(t)
	a.setUp()
	signOut(a)
	for range 10 {
		a.post("/admin/login", "username", "root.admin", "password", "wrong wrong wrong")
	}
	has(t, a.post("/admin/login", "username", "root.admin", "password", password), http.StatusTooManyRequests, "Too many tries.")
	a.from = "192.0.2.11:5000"
	has(t, a.post("/admin/login", "username", "root.admin", "password", password), http.StatusOK, "Authenticator Code")
	a.from = "192.0.2.10:5000"
	a.now = a.now.Add(16 * time.Minute)
	has(t, a.post("/admin/login", "username", "root.admin", "password", password), http.StatusOK)
}

func TestTheLimitReadsTheForwardedAddressOnlyFromATrustedProxy(t *testing.T) {
	a := newApp(t)
	a.server.Trusted = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "127.0.0.1:4000"
	request.Header.Set("X-Forwarded-For", "203.0.113.9, 198.51.100.7, 127.0.0.1")
	if got := a.server.address(request); got != "198.51.100.7" {
		t.Fatalf("got %s", got)
	}
	request.RemoteAddr = "198.51.100.200:4000"
	if got := a.server.address(request); got != "198.51.100.200" {
		t.Fatalf("an untrusted peer's header was believed: %s", got)
	}
}

func TestANewPasswordEndsOtherSessionsButKeepsThisOne(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	old := a.jar[adminCookie]
	r := a.post("/admin/settings/password", "current", password, "code", a.code(key), "password", "a whole new password", "again", "a whole new password")
	if r.Code != http.StatusSeeOther {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
	if a.get("/admin").Code != http.StatusOK {
		t.Fatal("this browser was signed out")
	}
	a.jar[adminCookie] = old
	if a.get("/admin").Code != http.StatusFound {
		t.Fatal("an old session still works")
	}
}

func TestSecretChangesAskForTheCurrentPassword(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	for _, path := range []string{"/admin/settings/password", "/admin/settings/authenticator", "/admin/settings/backup"} {
		has(t, a.post(path, "current", "not it at all", "code", a.code(key), "password", "a whole new password", "again", "a whole new password"), http.StatusUnauthorized, "That did not match.")
	}
	r := a.post("/admin/settings/backup", "current", password, "code", a.code(key))
	has(t, r, http.StatusOK, "Backup Codes")
	if len(backupPattern.FindAllString(r.Body.String(), -1)) != 10 {
		t.Fatal("no new codes")
	}
}

func TestWrongCodesForANewAuthenticatorAreCounted(t *testing.T) {
	a := newApp(t)
	old, _ := a.setUp()
	key := a.key(a.post("/admin/settings/authenticator", "current", password, "code", a.code(old)))
	for range 10 {
		has(t, a.post("/admin/settings/authenticator/confirm", "code", "abcdef"), http.StatusBadRequest, "That did not match.")
	}
	if a.failures() != 10 {
		t.Fatalf("%d failures counted", a.failures())
	}
	blocked := a.post("/admin/settings/authenticator/confirm", "code", a.code(key))
	has(t, blocked, http.StatusTooManyRequests, "Too many tries. Wait 15 minutes.")
	if blocked.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("the 429 answer has no security headers")
	}
	if string(a.state().Admin.TOTP) != string(old) {
		t.Fatal("the authenticator changed while the address was locked out")
	}
	a.from = "192.0.2.11:5000"
	if r := a.post("/admin/settings/authenticator/confirm", "code", a.code(key)); r.Code != http.StatusSeeOther {
		t.Fatalf("another address was held out: %d %s", r.Code, r.Body.String())
	}
	if a.failures() != 10 {
		t.Fatalf("a right code from another address changed this one's count to %d", a.failures())
	}
}

func TestANewAuthenticatorReplacesTheOldOne(t *testing.T) {
	a := newApp(t)
	old, _ := a.setUp()
	r := a.post("/admin/settings/authenticator", "current", password, "code", a.code(old))
	key := a.key(r)
	has(t, a.post("/admin/settings/authenticator/confirm", "code", a.code(old)), http.StatusBadRequest)
	if r := a.post("/admin/settings/authenticator/confirm", "code", a.code(key)); r.Code != http.StatusSeeOther {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
	if string(a.state().Admin.TOTP) != string(key) {
		t.Fatal("the key was not saved")
	}
}

func TestSignOutEverywhereEndsTheSession(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.post("/admin/settings/signout")
	if a.get("/admin").Code != http.StatusFound {
		t.Fatal("still signed in")
	}
}

func TestAdminRoutesRefuseWithoutASession(t *testing.T) {
	a := newApp(t)
	a.setUp()
	signOut(a)
	for _, path := range []string{"/admin/invites", "/admin/people/x/revoke", "/admin/settings/provider", "/admin/settings/signout"} {
		if r := a.post(path); r.Code != http.StatusFound {
			t.Fatalf("%s: %d", path, r.Code)
		}
	}
	if a.get("/admin/settings").Code != http.StatusFound {
		t.Fatal("settings without session")
	}
	if len(a.state().Invites) != 0 {
		t.Fatal("an invite was made")
	}
}

func TestAChangeFromAnotherSiteIsRefused(t *testing.T) {
	a := newApp(t)
	a.setUp()
	request := httptest.NewRequest(http.MethodPost, origin+"/admin/invites", strings.NewReader("note=x"))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Sec-Fetch-Site", "cross-site")
	request.AddCookie(&http.Cookie{Name: adminCookie, Value: a.jar[adminCookie]})
	recorder := httptest.NewRecorder()
	a.handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusForbidden || len(a.state().Invites) != 0 {
		t.Fatalf("%d", recorder.Code)
	}
}

func TestTheInviteFormTakesALockAndADuration(t *testing.T) {
	a := newApp(t)
	a.setUp()
	has(t, a.post("/admin/invites", "note", "plain"), http.StatusOK, origin+"/invite/")
	has(t, a.post("/admin/invites", "email", " Iris@Gmail.com ", "lasts", "72h"), http.StatusOK, origin+"/invite/")
	invites := a.state().Invites
	if len(invites) != 2 || !invites[0].Expires.Equal(a.now.Add(24*time.Hour)) || invites[0].Email != "" {
		t.Fatalf("invites %#v", invites)
	}
	if invites[1].Email != "iris@gmail.com" || !invites[1].Expires.Equal(a.now.Add(72*time.Hour)) {
		t.Fatalf("invites %#v", invites)
	}
	for _, lasts := range []string{"30m", "bogus", "168h", "-24h"} {
		has(t, a.post("/admin/invites", "lasts", lasts), http.StatusBadRequest, "Choose how long the invite lasts.")
	}
	has(t, a.post("/admin/invites", "email", "iris@gmail"), http.StatusBadRequest, "That is not an email address.")
	if len(a.state().Invites) != 2 {
		t.Fatal("a refused invite was stored")
	}
}

func TestTheProviderIsSavedOnlyWhenItAnswers(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provider.discoverErr = errors.New("no answer")
	has(t, a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c1", "client_secret", "s1", "name", "Acme"), http.StatusBadGateway, "did not answer")
	has(t, a.post("/admin/settings/provider", "issuer", "http://id.example", "client_id", "c1", "client_secret", "s1"), http.StatusBadRequest)
	if a.state().Provider != nil {
		t.Fatal("saved")
	}
	a.provider.discoverErr = nil
	a.provide()
	a.post("/admin/settings/provider", "issuer", issuer+"/", "client_id", "c1", "client_secret", "", "name", "Acme ID")
	if got := *a.state().Provider; got != (store.Provider{Issuer: issuer, ClientID: "c1", ClientSecret: "s1", Name: "Acme ID"}) {
		t.Fatalf("got %#v", got)
	}
	r := a.get("/admin/settings")
	has(t, r, http.StatusOK, origin+"/auth/callback", "https://q.example/dns-query/", "9.9.9")
	if strings.Contains(r.Body.String(), "s1") {
		t.Fatal("the secret is shown")
	}
}

func join(t *testing.T, a *app) {
	t.Helper()
	a.provide()
	link := a.inviteLink()
	has(t, a.get(link), http.StatusOK, "You're Invited", "Sign In with Acme")
	r := a.post(link)
	if r.Code != http.StatusFound || !strings.HasPrefix(r.Header().Get("Location"), issuer+"/authorize") {
		t.Fatalf("%d %s", r.Code, r.Header().Get("Location"))
	}
	a.provider.person.AuthTime = a.now
	if r := a.callback(); r.Code != http.StatusSeeOther {
		t.Fatalf("callback %d %s", r.Code, r.Body.String())
	}
}

func TestAnInviteJoinsAndShowsTheAddress(t *testing.T) {
	a := newApp(t)
	a.setUp()
	join(t, a)
	state := a.state()
	if len(state.People) != 1 || state.People[0].Note != "Mum" || state.People[0].Issuer != issuer || len(state.Invites) != 0 {
		t.Fatalf("state %#v", state)
	}
	id := state.People[0].ClientIDs[0]
	has(t, a.get("/"), http.StatusOK, "Your DNS Address", "https://q.example/dns-query/"+id, "can see the names")
	if a.get("/").Header().Get("Cache-Control") != "no-store" {
		t.Fatal("cacheable")
	}
	for _, line := range a.logs {
		if strings.Contains(line, id) {
			t.Fatalf("a ClientID in the log: %s", line)
		}
	}
	has(t, a.get("/admin"), http.StatusOK, `<span class="name">Alice</span>`, "<span>alice@example.com</span><span>Mum</span>")
}

func TestALookalikeAddressFromTheProviderDoesNotJoinALockedInvite(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provide()
	r := a.post("/admin/invites", "email", "iris@gmail.com")
	found := regexp.MustCompile(regexp.QuoteMeta(origin) + `/invite/([0-9a-f]{32})`).FindStringSubmatch(r.Body.String())
	if found == nil {
		t.Fatalf("no invite link in %s", r.Body.String())
	}
	link := "/invite/" + found[1]
	for _, lookalike := range []string{"İris@gmail.com", "Kris@gmail.com"} {
		a.provider.person = oidc.Person{Sub: "sub-fake", Email: lookalike, Name: "Fake", AuthTime: a.now}
		a.post(link)
		a.callback()
		state := a.state()
		if len(state.People) != 0 || len(state.Invites) != 1 || len(a.dns.clients) != 0 || a.jar[sessionCookie] != "" || !a.server.Service.ValidInvite(found[1]) {
			t.Fatalf("%q joined: %#v %v", lookalike, state, a.dns.clients)
		}
	}
	a.provider.person = oidc.Person{Sub: "sub-iris", Email: "Iris@Gmail.COM", Name: "Iris", AuthTime: a.now}
	a.post(link)
	if r := a.callback(); r.Code != http.StatusSeeOther {
		t.Fatalf("callback %d %s", r.Code, r.Body.String())
	}
	state := a.state()
	if len(state.People) != 1 || state.People[0].Email != "iris@gmail.com" || len(state.Invites) != 0 {
		t.Fatalf("state %#v", state)
	}
}

func TestAStrangerIsToldTheyAreNotInvitedAndNotRecorded(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provide()
	has(t, a.get("/"), http.StatusOK, "Sign In with Acme", "Admin Sign-In")
	a.post("/auth/signin")
	has(t, a.callback(), http.StatusForbidden, "been invited. Ask the admin for an invite link.")
	if len(a.state().People) != 0 {
		t.Fatal("recorded")
	}
}

func TestAUsedInviteSaysSo(t *testing.T) {
	a := newApp(t)
	a.setUp()
	join(t, a)
	has(t, a.get("/invite/"+strings.Repeat("a", 32)), http.StatusNotFound, "expired or was already used")
	if a.post("/invite/"+strings.Repeat("a", 32)).Code != http.StatusNotFound {
		t.Fatal("a dead invite started a sign-in")
	}
}

func TestACallbackWithAForeignStateIsRefused(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provide()
	a.post("/auth/signin")
	has(t, a.get("/auth/callback?code=good&state=forged"), http.StatusBadRequest, "expired")
	has(t, a.get("/auth/callback?error=access_denied"), http.StatusUnauthorized, "cancelled")
}

func (a *app) invite(values ...string) string {
	a.t.Helper()
	r := a.post("/admin/invites", values...)
	found := regexp.MustCompile(regexp.QuoteMeta(origin) + `/invite/([0-9a-f]{32})`).FindStringSubmatch(r.Body.String())
	if found == nil {
		a.t.Fatalf("no invite link in %s", r.Body.String())
	}
	return found[1]
}

const stale = "This provider did not confirm a fresh sign-in, so the invite was not used."

func TestInviteSignInIsFreshAndChecked(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provide()
	code := a.invite("note", "Mum")
	a.post("/invite/" + code)
	if !a.provider.fresh {
		t.Fatal("an invite sign-in did not ask for a fresh sign-in")
	}
	has(t, a.callback(), http.StatusUnauthorized, stale)
	if len(a.state().People) != 0 || !a.server.Service.ValidInvite(code) || a.jar[sessionCookie] != "" {
		t.Fatal("a stale sign-in used the invite")
	}
	a.post("/invite/" + code)
	a.provider.person.AuthTime = a.now
	if r := a.callback(); r.Code != http.StatusSeeOther {
		t.Fatalf("callback %d %s", r.Code, r.Body.String())
	}
	if len(a.state().People) != 1 {
		t.Fatal("nobody joined")
	}
}

func TestFreshnessAllowsAMinuteOfSkew(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provide()
	code := a.invite("note", "Mum")
	a.post("/invite/" + code)
	a.provider.person.AuthTime = a.now.Add(-61 * time.Second)
	a.now = a.now.Add(30 * time.Second)
	has(t, a.callback(), http.StatusUnauthorized, stale)
	if len(a.state().People) != 0 || !a.server.Service.ValidInvite(code) {
		t.Fatal("61 seconds of skew joined")
	}
	a.post("/invite/" + code)
	a.provider.person.AuthTime = a.now.Add(-60 * time.Second)
	a.now = a.now.Add(30 * time.Second)
	if r := a.callback(); r.Code != http.StatusSeeOther {
		t.Fatalf("callback %d %s", r.Code, r.Body.String())
	}
}

func TestPersonSignInIsNotForcedFresh(t *testing.T) {
	a := newApp(t)
	a.setUp()
	join(t, a)
	a.post("/auth/signout")
	a.provider.person.AuthTime = time.Time{}
	a.provider.person.SID = "sid-1"
	a.post("/auth/signin")
	if a.provider.fresh {
		t.Fatal("a person sign-in asked for a fresh sign-in")
	}
	if r := a.callback(); r.Code != http.StatusSeeOther {
		t.Fatalf("callback %d %s", r.Code, r.Body.String())
	}
	session, ok := a.server.openCookie(a.jar[sessionCookie], sessionCookie)
	person := a.state().People[0]
	if !ok || session.Person != person.ID || session.Issuer != issuer || session.Sub != "sub-alice" || session.SID != "sid-1" || session.Made != a.now.Unix() {
		t.Fatalf("session %#v", session)
	}
}

func TestAFlowFromTheOldProviderExpires(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provide()
	code := a.invite("note", "Mum")
	a.post("/invite/" + code)
	flow := a.jar[signinCookie]
	a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c2", "client_secret", "s2", "name", "Acme")
	a.jar[signinCookie] = flow
	a.provider.person.AuthTime = a.now
	has(t, a.callback(), http.StatusBadRequest, "This Sign-In Has Expired")
	if len(a.state().People) != 0 || !a.server.Service.ValidInvite(code) || a.provider.verifier != "" {
		t.Fatal("a flow from the old provider was finished")
	}
}

func TestAMissingIssParameterIsRefusedWhenAdvertised(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provide()
	code := a.invite("note", "Mum")
	a.post("/invite/" + code)
	a.provider.person.AuthTime = a.now
	a.provider.issErr = oidc.ErrIssuer
	has(t, a.callback(), http.StatusBadRequest, "This Sign-In Has Expired")
	if len(a.state().People) != 0 || !a.server.Service.ValidInvite(code) || a.provider.verifier != "" {
		t.Fatal("the code was exchanged")
	}
}

func TestAFlowCookieIsForgottenOnEveryOutcome(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provide()
	code := a.invite("note", "Mum")
	gone := func(r *httptest.ResponseRecorder) {
		t.Helper()
		if _, found := a.jar[signinCookie]; found {
			t.Fatalf("the flow cookie outlived its callback (%d)", r.Code)
		}
	}
	a.post("/invite/" + code)
	gone(a.get("/auth/callback?error=access_denied"))
	a.post("/invite/" + code)
	gone(a.get("/auth/callback?code=good&state=forged"))
	a.post("/invite/" + code)
	a.provider.issErr = oidc.ErrIssuer
	gone(a.callback())
	a.provider.issErr = nil
	a.post("/invite/" + code)
	gone(a.callback())
	a.post("/invite/" + code)
	a.provider.person.AuthTime = a.now
	gone(a.callback())
	if len(a.state().People) != 1 {
		t.Fatal("nobody joined")
	}
}

func TestALockedInviteRefusesAnotherAccount(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provide()
	code := a.invite("email", "iris@gmail.com")
	a.post("/invite/" + code)
	a.provider.person.AuthTime = a.now
	r := a.callback()
	has(t, r, http.StatusForbidden, "This invite is for another account. Sign in with the account it was sent to, or ask the admin for a new one.")
	if strings.Contains(r.Body.String(), "iris@gmail.com") {
		t.Fatal("the error page shows the locked address")
	}
	for _, line := range a.logs {
		if strings.Contains(line, "@") {
			t.Fatalf("an address in the log: %s", line)
		}
	}
	if len(a.state().People) != 0 || !a.server.Service.ValidInvite(code) {
		t.Fatal("the invite was used")
	}
	a.provider.person = oidc.Person{Sub: "sub-iris", Email: "iris@gmail.com", Name: "Iris", AuthTime: a.now}
	a.post("/invite/" + code)
	if r := a.callback(); r.Code != http.StatusSeeOther {
		t.Fatalf("callback %d %s", r.Code, r.Body.String())
	}
	if people := a.state().People; len(people) != 1 || people[0].Email != "iris@gmail.com" {
		t.Fatalf("people %#v", people)
	}
}

func TestARenewOfAMissingClientLogsNoAddress(t *testing.T) {
	a := newApp(t)
	a.setUp()
	join(t, a)
	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"clients":[]}`))
	}))
	defer empty.Close()
	a.dns.real = adguard.New(empty.URL, "u", "p", nil)
	a.logs = nil
	person := a.state().People[0]
	if r := a.post("/admin/people/" + person.ID + "/renew"); r.Code != http.StatusBadGateway {
		t.Fatalf("renew %d", r.Code)
	}
	if len(a.logs) == 0 {
		t.Fatal("the failure was not logged")
	}
	for _, line := range a.logs {
		if strings.Contains(line, "@") {
			t.Fatalf("an address in the log: %s", line)
		}
	}
}

func TestTheInvitePageNeverShowsTheAddress(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provide()
	code := a.invite("email", "iris@gmail.com")
	r := a.get("/invite/" + code)
	has(t, r, http.StatusOK, "You're Invited")
	if strings.Contains(r.Body.String(), "iris@gmail.com") {
		t.Fatal("the invite page shows the locked address")
	}
}

func TestTheInviteListShowsLockAndTimeLeft(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.invite("note", "Mum", "email", "iris@gmail.com", "lasts", "72h")
	a.invite("note", "", "email", "", "lasts", "1h")
	has(t, a.get("/admin"), http.StatusOK, "Mum", "For iris@gmail.com", "Expires in 3 days", "Invite", "Expires in 1 hour")
	a.now = a.now.Add(30 * time.Minute)
	has(t, a.get("/admin"), http.StatusOK, "Expires in 30 minutes")
}

func TestTheInviteFormOffersThreeDurations(t *testing.T) {
	a := newApp(t)
	a.setUp()
	has(t, a.get("/admin"), http.StatusOK,
		`<fieldset class="segments">`,
		`<legend>Lasts</legend>`,
		`<label><input type="radio" name="lasts" value="1h"><span>1 Hour</span></label>`,
		`<label><input type="radio" name="lasts" value="24h" checked><span>24 Hours</span></label>`,
		`<label><input type="radio" name="lasts" value="72h"><span>3 Days</span></label>`,
		`<label for="email">Email</label>`,
		`<input id="email" name="email" type="email"`,
	)
}

func TestLeftCountsWholeUnits(t *testing.T) {
	for d, want := range map[time.Duration]string{
		72 * time.Hour:                  "Expires in 3 days",
		49 * time.Hour:                  "Expires in 2 days",
		48 * time.Hour:                  "Expires in 2 days",
		47*time.Hour + 59*time.Minute:   "Expires in 47 hours",
		24 * time.Hour:                  "Expires in 24 hours",
		23*time.Hour + 59*time.Minute:   "Expires in 23 hours",
		time.Hour:                       "Expires in 1 hour",
		59*time.Minute + 59*time.Second: "Expires in 59 minutes",
		30 * time.Minute:                "Expires in 30 minutes",
		40 * time.Minute:                "Expires in 40 minutes",
		time.Minute:                     "Expires in 1 minute",
		10 * time.Second:                "Expires in 1 minute",
	} {
		if got := left(d); got != want {
			t.Errorf("left(%s) = %q, want %q", d, got, want)
		}
	}
}

func TestFreshEnough(t *testing.T) {
	start := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		at   time.Time
		want bool
	}{{time.Time{}, false}, {start.Add(-61 * time.Second), false}, {start.Add(-60 * time.Second), true}, {start, true}, {start.Add(time.Hour), true}} {
		if got := freshEnough(oidc.Person{AuthTime: c.at}, start.Unix()); got != c.want {
			t.Errorf("freshEnough(%v) = %v", c.at, got)
		}
	}
}

func TestARevokedPersonSeesNoAccess(t *testing.T) {
	a := newApp(t)
	a.setUp()
	join(t, a)
	person := a.state().People[0]
	if r := a.post("/admin/people/" + person.ID + "/revoke"); r.Code != http.StatusSeeOther {
		t.Fatalf("revoke %d", r.Code)
	}
	has(t, a.get("/"), http.StatusOK, "No Access")
	if strings.Contains(a.get("/").Body.String(), person.ClientIDs[0]) {
		t.Fatal("the old address is shown")
	}
	if r := a.post("/admin/people/" + person.ID + "/remove"); r.Code != http.StatusSeeOther || len(a.state().People) != 0 {
		t.Fatalf("remove %d", r.Code)
	}
}

func TestNoServerNameShowsWhyAndTheClientID(t *testing.T) {
	a := newApp(t)
	a.setUp()
	join(t, a)
	a.dns.encryption = adguard.Encryption{}
	id := a.state().People[0].ClientIDs[0]
	has(t, a.get("/"), http.StatusOK, "no server name", id)
	a.dns.tlsErr = errors.New("down")
	has(t, a.get("/"), http.StatusOK, "AdGuard is not answering", id)
}

func TestStatusShowsTheServerName(t *testing.T) {
	a := newApp(t)
	a.setUp()
	has(t, a.get("/admin/settings"), http.StatusOK, "Server Name <code>q.example</code>", "Addresses look like")
	a.dns.encryption = adguard.Encryption{}
	r := a.get("/admin/settings")
	has(t, r, http.StatusOK, "AdGuard: AdGuard has no server name set.")
	if strings.Contains(r.Body.String(), "Server Name") {
		t.Fatal("a server name is shown without one")
	}
}

func TestResettingTheAdminReopensSetupWithAFreshCode(t *testing.T) {
	a := newApp(t)
	a.setUp()
	if err := a.server.Service.Store.Update(func(state *store.State) error {
		state.Admin = nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if a.get("/admin").Code != http.StatusFound {
		t.Fatal("the old session still works")
	}
	if code := a.setupCode(); code == "" {
		t.Fatal("no new code")
	}
}

func TestAnOldSessionDoesNotOpenTheNextAdminsAccount(t *testing.T) {
	a := newApp(t)
	a.setUp()
	stolen := a.jar[adminCookie]
	a.server.Service.Store.Update(func(state *store.State) error {
		state.Admin = nil
		return nil
	})
	a.jar = map[string]string{}
	a.setUp()
	a.jar = map[string]string{adminCookie: stolen}
	if r := a.get("/admin"); r.Code != http.StatusFound {
		t.Fatalf("the old session opened the new account: %d", r.Code)
	}
}

var (
	scriptTag = regexp.MustCompile(`<script[^>]*>`)
	colorLine = regexp.MustCompile(`--([a-z-]+):\s*#([0-9a-f]{6});`)
)

func TestTheLayoutLinksTheFaviconAndNoInlineStyle(t *testing.T) {
	a := newApp(t)
	var pages []*httptest.ResponseRecorder
	pages = append(pages, a.get("/setup"))
	r := a.post("/setup", "code", a.setupCode(), "username", "Root.Admin", "password", password, "again", password)
	pages = append(pages, r)
	key := a.key(r)
	r = a.post("/setup/authenticator", "code", a.code(key))
	pages = append(pages, r)
	a.now = a.now.Add(time.Minute)
	a.provide()
	link := a.inviteLink()
	pages = append(pages, a.get("/admin"), a.get("/admin/settings"), a.get(link))
	a.post(link)
	a.callback()
	pages = append(pages, a.get("/"))
	delete(a.jar, sessionCookie)
	home := a.get("/")
	pages = append(pages, home)
	signOut(a)
	pages = append(pages, a.get("/admin/login"), a.post("/admin/login", "username", "root.admin", "password", password), a.get("/invite/"+strings.Repeat("a", 32)))
	has(t, home, http.StatusOK, `href="/static/favicon.svg"`)
	for i, page := range pages {
		body := page.Body.String()
		if len(body) == 0 || strings.Contains(body, "style=") || strings.Contains(body, "<style") {
			t.Fatalf("page %d has inline style or no body: %s", i, body)
		}
		for _, tag := range scriptTag.FindAllString(body, -1) {
			if !strings.Contains(tag, "src=") {
				t.Fatalf("page %d has an inline script: %s", i, tag)
			}
		}
	}
}

func TestTheFaviconIsServed(t *testing.T) {
	a := newApp(t)
	r := a.get("/static/favicon.svg")
	has(t, r, http.StatusOK, "<svg")
	if kind := r.Header().Get("Content-Type"); !strings.HasPrefix(kind, "image/svg+xml") {
		t.Fatalf("content type %q", kind)
	}
	if r.Body.Len() > 1024 {
		t.Fatalf("favicon is %d bytes", r.Body.Len())
	}
}

func TestTheCopyButtonRestoresItsOwnLabel(t *testing.T) {
	script, err := static.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(script), `"Copy"`) {
		t.Fatal("the copy handler writes a fixed label back")
	}
}

func TestTheScriptRewritesDatesAndLeavesTheTimeLeft(t *testing.T) {
	script, err := static.ReadFile("static/app.js")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`querySelectorAll\("time\[([a-z-]+)\]"\)`).FindStringSubmatch(string(script))
	if found == nil {
		t.Fatal("app.js has no time selector")
	}
	rewritten := regexp.MustCompile(`\s` + found[1] + `[\s=>]`)
	times := regexp.MustCompile(`<time[^>]*>([^<]*)</time>`)
	a := newApp(t)
	key, _ := a.setUp()
	join(t, a)
	a.invite("note", "", "email", "", "lasts", "24h")
	check := func(path string, wantLeft bool) {
		t.Helper()
		var left, dates int
		for _, tag := range times.FindAllStringSubmatch(a.get(path).Body.String(), -1) {
			switch {
			case strings.HasPrefix(tag[1], "Expires"):
				left++
				if rewritten.MatchString(tag[0]) {
					t.Fatalf("app.js rewrites the time left: %s", tag[0])
				}
			case !rewritten.MatchString(tag[0]):
				t.Fatalf("app.js does not rewrite a date: %s", tag[0])
			default:
				dates++
			}
		}
		if dates == 0 || wantLeft && left == 0 {
			t.Fatalf("%s has %d dates and %d times left", path, dates, left)
		}
	}
	check("/admin", true)
	a.connect(key)
	check("/admin/settings", false)
}

func luminance(hex string) float64 {
	value, err := strconv.ParseUint(hex, 16, 32)
	if err != nil {
		panic(err)
	}
	var total float64
	for i, weight := range []float64{0.2126, 0.7152, 0.0722} {
		channel := float64(value>>(16-8*uint(i))&0xff) / 255
		if channel <= 0.03928 {
			channel /= 12.92
		} else {
			channel = math.Pow((channel+0.055)/1.055, 2.4)
		}
		total += weight * channel
	}
	return total
}

func ratio(a, b string) float64 {
	high, low := luminance(a), luminance(b)
	if low > high {
		high, low = low, high
	}
	return (high + 0.05) / (low + 0.05)
}

func tokens(text string, into map[string]string) {
	for _, found := range colorLine.FindAllStringSubmatch(text, -1) {
		into[found[1]] = found[2]
	}
}

func TestEveryColorPairMeetsContrastInBothModes(t *testing.T) {
	css, err := static.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	light, dark, found := strings.Cut(string(css), "@media (prefers-color-scheme: dark)")
	if !found {
		t.Fatal("no dark mode")
	}
	modes := map[string]map[string]string{"light": {}, "dark": {}}
	tokens(light, modes["light"])
	tokens(dark, modes["dark"])
	for name, value := range modes["light"] {
		if _, own := modes["dark"][name]; !own {
			modes["dark"][name] = value
		}
	}
	pairs := []struct {
		front, back string
		least       float64
	}{
		{"text", "bg", 4.5}, {"text", "card", 4.5}, {"text", "wash", 4.5}, {"text", "field", 4.5},
		{"muted", "bg", 4.5}, {"muted", "card", 4.5}, {"muted", "wash", 4.5}, {"muted", "field", 4.5},
		{"link", "bg", 4.5}, {"link", "card", 4.5}, {"link", "wash", 4.5},
		{"accent-text", "accent", 4.5}, {"accent-text", "accent-hover", 4.5},
		{"danger", "card", 4.5}, {"danger", "problem", 4.5},
		{"danger-text", "danger", 4.5}, {"danger-text", "danger-hover", 4.5},
		{"ok", "card", 4.5},
		{"control", "card", 3}, {"control", "bg", 3}, {"control", "field", 3}, {"control", "wash", 3},
		{"accent", "card", 3}, {"accent", "bg", 3}, {"accent", "wash", 3},
		{"text", "tide-far", 4.5}, {"muted", "tide-far", 4.5}, {"link", "tide-far", 4.5},
		{"text", "tide-near", 4.5}, {"muted", "tide-near", 4.5}, {"link", "tide-near", 4.5},
	}
	for mode, colors := range modes {
		for _, pair := range pairs {
			front, okFront := colors[pair.front]
			back, okBack := colors[pair.back]
			if !okFront || !okBack {
				t.Fatalf("%s: no color for %s or %s", mode, pair.front, pair.back)
			}
			if got := ratio(front, back); got < pair.least {
				t.Errorf("%s: %s %s on %s %s is %.2f, needs %.1f", mode, pair.front, front, pair.back, back, got, pair.least)
			}
		}
	}
}

func TestStaticFilesAndHealth(t *testing.T) {
	a := newApp(t)
	has(t, a.get("/healthz"), http.StatusOK, "ok")
	has(t, a.get("/static/app.css"), http.StatusOK)
	if policy := a.get("/healthz").Header().Get("Content-Security-Policy"); !strings.Contains(policy, "script-src 'self'") {
		t.Fatalf("policy %q", policy)
	}
}

func TestSecurityHeadersAreOnEveryAnswer(t *testing.T) {
	a := newApp(t)
	crossSite := httptest.NewRequest(http.MethodPost, origin+"/admin/invites", nil)
	crossSite.Header.Set("Sec-Fetch-Site", "cross-site")
	crossSite.RemoteAddr = a.from
	crossed := httptest.NewRecorder()
	a.handler.ServeHTTP(crossed, crossSite)
	answers := map[string]*httptest.ResponseRecorder{
		"home":        a.get("/"),
		"static":      a.get("/static/app.css"),
		"backchannel": a.backchannel("/auth/backchannel", "tok-secret"),
		"missing":     a.get("/nowhere"),
		"method":      a.get("/auth/backchannel"),
		"cross-site":  crossed,
	}
	want := map[string]string{
		"Strict-Transport-Security":  "max-age=31536000",
		"Cross-Origin-Opener-Policy": "same-origin",
		"Permissions-Policy":         "camera=(), microphone=(), geolocation=(), payment=()",
		"Content-Security-Policy":    policy,
		"X-Content-Type-Options":     "nosniff",
		"Referrer-Policy":            "no-referrer",
		"X-Frame-Options":            "DENY",
	}
	for name, r := range answers {
		for header, value := range want {
			if got := r.Header().Get(header); got != value {
				t.Errorf("%s: %s is %q, want %q", name, header, got, value)
			}
		}
	}
	if answers["missing"].Code != http.StatusNotFound || answers["method"].Code != http.StatusMethodNotAllowed || answers["cross-site"].Code != http.StatusForbidden {
		t.Fatalf("statuses %d %d %d", answers["missing"].Code, answers["method"].Code, answers["cross-site"].Code)
	}
	if answers["backchannel"].Header().Get("Cache-Control") != "no-store" {
		t.Fatal("the back-channel answer is cacheable")
	}
}

func (a *app) flow() sealed {
	a.t.Helper()
	opened, ok := a.server.openCookie(a.jar[signinCookie], signinCookie)
	if !ok {
		a.t.Fatal("no sign-in cookie")
	}
	return opened
}

func (a *app) session() sealed {
	a.t.Helper()
	opened, ok := a.server.openCookie(a.jar[adminCookie], adminCookie)
	if !ok {
		a.t.Fatal("no admin session")
	}
	return opened
}

func (a *app) failures() int {
	a.server.mu.Lock()
	defer a.server.mu.Unlock()
	return len(a.server.failures["192.0.2.10"])
}

func (a *app) connect(key []byte) {
	a.t.Helper()
	a.now = a.now.Add(time.Minute)
	if r := a.post("/admin/settings/connect", "current", password, "code", a.code(key)); r.Code != http.StatusFound {
		a.t.Fatalf("connect %d %s", r.Code, r.Body.String())
	}
	a.provider.person.AuthTime = a.now
	if r := a.callback(); r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/admin/settings?done=linked" {
		a.t.Fatalf("link %d %s %s", r.Code, r.Header().Get("Location"), r.Body.String())
	}
}

func (a *app) signInLocally(key []byte) {
	a.t.Helper()
	a.now = a.now.Add(time.Minute)
	a.post("/admin/login", "username", "root.admin", "password", password)
	if r := a.post("/admin/login/code", "code", a.code(key)); r.Code != http.StatusSeeOther {
		a.t.Fatalf("sign in %d %s", r.Code, r.Body.String())
	}
}

const unlinked = "This provider did not confirm a fresh sign-in, so nothing was linked."

func TestConnectingNeedsThePasswordAndACode(t *testing.T) {
	a := newApp(t)
	key, backup := a.setUp()
	a.provide()
	has(t, a.post("/admin/settings/connect", "current", password), http.StatusUnauthorized, "That did not match.")
	has(t, a.post("/admin/settings/connect", "current", password, "code", "000000"), http.StatusUnauthorized, "That did not match.")
	has(t, a.post("/admin/settings/connect", "current", "wrong wrong wrong", "code", a.code(key)), http.StatusUnauthorized, "That did not match.")
	if _, found := a.jar[signinCookie]; found || a.failures() != 3 {
		t.Fatalf("flow started or not counted: %d", a.failures())
	}
	r := a.post("/admin/settings/connect", "current", password, "code", a.code(key))
	if r.Code != http.StatusFound || !strings.HasPrefix(r.Header().Get("Location"), issuer+"/authorize") || !a.provider.fresh || a.flow().Purpose != "link" {
		t.Fatalf("connect %d %s", r.Code, r.Header().Get("Location"))
	}
	has(t, a.post("/admin/settings/connect", "current", password, "code", a.code(key)), http.StatusUnauthorized, "That did not match.")
	if r := a.post("/admin/settings/connect", "current", password, "code", backup[0]); r.Code != http.StatusFound {
		t.Fatalf("backup %d", r.Code)
	}
	if len(a.state().Admin.Backup) != 9 {
		t.Fatal("the used backup code was kept")
	}
	if a.state().Admin.Link != nil {
		t.Fatal("linked before the provider answered")
	}
}

func TestConnectingIsTheLimitsBusiness(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	for range 10 {
		a.post("/admin/settings/connect", "current", password, "code", "000000")
	}
	has(t, a.post("/admin/settings/connect", "current", password, "code", a.code(key)), http.StatusTooManyRequests, "Too many tries.")
	signOut(a)
	has(t, a.post("/admin/login", "username", "root.admin", "password", password), http.StatusTooManyRequests, "Too many tries.")
}

func TestConnectingNeedsAFreshProviderSignIn(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	a.post("/admin/settings/connect", "current", password, "code", a.code(key))
	a.provider.person.AuthTime = time.Time{}
	has(t, a.callback(), http.StatusUnauthorized, unlinked)
	if a.state().Admin.Link != nil {
		t.Fatal("linked without auth_time")
	}
	a.now = a.now.Add(time.Minute)
	a.post("/admin/settings/connect", "current", password, "code", a.code(key))
	a.provider.person.AuthTime = a.now.Add(-2 * time.Minute)
	has(t, a.callback(), http.StatusUnauthorized, unlinked)
	if a.state().Admin.Link != nil {
		t.Fatal("linked with an old sign-in")
	}
}

func TestALinkNeedsTheAdminSessionThatStartedIt(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	a.post("/admin/settings/connect", "current", password, "code", a.code(key))
	a.provider.person.AuthTime = a.now
	delete(a.jar, adminCookie)
	has(t, a.callback(), http.StatusBadRequest, "This Sign-In Has Expired")
	a.signInLocally(key)
	a.now = a.now.Add(time.Minute)
	a.post("/admin/settings/connect", "current", password, "code", a.code(key))
	a.post("/admin/settings/signout")
	a.signInLocally(key)
	a.provider.person.AuthTime = a.now
	has(t, a.callback(), http.StatusBadRequest, "This Sign-In Has Expired")
	if a.state().Admin.Link != nil {
		t.Fatal("linked without the session that started it")
	}
}

func TestConnectingLinksTheSubjectAndEndsOtherSessions(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	if session := a.session(); session.Via != "local" || session.Fresh != 0 {
		t.Fatalf("session %#v", session)
	}
	old := a.jar[adminCookie]
	epoch := a.state().Admin.Epoch
	a.connect(key)
	admin := a.state().Admin
	if admin.Link == nil || admin.Link.Issuer != issuer || admin.Link.Sub != "sub-alice" || !admin.Link.Linked.Equal(a.now) || admin.Epoch == epoch {
		t.Fatalf("admin %#v %#v", admin, admin.Link)
	}
	if session := a.session(); session.Via != "provider" || session.Fresh != a.now.Unix() || session.Epoch != admin.Epoch {
		t.Fatalf("session %#v", session)
	}
	has(t, a.get("/admin/settings?done=linked"), http.StatusOK, "Linked", "Your provider account can now sign in as the admin.", "Disconnect OIDC")
	if len(a.state().People) != 0 {
		t.Fatal("a person was made")
	}
	a.jar[adminCookie] = old
	if a.get("/admin").Code != http.StatusFound {
		t.Fatal("an old session still works")
	}
}

func TestASessionThatDoesNotSayHowItWasMadeOpensNothing(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.jar[adminCookie] = a.server.sealCookie(sealed{Epoch: a.state().Admin.Epoch, Expires: a.now.Add(time.Hour).Unix()}, adminCookie)
	if a.get("/admin").Code != http.StatusFound {
		t.Fatal("a session without its way in opened")
	}
}

func TestOnlyTheLinkedAccountSignsInAsAdmin(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	a.connect(key)
	signOut(a)
	a.provider.fresh = false
	r := a.post("/admin/login/provider")
	if r.Code != http.StatusFound || !strings.HasPrefix(r.Header().Get("Location"), issuer+"/authorize") || !a.provider.fresh || a.flow().Purpose != "admin" {
		t.Fatalf("start %d %s", r.Code, r.Header().Get("Location"))
	}
	a.now = a.now.Add(time.Minute)
	a.provider.person.AuthTime = a.now
	if r := a.callback(); r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/admin" {
		t.Fatalf("callback %d %s %s", r.Code, r.Header().Get("Location"), r.Body.String())
	}
	if session := a.session(); session.Via != "provider" || session.Fresh != a.now.Unix() {
		t.Fatalf("session %#v", session)
	}
	has(t, a.get("/admin"), http.StatusOK, "People")
	signOut(a)
	a.post("/admin/login/provider")
	a.provider.person = oidc.Person{Sub: "sub-other", Email: "alice@example.com", Name: "Alice", AuthTime: a.now}
	a.logs = nil
	has(t, a.callback(), http.StatusUnauthorized, "That did not match.")
	if _, found := a.jar[adminCookie]; found || a.failures() != 1 {
		t.Fatalf("let in or not counted: %d", a.failures())
	}
	if !slices.Contains(a.logs, "admin sign-in refused") {
		t.Fatalf("logs %v", a.logs)
	}
	for _, line := range a.logs {
		if strings.Contains(line, "sub-") || strings.Contains(line, "@") || strings.Contains(line, issuer) {
			t.Fatalf("an identity in the log: %s", line)
		}
	}
	a.post("/admin/login/provider")
	a.provider.person = oidc.Person{Sub: "sub-alice", Email: "alice@example.com"}
	if r := a.callback(); r.Code != http.StatusUnauthorized {
		t.Fatalf("a stale sign-in let the admin in: %d", r.Code)
	}
	if _, found := a.jar[adminCookie]; found {
		t.Fatal("signed in")
	}
}

func TestTheLoginPageShowsWhatIsPossible(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	signOut(a)
	r := a.get("/admin/login")
	has(t, r, http.StatusOK, `name="username"`)
	if strings.Contains(r.Body.String(), "/admin/login/provider") || strings.Contains(r.Body.String(), "Sign In with Acme") {
		t.Fatal("a provider button without a link")
	}
	if r := a.post("/admin/login/provider"); r.Code != http.StatusConflict {
		t.Fatalf("not linked: %d", r.Code)
	}
	if _, found := a.jar[signinCookie]; found {
		t.Fatal("a flow started without a link")
	}
	a.signInLocally(key)
	a.connect(key)
	signOut(a)
	has(t, a.get("/admin/login"), http.StatusOK, `name="username"`, `action="/admin/login/provider"`, "Sign In with Acme")
	has(t, a.post("/admin/login", "username", "root.admin", "password", "wrong wrong wrong"), http.StatusUnauthorized, "Sign In with Acme")
}

func TestChangingTheIssuerOrClientIDUnlinks(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	a.connect(key)
	has(t, a.get("/admin/settings"), http.StatusOK, "Changing the issuer or client ID removes the link.")
	epoch := a.state().Admin.Epoch
	a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c1", "client_secret", "s2", "name", "Acme ID")
	if state := a.state(); state.Admin.Link == nil || state.Admin.Epoch != epoch || state.Provider.ClientSecret != "s2" {
		t.Fatal("a new secret or name unlinked")
	}
	if r := a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c2", "client_secret", "s3", "name", "Acme"); r.Code != http.StatusSeeOther {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
	if state := a.state(); state.Admin.Link != nil || state.Admin.Epoch == epoch {
		t.Fatal("a new client ID kept the link")
	}
	has(t, a.get("/admin/settings"), http.StatusOK, "Not linked", "Connect OIDC")
	a.connect(key)
	a.post("/admin/settings/provider", "issuer", "https://other.example", "client_id", "c2", "client_secret", "s4", "name", "Acme")
	if a.state().Admin.Link != nil {
		t.Fatal("a new issuer kept the link")
	}
	if a.get("/admin/settings").Code != http.StatusOK {
		t.Fatal("this browser was signed out")
	}
}

func TestDisconnectNeedsThePassword(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	a.connect(key)
	epoch := a.state().Admin.Epoch
	has(t, a.post("/admin/settings/disconnect", "current", "wrong wrong wrong"), http.StatusUnauthorized, "That did not match.")
	if a.state().Admin.Link == nil || a.failures() != 1 {
		t.Fatal("unlinked by a wrong password")
	}
	r := a.post("/admin/settings/disconnect", "current", password)
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/admin/settings?done=unlinked" {
		t.Fatalf("%d %s", r.Code, r.Header().Get("Location"))
	}
	if state := a.state(); state.Admin.Link != nil || state.Admin.Epoch == epoch {
		t.Fatal("still linked or the epoch stayed")
	}
	has(t, a.get("/admin/settings?done=unlinked"), http.StatusOK, "The provider account is no longer linked.", "Not linked")
}

func TestAnAdminFlowNeverMakesAPerson(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	a.connect(key)
	signOut(a)
	a.post("/admin/login/provider")
	a.provider.person.AuthTime = a.now
	a.callback()
	signOut(a)
	a.post("/admin/login/provider")
	a.provider.person = oidc.Person{Sub: "sub-new", Email: "new@example.com", AuthTime: a.now}
	a.callback()
	if len(a.state().People) != 0 {
		t.Fatal("an admin flow made a person")
	}
	a.provider.person = oidc.Person{Sub: "sub-alice", Email: "alice@example.com", AuthTime: a.now}
	a.post("/auth/signin")
	has(t, a.callback(), http.StatusForbidden, "been invited")
	if _, found := a.jar[adminCookie]; found || len(a.state().People) != 0 {
		t.Fatal("a person flow made the admin or a person")
	}
}

func TestAFlowFromAnotherIssuerExpires(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provide()
	code := a.invite("note", "Mum")
	a.post("/invite/" + code)
	if err := a.server.Service.Store.Update(func(state *store.State) error {
		state.Provider.Issuer = "https://other.example"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a.provider.person.AuthTime = a.now
	has(t, a.callback(), http.StatusBadRequest, "This Sign-In Has Expired")
	if len(a.state().People) != 0 || !a.server.Service.ValidInvite(code) || a.provider.verifier != "" || a.jar[sessionCookie] != "" {
		t.Fatal("a flow from another issuer was finished")
	}
}

func TestACancelledLinkChangesNothing(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	epoch := a.state().Admin.Epoch
	a.post("/admin/settings/connect", "current", password, "code", a.code(key))
	has(t, a.get("/auth/callback?error=access_denied"), http.StatusUnauthorized, "It was cancelled, so nothing changed.", `href="/admin/settings"`)
	if state := a.state(); state.Admin.Link != nil || state.Admin.Epoch != epoch {
		t.Fatal("a cancelled link changed the admin")
	}
	if _, found := a.jar[signinCookie]; found {
		t.Fatal("the flow cookie was kept")
	}
}

func TestACancelledAdminSignInChangesNothing(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	a.connect(key)
	signOut(a)
	epoch := a.state().Admin.Epoch
	a.post("/admin/login/provider")
	has(t, a.get("/auth/callback?error=access_denied"), http.StatusUnauthorized, "It was cancelled, so nothing changed.", `href="/admin/login"`)
	if _, found := a.jar[adminCookie]; found || a.state().Admin.Epoch != epoch {
		t.Fatal("a cancelled sign-in made a session or changed the admin")
	}
}

func TestAStaleAdminSignInIsCounted(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	a.connect(key)
	signOut(a)
	a.post("/admin/login/provider")
	a.provider.person.AuthTime = time.Time{}
	a.logs = nil
	has(t, a.callback(), http.StatusUnauthorized)
	if _, found := a.jar[adminCookie]; found || a.failures() != 1 || !slices.Contains(a.logs, "admin sign-in refused") {
		t.Fatalf("not counted: %d %v", a.failures(), a.logs)
	}
}

func (a *app) again() {
	a.t.Helper()
	a.now = a.now.Add(time.Minute)
	a.provider.fresh = false
	if r := a.post("/admin/settings/fresh"); r.Code != http.StatusFound || !strings.HasPrefix(r.Header().Get("Location"), issuer+"/authorize") || !a.provider.fresh || a.flow().Purpose != "fresh" {
		a.t.Fatalf("fresh %d %s", r.Code, r.Body.String())
	}
	a.provider.person.AuthTime = a.now
	if r := a.callback(); r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/admin/settings?done=fresh" {
		a.t.Fatalf("fresh callback %d %s %s", r.Code, r.Header().Get("Location"), r.Body.String())
	}
}

func (a *app) turnOff(key []byte) {
	a.t.Helper()
	a.provide()
	a.connect(key)
	if r := a.post("/admin/settings/local-off", "current", password); r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/admin/settings?done=localoff" {
		a.t.Fatalf("local off %d %s", r.Code, r.Body.String())
	}
}

func (a *app) restart(forceLocal bool) {
	old := a.server
	a.server = &Server{Service: old.Service, AdGuard: old.AdGuard, Origin: old.Origin, Cookies: old.Cookies, Version: old.Version, Log: old.Log, Now: old.Now, Connect: old.Connect, ForceLocal: forceLocal}
	a.handler = a.server.Handler()
}

func TestTurningLocalOffNeedsALinkAFreshSignInAndThePassword(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	has(t, a.post("/admin/settings/local-off", "current", password), http.StatusConflict, "Connect OIDC first.")
	a.connect(key)
	signOut(a)
	a.signInLocally(key)
	has(t, a.post("/admin/settings/local-off", "current", password), http.StatusForbidden, "Sign in again with your provider first.")
	a.again()
	if session := a.session(); session.Via != "provider" || session.Fresh != a.now.Unix() {
		t.Fatalf("session %#v", session)
	}
	has(t, a.get("/admin/settings?done=fresh"), http.StatusOK, "Signed in again. For the next 5 minutes you can turn local sign-in off or on.", `action="/admin/settings/local-off"`, "In Use: <strong>Local and Provider</strong>")
	a.now = a.now.Add(6 * time.Minute)
	has(t, a.post("/admin/settings/local-off", "current", password), http.StatusForbidden, "Sign in again with your provider first.")
	if r := a.get("/admin/settings"); strings.Contains(r.Body.String(), `action="/admin/settings/local-off"`) || !strings.Contains(r.Body.String(), `action="/admin/settings/fresh"`) {
		t.Fatal("the stale session was offered the switch")
	}
	a.again()
	has(t, a.post("/admin/settings/local-off", "current", "wrong wrong wrong"), http.StatusUnauthorized, "That did not match.")
	if a.state().Admin.LocalOff || a.failures() != 1 {
		t.Fatalf("turned off by a wrong password or not counted: %d", a.failures())
	}
	epoch := a.state().Admin.Epoch
	a.logs = nil
	r := a.post("/admin/settings/local-off", "current", password)
	if r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/admin/settings?done=localoff" {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
	admin := a.state().Admin
	if !admin.LocalOff || admin.Epoch == epoch || admin.Link == nil {
		t.Fatalf("admin %#v", admin)
	}
	if session := a.session(); session.Via != "provider" || session.Epoch != admin.Epoch {
		t.Fatalf("session %#v", session)
	}
	has(t, a.get("/admin/settings?done=localoff"), http.StatusOK, "Local sign-in is off. Sign in with your provider from now on.", "Provider Only")
	for _, line := range a.logs {
		if strings.Contains(line, "sub-") || strings.Contains(line, "@") {
			t.Fatalf("an identity in the log: %s", line)
		}
	}
}

func TestAProviderClockAheadDoesNotStretchTheFreshWindow(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	a.connect(key)
	signOut(a)
	a.post("/admin/login/provider")
	a.provider.person.AuthTime = a.now.Add(10 * time.Minute)
	if r := a.callback(); r.Code != http.StatusSeeOther {
		t.Fatalf("a future auth_time was refused: %d %s", r.Code, r.Body.String())
	}
	if session := a.session(); session.Fresh != a.now.Unix() {
		t.Fatalf("fresh %d, now %d", session.Fresh, a.now.Unix())
	}
	a.now = a.now.Add(4 * time.Minute)
	has(t, a.get("/admin/settings"), http.StatusOK, `action="/admin/settings/local-off"`)
	a.now = a.now.Add(time.Minute + time.Second)
	has(t, a.post("/admin/settings/local-off", "current", password), http.StatusForbidden, "Sign in again with your provider first.")
	if a.state().Admin.LocalOff {
		t.Fatal("turned off 5 minutes after the sign-in")
	}
}

func TestSigningInAgainIsOnlyForTheLinkedAccount(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	has(t, a.post("/admin/settings/fresh"), http.StatusConflict, "Connect OIDC first.")
	if _, found := a.jar[signinCookie]; found {
		t.Fatal("a flow started without a link")
	}
	a.connect(key)
	a.now = a.now.Add(6 * time.Minute)
	a.post("/admin/settings/fresh")
	has(t, a.get("/auth/callback?error=access_denied"), http.StatusUnauthorized, "It was cancelled, so nothing changed.", `href="/admin/settings"`)
	a.post("/admin/settings/fresh")
	a.provider.person = oidc.Person{Sub: "sub-other", AuthTime: a.now}
	a.logs = nil
	has(t, a.callback(), http.StatusUnauthorized, "That did not match.")
	if session := a.session(); session.Fresh > a.now.Add(-6*time.Minute).Unix() || a.failures() != 1 || !slices.Contains(a.logs, "admin sign-in refused") {
		t.Fatalf("another account made the session fresh, or not counted: %#v %d %v", session, a.failures(), a.logs)
	}
	a.post("/admin/settings/fresh")
	a.provider.person = oidc.Person{Sub: "sub-alice", AuthTime: a.now.Add(-2 * time.Minute)}
	has(t, a.callback(), http.StatusUnauthorized)
	if a.failures() != 2 {
		t.Fatalf("a stale fresh sign-in not counted: %d", a.failures())
	}
	has(t, a.post("/admin/settings/local-off", "current", password), http.StatusForbidden)
}

func TestWithLocalOffTheFormIsGone(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.turnOff(key)
	epoch := a.state().Admin.Epoch
	signOut(a)
	r := a.get("/admin/login")
	has(t, r, http.StatusOK, "Sign In with Acme", `action="/admin/login/provider"`)
	if strings.Contains(r.Body.String(), `name="username"`) || strings.Contains(r.Body.String(), `name="password"`) {
		t.Fatal("the local form is still there")
	}
	has(t, a.post("/admin/login", "username", "root.admin", "password", password), http.StatusForbidden, "Local sign-in is off. Sign in with Acme.")
	if _, found := a.jar[stepCookie]; found {
		t.Fatal("a step was started")
	}
	a.jar[stepCookie] = a.server.sealCookie(sealed{Step: "login", Epoch: epoch, Expires: a.now.Add(time.Minute).Unix()}, stepCookie)
	has(t, a.post("/admin/login/code", "code", a.code(key)), http.StatusForbidden, "Local sign-in is off.")
	if _, found := a.jar[adminCookie]; found {
		t.Fatal("signed in locally")
	}
	a.jar[adminCookie] = a.server.sealCookie(sealed{Epoch: epoch, Via: "local", Expires: a.now.Add(time.Hour).Unix()}, adminCookie)
	if r := a.get("/admin"); r.Code != http.StatusFound || r.Header().Get("Location") != "/admin/login" {
		t.Fatalf("a local session opened the admin: %d", r.Code)
	}
	has(t, a.get("/admin/login"), http.StatusOK, "Sign In with Acme")
	a.jar[adminCookie] = a.server.sealCookie(sealed{Epoch: epoch, Via: "provider", Expires: a.now.Add(time.Hour).Unix()}, adminCookie)
	has(t, a.get("/admin"), http.StatusOK, "People")
}

func TestARecoverySessionEndsWhenTheVariableGoes(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.turnOff(key)
	signOut(a)
	a.restart(true)
	has(t, a.get("/admin/login"), http.StatusOK, `name="username"`, "Sign In with Acme")
	a.signInLocally(key)
	if session := a.session(); session.Via != "local" {
		t.Fatalf("session %#v", session)
	}
	has(t, a.get("/admin/settings"), http.StatusOK, "Local sign-in is on because LOCAL_SIGN_IN is set; remove it when you are back in.", "Provider Only, local sign-in forced on by LOCAL_SIGN_IN")
	if !a.state().Admin.LocalOff {
		t.Fatal("the variable changed the stored flag")
	}
	a.restart(false)
	if r := a.get("/admin"); r.Code != http.StatusFound || r.Header().Get("Location") != "/admin/login" {
		t.Fatalf("the recovery session outlived the variable: %d", r.Code)
	}
	if strings.Contains(a.get("/admin/login").Body.String(), `name="username"`) {
		t.Fatal("the local form is back without the variable")
	}
}

func TestRecoveryUnwindsInTheApp(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.turnOff(key)
	signOut(a)
	a.restart(true)
	a.signInLocally(key)
	has(t, a.get("/admin/settings"), http.StatusOK, "Disconnect OIDC", "Turn On Local Sign-In")
	if r := a.post("/admin/settings/disconnect", "current", password); r.Code != http.StatusSeeOther {
		t.Fatalf("disconnect %d %s", r.Code, r.Body.String())
	}
	if state := a.state(); state.Admin.Link != nil || state.Admin.LocalOff {
		t.Fatal("disconnect did not unlink, or left local sign-in off")
	}
	a.connect(key)
	a.post("/admin/settings/local-off", "current", password)
	if r := a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c2", "client_secret", "s2", "name", "Acme"); r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/admin/settings?done=provider" {
		t.Fatalf("%d %s", r.Code, r.Header().Get("Location"))
	}
	if state := a.state(); state.Provider.ClientID != "c2" || state.Pending != nil || state.Admin.Link != nil {
		t.Fatalf("a new client ID did not apply at once: %#v %#v", state.Provider, state.Pending)
	}
	a.connect(key)
	if r := a.post("/admin/settings/local-off", "current", password); r.Code != http.StatusSeeOther || !a.state().Admin.LocalOff {
		t.Fatalf("local off %d", r.Code)
	}
	signOut(a)
	a.signInLocally(key)
	a.now = a.now.Add(time.Minute)
	has(t, a.post("/admin/settings/local-on", "current", password), http.StatusUnauthorized, "That did not match.")
	has(t, a.post("/admin/settings/local-on", "current", "wrong wrong wrong", "code", a.code(key)), http.StatusUnauthorized, "That did not match.")
	if a.state().Admin.LocalOff != true || a.failures() != 2 {
		t.Fatalf("turned on without both, or not counted: %d", a.failures())
	}
	epoch := a.state().Admin.Epoch
	if r := a.post("/admin/settings/local-on", "current", password, "code", a.code(key)); r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/admin/settings?done=localon" {
		t.Fatalf("local on %d %s", r.Code, r.Body.String())
	}
	if admin := a.state().Admin; admin.LocalOff || admin.Epoch == epoch {
		t.Fatal("still off, or the epoch stayed")
	}
	has(t, a.get("/admin/settings?done=localon"), http.StatusOK, "Local sign-in is on again.")
	a.restart(false)
	has(t, a.get("/admin"), http.StatusOK, "People")
}

func TestTurningLocalOnNeedsAFreshSignInAndThePassword(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.turnOff(key)
	has(t, a.get("/admin/settings"), http.StatusOK, "Turn On Local Sign-In", `action="/admin/settings/local-on"`)
	a.now = a.now.Add(6 * time.Minute)
	has(t, a.get("/admin/settings"), http.StatusOK, `action="/admin/settings/fresh"`)
	has(t, a.post("/admin/settings/local-on", "current", password), http.StatusForbidden, "Sign in again with your provider first.")
	has(t, a.post("/admin/settings/local-on", "current", password, "code", a.code(key)), http.StatusForbidden, "Sign in again with your provider first.")
	a.again()
	has(t, a.post("/admin/settings/local-on", "current", "wrong wrong wrong"), http.StatusUnauthorized, "That did not match.")
	if !a.state().Admin.LocalOff || a.failures() != 1 {
		t.Fatal("turned on by a wrong password, or not counted")
	}
	epoch := a.state().Admin.Epoch
	if r := a.post("/admin/settings/local-on", "current", password); r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/admin/settings?done=localon" {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
	if admin := a.state().Admin; admin.LocalOff || admin.Epoch == epoch || admin.Link == nil {
		t.Fatalf("admin %#v", admin)
	}
	if a.get("/admin").Code != http.StatusOK {
		t.Fatal("this browser was signed out")
	}
	signOut(a)
	has(t, a.get("/admin/login"), http.StatusOK, `name="username"`)
}

func TestDisconnectIsRefusedWhileLocalIsOff(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.turnOff(key)
	link := *a.state().Admin.Link
	epoch := a.state().Admin.Epoch
	if strings.Contains(a.get("/admin/settings").Body.String(), "Disconnect OIDC") {
		t.Fatal("disconnect was offered")
	}
	has(t, a.post("/admin/settings/disconnect", "current", password), http.StatusConflict, "Turn on local sign-in first.")
	if state := a.state(); state.Admin.Link == nil || *state.Admin.Link != link || state.Admin.Epoch != epoch {
		t.Fatal("the link changed")
	}
}

func (a *app) connectPending(key []byte) {
	a.t.Helper()
	a.now = a.now.Add(time.Minute)
	if r := a.post("/admin/settings/connect", "current", password, "code", a.code(key)); r.Code != http.StatusFound || !a.flow().Pending {
		a.t.Fatalf("connect %d %s", r.Code, r.Body.String())
	}
}

func TestAProviderChangeWhileLocalIsOffWaits(t *testing.T) {
	a := newApp(t)
	key, backup := a.setUp()
	a.turnOff(key)
	link := *a.state().Admin.Link
	epoch := a.state().Admin.Epoch
	if r := a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c2", "client_secret", "s2", "name", "Acme"); r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/admin/settings?done=pending" {
		t.Fatalf("%d %s", r.Code, r.Header().Get("Location"))
	}
	state := a.state()
	if state.Provider.ClientID != "c1" || state.Pending == nil || state.Pending.ClientID != "c2" || *state.Admin.Link != link || state.Admin.Epoch != epoch {
		t.Fatalf("provider %#v pending %#v", state.Provider, state.Pending)
	}
	has(t, a.get("/admin/settings?done=pending"), http.StatusOK, "Connect OIDC to finish this change.", `action="/admin/settings/pending/discard"`)
	a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c1", "client_secret", "s9", "name", "Acme")
	if state := a.state(); state.Provider.ClientSecret != "s1" || state.Pending.ClientSecret != "s9" {
		t.Fatal("a new secret applied at once")
	}
	a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c2", "client_secret", "s2", "name", "Acme")
	a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c1", "client_secret", "", "name", "Acme ID")
	if state := a.state(); state.Provider.Name != "Acme ID" || state.Provider.ClientID != "c1" || state.Pending == nil || state.Pending.ClientID != "c2" || *state.Admin.Link != link {
		t.Fatalf("a name change did not apply at once: %#v %#v", state.Provider, state.Pending)
	}
	a.again()
	has(t, a.post("/admin/settings/connect", "current", password), http.StatusUnauthorized, "That did not match.")
	has(t, a.post("/admin/settings/connect", "code", a.code(key)), http.StatusUnauthorized, "That did not match.")
	if _, found := a.jar[signinCookie]; found {
		t.Fatal("a flow started without the password and a code")
	}
	a.connectPending(key)
	if flow := a.flow(); flow.ClientID != "c2" || flow.Purpose != "link" {
		t.Fatalf("flow %#v", flow)
	}
	a.provider.person = oidc.Person{Sub: "sub-new", AuthTime: a.now}
	if r := a.callback(); r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/admin/settings?done=linked" {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
	state = a.state()
	if state.Provider.ClientID != "c2" || state.Pending != nil || state.Admin.Link.Sub != "sub-new" || state.Admin.Link.Issuer != issuer || !state.Admin.LocalOff {
		t.Fatalf("not swapped: %#v %#v %#v", state.Provider, state.Pending, state.Admin.Link)
	}
	link = *state.Admin.Link
	provider := *state.Provider
	a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c3", "client_secret", "s3", "name", "Acme")
	if r := a.post("/admin/settings/pending/discard"); r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/admin/settings?done=discarded" {
		t.Fatalf("discard %d", r.Code)
	}
	if state := a.state(); state.Pending != nil || *state.Provider != provider || *state.Admin.Link != link {
		t.Fatal("discard changed more than the pending change")
	}
	has(t, a.get("/admin/settings?done=discarded"), http.StatusOK, "The change was discarded.")
	a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c4", "client_secret", "s4", "name", "Acme")
	a.connectPending(key)
	a.post("/admin/settings/pending/discard")
	a.provider.person = oidc.Person{Sub: "sub-third", AuthTime: a.now}
	has(t, a.callback(), http.StatusBadRequest, "This Sign-In Has Expired")
	a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c5", "client_secret", "s5", "name", "Acme")
	a.now = a.now.Add(time.Minute)
	if r := a.post("/admin/settings/connect", "current", password, "code", backup[0]); r.Code != http.StatusFound {
		t.Fatalf("connect %d", r.Code)
	}
	a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c6", "client_secret", "s6", "name", "Acme")
	has(t, a.callback(), http.StatusBadRequest, "This Sign-In Has Expired")
	if state := a.state(); *state.Provider != provider || *state.Admin.Link != link || state.Pending.ClientID != "c6" {
		t.Fatal("a pending flow finished after its change was discarded or replaced")
	}
}

func TestTheNewSignInChangesComeOnlyFromThisSite(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.turnOff(key)
	for _, path := range []string{"/admin/settings/fresh", "/admin/settings/local-off", "/admin/settings/local-on", "/admin/settings/pending/discard"} {
		request := httptest.NewRequest(http.MethodPost, origin+path, strings.NewReader("current="+url.QueryEscape(password)))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Sec-Fetch-Site", "cross-site")
		request.AddCookie(&http.Cookie{Name: adminCookie, Value: a.jar[adminCookie]})
		recorder := httptest.NewRecorder()
		a.handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("%s: %d", path, recorder.Code)
		}
	}
	signOut(a)
	for _, path := range []string{"/admin/settings/fresh", "/admin/settings/local-off", "/admin/settings/local-on", "/admin/settings/pending/discard"} {
		if r := a.post(path, "current", password); r.Code != http.StatusFound || r.Header().Get("Location") != "/admin/login" {
			t.Fatalf("%s without a session: %d", path, r.Code)
		}
	}
	if !a.state().Admin.LocalOff {
		t.Fatal("changed")
	}
}

func TestANewSecretNeedsAFreshSignInBeforeLocalGoesOff(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	a.connect(key)
	a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c1", "client_secret", "s2", "name", "Acme")
	if session := a.session(); session.Fresh != 0 || a.state().Admin.Link == nil {
		t.Fatalf("session %#v", session)
	}
	has(t, a.post("/admin/settings/local-off", "current", password), http.StatusForbidden, "Sign in again with your provider first.")
	a.again()
	if r := a.post("/admin/settings/local-off", "current", password); r.Code != http.StatusSeeOther {
		t.Fatalf("%d", r.Code)
	}
}

func TestUnlinkingTurnsLocalSignInBackOn(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.turnOff(key)
	signOut(a)
	a.restart(true)
	a.signInLocally(key)
	if r := a.post("/admin/settings/disconnect", "current", password); r.Code != http.StatusSeeOther {
		t.Fatalf("disconnect %d %s", r.Code, r.Body.String())
	}
	if admin := a.state().Admin; admin.Link != nil || admin.LocalOff {
		t.Fatalf("link %#v, local off %v", admin.Link, admin.LocalOff)
	}
	a.restart(false)
	has(t, a.get("/admin"), http.StatusOK, "People")
	signOut(a)
	has(t, a.get("/admin/login"), http.StatusOK, `name="username"`)
	a.signInLocally(key)
	a.restart(true)
	a.connect(key)
	if r := a.post("/admin/settings/local-on", "current", password, "code", a.code(key)); r.Code != http.StatusConflict {
		t.Fatalf("local on while already on: %d", r.Code)
	}
	a.connect(key)
	a.again()
	if r := a.post("/admin/settings/local-off", "current", password); r.Code != http.StatusSeeOther {
		t.Fatalf("local off %d", r.Code)
	}
	a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c2", "client_secret", "s2", "name", "Acme")
	if state := a.state(); state.Provider.ClientID != "c2" || state.Admin.Link != nil || state.Admin.LocalOff {
		t.Fatalf("a provider change that unlinked left local sign-in off: %#v %v", state.Admin.Link, state.Admin.LocalOff)
	}
	a.restart(false)
	signOut(a)
	has(t, a.get("/admin/login"), http.StatusOK, `name="username"`)
}

const refused = `{"error":"invalid_request"}`

func (a *app) backchannel(path, token string) *httptest.ResponseRecorder {
	a.t.Helper()
	request := httptest.NewRequest(http.MethodPost, origin+path, strings.NewReader(url.Values{"logout_token": {token}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Origin", issuer)
	request.RemoteAddr = "198.51.100.7:443"
	recorder := httptest.NewRecorder()
	a.handler.ServeHTTP(recorder, request)
	return recorder
}

func (a *app) logout(sub, sid, jti string) {
	a.t.Helper()
	a.provider.logout, a.provider.logoutErr = oidc.Logout{Sub: sub, SID: sid, JTI: jti}, nil
	r := a.backchannel("/auth/backchannel", "tok-secret")
	if r.Code != http.StatusOK || r.Body.Len() != 0 || r.Header().Get("Cache-Control") != "no-store" {
		a.t.Fatalf("logout %d %q %q", r.Code, r.Body.String(), r.Header().Get("Cache-Control"))
	}
}

func (a *app) signInAsPerson(sid string) string {
	a.t.Helper()
	a.provider.person.SID = sid
	a.post("/auth/signin")
	if r := a.callback(); r.Code != http.StatusSeeOther {
		a.t.Fatalf("sign in %d %s", r.Code, r.Body.String())
	}
	return a.jar[sessionCookie]
}

func (a *app) home(cookie string) string {
	a.t.Helper()
	a.jar[sessionCookie] = cookie
	return a.get("/").Body.String()
}

func TestABackchannelLogoutEndsThePersonsSessions(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provider.person.SID = "s1"
	join(t, a)
	first := a.jar[sessionCookie]
	a.now = a.now.Add(time.Minute)
	second := a.signInAsPerson("s2")
	a.now = a.now.Add(time.Minute)
	a.logout("sub-alice", "s1", "j1")
	if body := a.home(first); strings.Contains(body, "Your DNS Address") || !strings.Contains(body, "A private DNS address for the people the admin invites.") {
		t.Fatalf("the ended session still opens: %s", body)
	}
	if body := a.home(second); !strings.Contains(body, "Your DNS Address") {
		t.Fatal("a session with another sid was ended")
	}
	a.now = a.now.Add(time.Minute)
	a.logout("sub-alice", "", "j2")
	if body := a.home(second); strings.Contains(body, "Your DNS Address") {
		t.Fatal("an entry without a sid left a session made before it")
	}
	a.now = a.now.Add(time.Minute)
	third := a.signInAsPerson("s3")
	if body := a.home(third); !strings.Contains(body, "Your DNS Address") {
		t.Fatal("a session made after the entry was ended")
	}
	state := a.state()
	if len(state.Ended) != 2 || state.Ended[0] != (store.Ended{Issuer: issuer, Sub: "sub-alice", SID: "s1", At: state.Ended[0].At}) || state.People[0].Status != store.Active {
		t.Fatalf("state %#v %#v", state.Ended, state.People)
	}
	for _, line := range a.logs {
		if strings.Contains(line, "sub-alice") || strings.Contains(line, "tok-secret") || strings.Contains(line, "s1") {
			t.Fatalf("log %q", line)
		}
	}
}

func TestABackchannelLogoutOfTheAdminRaisesTheEpoch(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	a.connect(key)
	epoch := a.state().Admin.Epoch
	has(t, a.get("/admin"), http.StatusOK, "People")
	a.now = a.now.Add(time.Minute)
	a.logout("sub-alice", "", "j1")
	if a.state().Admin.Epoch == epoch {
		t.Fatal("the epoch stayed")
	}
	if a.get("/admin").Code != http.StatusFound {
		t.Fatal("the admin session still opens")
	}
}

func TestAnAdminProviderSessionEndsByItsSid(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	a.provider.person.SID = "as1"
	a.connect(key)
	if session := a.session(); session.Issuer != issuer || session.Sub != "sub-alice" || session.SID != "as1" || session.Made != a.now.Unix() {
		t.Fatalf("session %#v", session)
	}
	viaProvider := a.jar[adminCookie]
	a.signInLocally(key)
	local := a.jar[adminCookie]
	if session := a.session(); session.Issuer != "" || session.Sub != "" || session.SID != "" {
		t.Fatalf("a local session carries a provider identity: %#v", session)
	}
	epoch := a.state().Admin.Epoch
	a.now = a.now.Add(time.Minute)
	a.logout("", "as1", "j1")
	if a.state().Admin.Epoch != epoch {
		t.Fatal("a sid-only logout raised the epoch")
	}
	a.jar[adminCookie] = viaProvider
	if a.get("/admin").Code != http.StatusFound {
		t.Fatal("the provider session with that sid still opens")
	}
	a.jar[adminCookie] = local
	has(t, a.get("/admin"), http.StatusOK, "People")
	signOut(a)
	a.now = a.now.Add(time.Minute)
	a.provider.person.SID = "as2"
	a.post("/admin/login/provider")
	a.provider.person.AuthTime = a.now
	if r := a.callback(); r.Code != http.StatusSeeOther {
		t.Fatalf("provider sign-in %d %s", r.Code, r.Body.String())
	}
	if session := a.session(); session.SID != "as2" || session.Sub != "sub-alice" || session.Issuer != issuer || session.Made != a.now.Unix() {
		t.Fatalf("session %#v", session)
	}
	if r := a.post("/admin/settings/password", "current", password, "code", a.code(key), "password", password+"!", "again", password+"!"); r.Code != http.StatusSeeOther {
		t.Fatalf("password %d %s", r.Code, r.Body.String())
	}
	if session := a.session(); session.SID != "as2" || session.Made == 0 {
		t.Fatalf("a reissued session lost its identity: %#v", session)
	}
	a.now = a.now.Add(time.Minute)
	a.logout("", "as2", "j2")
	if a.get("/admin").Code != http.StatusFound {
		t.Fatal("a reissued provider session survived its sid")
	}
}

func TestABadOrReplayedLogoutIsRefused(t *testing.T) {
	a := newApp(t)
	a.setUp()
	said := func(class string) {
		t.Helper()
		for _, line := range a.logs {
			if strings.Contains(line, "tok-secret") {
				t.Fatalf("the token in the log: %s", line)
			}
		}
		if !slices.Contains(a.logs, "a back-channel logout was refused: "+class) {
			t.Fatalf("%s: logs %v", class, a.logs)
		}
		a.logs = nil
	}
	a.logs = nil
	if r := a.backchannel("/auth/backchannel", "tok-secret"); r.Code != http.StatusBadRequest || r.Body.String() != refused {
		t.Fatalf("without a provider %d %q", r.Code, r.Body.String())
	}
	said("no provider")
	a.provide()
	for _, err := range []error{oidc.ErrDenied, errors.New("dial tcp: tok-secret")} {
		a.provider.logoutErr = err
		r := a.backchannel("/auth/backchannel", "tok-secret")
		if r.Code != http.StatusBadRequest || r.Body.String() != refused || r.Header().Get("Content-Type") != "application/json" || r.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%v: %d %q %v", err, r.Code, r.Body.String(), r.Header())
		}
		said("token")
	}
	if len(a.server.seen) != 0 {
		t.Fatal("a refused token was remembered")
	}
	a.logout("sub-x", "", "j1")
	a.provider.logoutErr = nil
	if r := a.backchannel("/auth/backchannel", "tok-secret"); r.Code != http.StatusBadRequest || r.Body.String() != refused {
		t.Fatalf("replay %d %q", r.Code, r.Body.String())
	}
	said("replay")
	if len(a.state().Ended) != 1 {
		t.Fatal("a replay was recorded")
	}
	a.now = a.now.Add(11 * time.Minute)
	a.logout("sub-x", "", "j2")
	if len(a.server.seen) != 1 {
		t.Fatalf("seen %v", a.server.seen)
	}
	request := httptest.NewRequest(http.MethodPost, origin+"/auth/backchannel?logout_token=x", strings.NewReader(`{"logout_token":"x"}`))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	a.provider.logout.JTI = "j3"
	a.handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest || recorder.Body.String() != refused {
		t.Fatalf("not a form %d", recorder.Code)
	}
	said("not a form")
	recorder = httptest.NewRecorder()
	a.handler.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, origin+"/auth/backchannel", nil))
	if recorder.Code != http.StatusMethodNotAllowed || recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("GET %d", recorder.Code)
	}
	large := httptest.NewRequest(http.MethodPost, origin+"/auth/backchannel", strings.NewReader("logout_token="+strings.Repeat("a", 65<<10)))
	large.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recorder = httptest.NewRecorder()
	a.handler.ServeHTTP(recorder, large)
	if recorder.Code != http.StatusBadRequest || recorder.Body.String() != refused {
		t.Fatalf("large %d", recorder.Code)
	}
}

func TestALogoutForAStrangerIsAccepted(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	a.connect(key)
	link := a.inviteLink()
	a.post(link)
	a.provider.person.AuthTime = a.now
	a.callback()
	before := a.state()
	a.now = a.now.Add(time.Minute)
	a.logout("sub-nobody", "", "j1")
	after := a.state()
	if !reflect.DeepEqual(before.People, after.People) || after.Admin.Epoch != before.Admin.Epoch || len(after.Ended) != 1 {
		t.Fatalf("a stranger's logout changed something: %#v %#v", after.People, after.Ended)
	}
	has(t, a.get("/"), http.StatusOK, "Your DNS Address")
	has(t, a.get("/admin"), http.StatusOK, "People")
}

func TestOtherPostsStillNeedTheSameOrigin(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provide()
	for _, path := range []string{"/admin/invites", "/auth/signout", "/auth/backchannel/", "/auth/backchannelx", "/auth/signin"} {
		request := httptest.NewRequest(http.MethodPost, origin+path, strings.NewReader("note=x"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Origin", issuer)
		request.AddCookie(&http.Cookie{Name: adminCookie, Value: a.jar[adminCookie]})
		recorder := httptest.NewRecorder()
		a.handler.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusForbidden {
			t.Fatalf("%s: %d", path, recorder.Code)
		}
	}
	if len(a.state().Invites) != 0 {
		t.Fatal("an invite was made")
	}
}

func TestEndedEntriesGoAfterTwelveHours(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provider.person.SID = "s1"
	join(t, a)
	cookie := a.jar[sessionCookie]
	a.now = a.now.Add(time.Minute)
	a.logout("sub-alice", "s1", "j1")
	if len(a.state().Ended) != 1 {
		t.Fatal("not recorded")
	}
	a.now = a.now.Add(12 * time.Hour)
	if err := a.server.Service.Store.Update(func(*store.State) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if len(a.state().Ended) != 0 {
		t.Fatal("an entry outlived 12 hours")
	}
	if body := a.home(cookie); strings.Contains(body, "Your DNS Address") {
		t.Fatal("the ended session opens again")
	}
}

func TestSettingsShowTheBackchannelAddress(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provide()
	has(t, a.get("/admin/settings"), http.StatusOK, origin+"/auth/backchannel", `data-copy="`+origin+`/auth/backchannel"`, "This provider does not say it supports back-channel logout.")
	a.provider.features.BackchannelLogout = true
	r := a.get("/admin/settings")
	has(t, r, http.StatusOK, origin+"/auth/backchannel")
	if strings.Contains(r.Body.String(), "does not say it supports") {
		t.Fatal("the line shows for a provider that supports it")
	}
}

func TestNewBackupCodesNeedThePasswordAndACode(t *testing.T) {
	a := newApp(t)
	key, backup := a.setUp()
	before := a.state().Admin.Backup
	has(t, a.get("/admin/settings"), http.StatusOK, `id="code-backup"`, `id="code-totp"`)
	has(t, a.post("/admin/settings/backup", "current", password), http.StatusUnauthorized, "That did not match.")
	has(t, a.post("/admin/settings/backup", "current", password, "code", "000000"), http.StatusUnauthorized, "That did not match.")
	has(t, a.post("/admin/settings/backup", "current", "wrong wrong wrong", "code", a.code(key)), http.StatusUnauthorized, "That did not match.")
	if a.failures() != 3 || !reflect.DeepEqual(a.state().Admin.Backup, before) {
		t.Fatalf("codes made without both, or not counted: %d", a.failures())
	}
	r := a.post("/admin/settings/backup", "current", password, "code", backup[0])
	has(t, r, http.StatusOK, "Backup Codes")
	if len(backupPattern.FindAllString(r.Body.String(), -1)) != 10 || reflect.DeepEqual(a.state().Admin.Backup, before) {
		t.Fatal("no new codes")
	}
	a.now = a.now.Add(time.Minute)
	has(t, a.post("/admin/settings/backup", "current", password, "code", a.code(key)), http.StatusOK, "Backup Codes")
}

func TestANewAuthenticatorNeedsThePasswordAndACode(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	has(t, a.post("/admin/settings/authenticator", "current", password), http.StatusUnauthorized, "That did not match.")
	has(t, a.post("/admin/settings/authenticator", "current", password, "code", "000000"), http.StatusUnauthorized, "That did not match.")
	if _, found := a.jar[stepCookie]; found || a.failures() != 2 || string(a.state().Admin.TOTP) != string(key) {
		t.Fatalf("a new key was offered without a code, or not counted: %d", a.failures())
	}
	has(t, a.post("/admin/settings/authenticator", "current", password, "code", a.code(key)), http.StatusOK, "Add an Authenticator")
	if _, found := a.jar[stepCookie]; !found {
		t.Fatal("no step")
	}
}

func TestAProviderSessionAndThePasswordCannotMintAFactor(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	a.connect(key)
	if a.session().Via != "provider" {
		t.Fatal("not a provider session")
	}
	before := a.state().Admin
	has(t, a.post("/admin/settings/backup", "current", password), http.StatusUnauthorized, "That did not match.")
	has(t, a.post("/admin/settings/authenticator", "current", password), http.StatusUnauthorized, "That did not match.")
	after := a.state().Admin
	if !reflect.DeepEqual(after.Backup, before.Backup) || string(after.TOTP) != string(before.TOTP) || a.failures() != 2 {
		t.Fatalf("a factor was minted, or not counted: %d", a.failures())
	}
	if _, found := a.jar[stepCookie]; found {
		t.Fatal("a new authenticator was offered")
	}
}

func TestTheLimitGroupsIPv6ByItsSlash64(t *testing.T) {
	a := newApp(t)
	address := func(remote string) string {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		request.RemoteAddr = remote
		return a.server.address(request)
	}
	for remote, want := range map[string]string{
		"[2001:db8:1:2::a]:5000":         "2001:db8:1:2::/64",
		"[2001:db8:1:2:ffff:1:2:3]:5000": "2001:db8:1:2::/64",
		"[2001:db8:1:3::a]:5000":         "2001:db8:1:3::/64",
		"[::ffff:192.0.2.10]:5000":       "192.0.2.10",
		"192.0.2.10:5000":                "192.0.2.10",
		"192.0.2.11:5000":                "192.0.2.11",
	} {
		if got := address(remote); got != want {
			t.Errorf("%s: got %s, want %s", remote, got, want)
		}
	}
	a.server.Trusted = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.RemoteAddr = "127.0.0.1:4000"
	request.Header.Set("X-Forwarded-For", "2001:db8:5:6:7:8:9:a")
	if got := a.server.address(request); got != "2001:db8:5:6::/64" {
		t.Fatalf("forwarded: got %s", got)
	}
}

func TestWrongCodesFromOneSlash64HitTheLimit(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	signOut(a)
	a.from = "[2001:db8:1:2::1]:5000"
	has(t, a.post("/admin/login", "username", "root.admin", "password", password), http.StatusOK, "Authenticator Code")
	for i := range 10 {
		a.from = fmt.Sprintf("[2001:db8:1:2:%x::1]:5000", i+1)
		has(t, a.post("/admin/login/code", "code", "000000"), http.StatusUnauthorized, "That did not match.")
	}
	a.server.mu.Lock()
	counted := len(a.server.failures["2001:db8:1:2::/64"])
	a.server.mu.Unlock()
	if counted != 10 {
		t.Fatalf("the /64 counted %d", counted)
	}
	a.from = "[2001:db8:1:2:ff::1]:5000"
	has(t, a.post("/admin/login/code", "code", a.code(key)), http.StatusTooManyRequests, "Too many tries. Wait 15 minutes.")
	b := newApp(t)
	b.setUp()
	signOut(b)
	for i := range 10 {
		b.from = fmt.Sprintf("[2001:db8:1:2:%x::1]:5000", i+1)
		b.post("/admin/login", "username", "root.admin", "password", "wrong wrong wrong")
	}
	b.from = "[2001:db8:1:2:ff::1]:5000"
	has(t, b.post("/admin/login", "username", "root.admin", "password", password), http.StatusTooManyRequests, "Too many tries.")
	b.from = "[2001:db8:1:3::1]:5000"
	has(t, b.post("/admin/login", "username", "root.admin", "password", password), http.StatusOK, "Authenticator Code")
}

func TestWrongCodesAreCappedPerAdmin(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	signOut(a)
	has(t, a.post("/admin/login", "username", "root.admin", "password", password), http.StatusOK, "Authenticator Code")
	for i := range 10 {
		a.from = fmt.Sprintf("198.51.100.%d:5000", i+1)
		has(t, a.post("/admin/login/code", "code", "000000"), http.StatusUnauthorized, "That did not match.")
	}
	a.from = "198.51.100.11:5000"
	has(t, a.post("/admin/login/code", "code", "000000"), http.StatusTooManyRequests, "Too many tries. Wait 15 minutes.")
	a.from = "198.51.100.12:5000"
	has(t, a.post("/admin/login/code", "code", a.code(key)), http.StatusTooManyRequests, "Too many tries. Wait 15 minutes.")
	if _, found := a.jar[adminCookie]; found {
		t.Fatal("signed in past the cap")
	}
	a.server.mu.Lock()
	one := len(a.server.failures["198.51.100.1"])
	a.server.mu.Unlock()
	if one != 1 {
		t.Fatalf("one address counted %d", one)
	}
	a.now = a.now.Add(16 * time.Minute)
	a.signInLocally(key)
	if a.session().Via != "local" {
		t.Fatal("not signed in after the window")
	}
}

func TestWrongCodesAtSettingsCountTowardTheAdminCap(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	for i := range 10 {
		a.from = fmt.Sprintf("198.51.100.%d:5000", i+1)
		has(t, a.post("/admin/settings/backup", "current", password, "code", "000000"), http.StatusUnauthorized, "That did not match.")
	}
	a.from = "198.51.100.12:5000"
	has(t, a.post("/admin/settings/connect", "current", password, "code", a.code(key)), http.StatusTooManyRequests, "Too many tries. Wait 15 minutes.")
	if _, found := a.jar[signinCookie]; found {
		t.Fatal("a link started past the cap")
	}
}

func TestAMovedProviderNeedsItsSecretAgain(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	has(t, a.get("/admin/settings"), http.StatusOK, "A new issuer or client ID needs its secret again.")
	for _, form := range [][]string{
		{"issuer", "https://attacker.example", "client_id", "c1", "client_secret", "", "name", "Acme"},
		{"issuer", issuer, "client_id", "c2", "client_secret", "", "name", "Acme"},
	} {
		has(t, a.post("/admin/settings/provider", form...), http.StatusBadRequest, "The client secret is missing.")
	}
	if got := *a.state().Provider; got != (store.Provider{Issuer: issuer, ClientID: "c1", ClientSecret: "s1", Name: "Acme"}) {
		t.Fatalf("got %#v", got)
	}
	a.turnOff(key)
	has(t, a.post("/admin/settings/provider", "issuer", "https://attacker.example", "client_id", "c1", "client_secret", "", "name", "Acme"), http.StatusBadRequest, "The client secret is missing.")
	if a.state().Pending != nil {
		t.Fatal("a moved provider waits with the old secret")
	}
	a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c2", "client_secret", "s9", "name", "Acme")
	if r := a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c2", "client_secret", "", "name", "Acme ID"); r.Code != http.StatusSeeOther {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
	if state := a.state(); state.Pending == nil || state.Pending.ClientSecret != "s9" || state.Pending.Name != "Acme ID" || state.Provider.ClientSecret != "s1" {
		t.Fatalf("pending %#v provider %#v", state.Pending, state.Provider)
	}
}

func TestAReissuedSessionKeepsItsExpiry(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.signInLocally(key)
	expires := a.session().Expires
	a.now = a.now.Add(6 * time.Hour)
	if r := a.post("/admin/settings/password", "current", password, "code", a.code(key), "password", password+"!", "again", password+"!"); r.Code != http.StatusSeeOther {
		t.Fatalf("password %d %s", r.Code, r.Body.String())
	}
	if got := a.session().Expires; got != expires || time.Unix(got, 0).Sub(a.now) > 6*time.Hour {
		t.Fatalf("expires %d, want %d", got, expires)
	}
	a.now = a.now.Add(time.Hour)
	if r := a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c1", "client_secret", "s1", "name", "Acme"); r.Code != http.StatusSeeOther {
		t.Fatalf("provider %d", r.Code)
	}
	if got := a.session().Expires; got != expires {
		t.Fatalf("a provider save gave the session a new expiry: %d, want %d", got, expires)
	}
	a.now = time.Unix(expires, 0)
	if r := a.get("/admin"); r.Code != http.StatusFound {
		t.Fatalf("the session outlived 12 hours: %d", r.Code)
	}
}

func TestTheSignInStateIsInTitleCase(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provide()
	has(t, a.get("/admin/settings"), http.StatusOK, "In Use: <strong>Local Only</strong>")
}

func TestTurningLocalOnDropsAWaitingChange(t *testing.T) {
	for _, forced := range []bool{false, true} {
		a := newApp(t)
		key, _ := a.setUp()
		a.turnOff(key)
		a.post("/admin/settings/provider", "issuer", issuer, "client_id", "c2", "client_secret", "s2", "name", "Acme")
		if a.state().Pending == nil {
			t.Fatal("no waiting change")
		}
		form := []string{"current", password}
		if forced {
			signOut(a)
			a.restart(true)
			a.signInLocally(key)
			a.now = a.now.Add(time.Minute)
			form = append(form, "code", a.code(key))
		} else {
			a.again()
		}
		if r := a.post("/admin/settings/local-on", form...); r.Code != http.StatusSeeOther {
			t.Fatalf("forced %v: local on %d %s", forced, r.Code, r.Body.String())
		}
		if state := a.state(); state.Pending != nil || state.Admin.LocalOff || state.Provider.ClientID != "c1" {
			t.Fatalf("forced %v: pending %#v", forced, state.Pending)
		}
	}
}

func TestBackchannelChecksTheFormBeforeTheDataFile(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provide()
	if err := os.WriteFile(filepath.Join(a.dir, store.File), []byte("not sealed"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.logs = nil
	request := httptest.NewRequest(http.MethodPost, origin+"/auth/backchannel", strings.NewReader(`{"logout_token":"x"}`))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	a.handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusBadRequest || recorder.Body.String() != refused {
		t.Fatalf("%d %q", recorder.Code, recorder.Body.String())
	}
	if !reflect.DeepEqual(a.logs, []string{"a back-channel logout was refused: not a form"}) {
		t.Fatalf("logs %v", a.logs)
	}
}

func TestAnUnsavedLogoutIsRefusedAndCanComeAgain(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provide()
	blocker := filepath.Join(a.dir, store.File+".tmp")
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	a.provider.logout = oidc.Logout{Sub: "sub-x", JTI: "j1"}
	a.logs = nil
	if r := a.backchannel("/auth/backchannel", "tok-secret"); r.Code != http.StatusBadRequest || r.Body.String() != refused {
		t.Fatalf("%d %q", r.Code, r.Body.String())
	}
	if !slices.Contains(a.logs, "a back-channel logout was refused: not saved") {
		t.Fatalf("logs %v", a.logs)
	}
	os.Remove(blocker)
	a.logout("sub-x", "", "j1")
}

func spread(i int) string { return fmt.Sprintf("10.%d.%d.1:5000", i/250, i%250) }

func (a *app) burst(path string, count int, from func(int) string, form ...string) map[int]int {
	a.t.Helper()
	cookies := map[string]string{}
	for name, value := range a.jar {
		cookies[name] = value
	}
	values := url.Values{}
	for i := 0; i+1 < len(form); i += 2 {
		values.Set(form[i], form[i+1])
	}
	body := values.Encode()
	var mu sync.Mutex
	var group sync.WaitGroup
	start := make(chan struct{})
	answers := map[int]int{}
	for i := range count {
		group.Add(1)
		go func() {
			defer group.Done()
			request := httptest.NewRequest(http.MethodPost, origin+path, strings.NewReader(body))
			request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.RemoteAddr = from(i)
			for name, value := range cookies {
				request.AddCookie(&http.Cookie{Name: name, Value: value})
			}
			<-start
			recorder := httptest.NewRecorder()
			a.handler.ServeHTTP(recorder, request)
			mu.Lock()
			answers[recorder.Code]++
			mu.Unlock()
		}()
	}
	close(start)
	group.Wait()
	return answers
}

func TestParallelWrongCodesAtSignInStopAtTheCap(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	signOut(a)
	has(t, a.post("/admin/login", "username", "root.admin", "password", password), http.StatusOK, "Authenticator Code")
	answers := a.burst("/admin/login/code", 60, spread, "code", "000000")
	if answers[http.StatusUnauthorized] != failuresAllowed || answers[http.StatusTooManyRequests] != 60-failuresAllowed {
		t.Fatalf("checked %d of 60 wrong codes, cap %d: %v", answers[http.StatusUnauthorized], failuresAllowed, answers)
	}
	a.from = "198.51.100.99:5000"
	has(t, a.post("/admin/login/code", "code", a.code(key)), http.StatusTooManyRequests, "Too many tries. Wait 15 minutes.")
}

func TestParallelWrongCodesAtSettingsStopAtTheCap(t *testing.T) {
	for _, path := range []string{"/admin/settings/backup", "/admin/settings/authenticator", "/admin/settings/password", "/admin/settings/connect"} {
		a := newApp(t)
		key, _ := a.setUp()
		a.provide()
		before := a.state().Admin
		answers := a.burst(path, 60, spread, "current", password, "code", "000000", "password", "a whole new password", "again", "a whole new password")
		if answers[http.StatusUnauthorized] != failuresAllowed || answers[http.StatusTooManyRequests] != 60-failuresAllowed {
			t.Fatalf("%s: checked %d of 60 wrong codes: %v", path, answers[http.StatusUnauthorized], answers)
		}
		after := a.state().Admin
		if !reflect.DeepEqual(after.Backup, before.Backup) || string(after.TOTP) != string(before.TOTP) || !reflect.DeepEqual(after.Password, before.Password) {
			t.Fatalf("%s: changed by wrong codes", path)
		}
		a.from = "198.51.100.99:5000"
		has(t, a.post(path, "current", password, "code", a.code(key), "password", "a whole new password", "again", "a whole new password"), http.StatusTooManyRequests, "Too many tries. Wait 15 minutes.")
	}
}

func TestChangingThePasswordNeedsACode(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	a.connect(key)
	if a.session().Via != "provider" {
		t.Fatal("not a provider session")
	}
	has(t, a.get("/admin/settings"), http.StatusOK, `id="code-password"`)
	before := a.state().Admin
	has(t, a.post("/admin/settings/password", "current", password, "password", "a whole new password", "again", "a whole new password"), http.StatusUnauthorized, "That did not match.")
	has(t, a.post("/admin/settings/password", "current", password, "code", "000000", "password", "a whole new password", "again", "a whole new password"), http.StatusUnauthorized, "That did not match.")
	if after := a.state().Admin; !reflect.DeepEqual(after.Password, before.Password) || after.Epoch != before.Epoch || a.failures() != 2 {
		t.Fatalf("the password changed without a code, or not counted: %d", a.failures())
	}
	a.now = a.now.Add(time.Minute)
	if r := a.post("/admin/settings/password", "current", password, "code", a.code(key), "password", "a whole new password", "again", "a whole new password"); r.Code != http.StatusSeeOther {
		t.Fatalf("%d %s", r.Code, r.Body.String())
	}
	if reflect.DeepEqual(a.state().Admin.Password, before.Password) {
		t.Fatal("the password did not change")
	}
}

func TestParallelWrongPasswordsStopAtTheLimit(t *testing.T) {
	sources := map[string]func(int) string{
		"one address": func(int) string { return "203.0.113.5:5000" },
		"one /64":     func(i int) string { return fmt.Sprintf("[2001:db8:7:8:%x::1]:5000", i+1) },
	}
	for name, from := range sources {
		for _, path := range []string{"/admin/login", "/admin/settings/backup", "/admin/settings/authenticator", "/admin/settings/password", "/admin/settings/connect", "/admin/settings/disconnect", "/admin/settings/local-off", "/admin/settings/local-on"} {
			a := newApp(t)
			key, _ := a.setUp()
			form := []string{"current", "wrong wrong wrong", "code", a.code(key), "password", "a whole new password", "again", "a whole new password"}
			switch path {
			case "/admin/login":
				signOut(a)
				form = []string{"username", "root.admin", "password", "wrong wrong wrong"}
			case "/admin/settings/local-off":
				a.provide()
				a.connect(key)
				a.again()
			case "/admin/settings/local-on":
				a.turnOff(key)
				a.again()
			default:
				a.provide()
				a.connect(key)
			}
			before := a.state().Admin
			answers := a.burst(path, 60, from, form...)
			if answers[http.StatusUnauthorized] != failuresAllowed || answers[http.StatusTooManyRequests] != 60-failuresAllowed {
				t.Fatalf("%s %s: hashed %d of 60 wrong passwords: %v", name, path, answers[http.StatusUnauthorized], answers)
			}
			if after := a.state().Admin; !reflect.DeepEqual(after, before) {
				t.Fatalf("%s %s: changed by wrong passwords", name, path)
			}
			right := slices.Clone(form)
			right[slices.Index(right, "wrong wrong wrong")] = password
			a.from = from(99)
			has(t, a.post(path, right...), http.StatusTooManyRequests, "Too many tries. Wait 15 minutes.")
		}
	}
}

func TestARightPasswordAfterNineWrongOnesStillWorks(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	signOut(a)
	for range 9 {
		has(t, a.post("/admin/login", "username", "root.admin", "password", "wrong wrong wrong"), http.StatusUnauthorized, "That did not match.")
	}
	has(t, a.post("/admin/login", "username", "root.admin", "password", password), http.StatusOK, "Authenticator Code")
	if a.failures() != 9 {
		t.Fatalf("a right password counted: %d", a.failures())
	}
	if r := a.post("/admin/login/code", "code", a.code(key)); r.Code != http.StatusSeeOther {
		t.Fatalf("code %d %s", r.Code, r.Body.String())
	}
	if a.failures() != 0 {
		t.Fatalf("a sign-in did not clear the address: %d", a.failures())
	}
	a.provide()
	a.connect(key)
	for _, path := range []string{"/admin/settings/backup", "/admin/settings/disconnect"} {
		for range 9 {
			has(t, a.post(path, "current", "wrong wrong wrong", "code", a.code(key)), http.StatusUnauthorized, "That did not match.")
		}
		a.now = a.now.Add(time.Minute)
		if r := a.post(path, "current", password, "code", a.code(key)); r.Code != http.StatusOK && r.Code != http.StatusSeeOther {
			t.Fatalf("%s: %d %s", path, r.Code, r.Body.String())
		}
		if a.failures() != 0 {
			t.Fatalf("%s: the address was not cleared: %d", path, a.failures())
		}
	}
}
