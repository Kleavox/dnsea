package web

import (
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kleavox/dnsea/internal/adguard"
	"github.com/Kleavox/dnsea/internal/store"
)

func lacks(t *testing.T, body string, parts ...string) {
	t.Helper()
	for _, part := range parts {
		if strings.Contains(body, part) {
			t.Fatalf("unexpected %q in %s", part, body)
		}
	}
}

func between(t *testing.T, body, from, to string) string {
	t.Helper()
	start := strings.Index(body, from)
	if start < 0 {
		t.Fatalf("no %q in %s", from, body)
	}
	rest := body[start:]
	end := strings.Index(rest, to)
	if end < 0 {
		t.Fatalf("no %q after %q", to, from)
	}
	return rest[:end]
}

func TestThePersonPageShowsTheAddressAsAQROnWhite(t *testing.T) {
	a := newApp(t)
	a.setUp()
	join(t, a)
	body := a.get("/").Body.String()
	card := between(t, body, "<h1>Your DNS Address</h1>", "</section>")
	if !regexp.MustCompile(`<div class="qr"><svg [^>]*aria-label="QR code"><path fill="currentColor" d="M`).MatchString(card) {
		t.Fatalf("no QR of the address in %s", card)
	}
	lacks(t, body, "style=")
	css, _ := static.ReadFile("static/app.css")
	rule := between(t, string(css), ".qr {", "}")
	if !strings.Contains(rule, "background: #ffffff") || !strings.Contains(rule, "color: #000000") {
		t.Fatalf("the QR is not dark on white: %s", rule)
	}
	a.dns.encryption = adguard.Encryption{}
	lacks(t, a.get("/").Body.String(), `class="qr"`)
}

func TestTheClientIDIsASmallSecondaryLine(t *testing.T) {
	a := newApp(t)
	a.setUp()
	join(t, a)
	id := a.state().People[0].ClientIDs[0]
	address := "https://q.example/dns-query/" + id
	has(t, a.get("/"), http.StatusOK,
		`<p class="meta">Client ID <code>`+id+`</code> <button type="button" class="quiet small" data-copy="`+id+`">Copy</button></p>`,
		`<button type="button" class="quiet" data-copy="`+address+`">Copy</button>`,
	)
}

func TestTheSetupStepsFoldPerDevice(t *testing.T) {
	a := newApp(t)
	a.setUp()
	join(t, a)
	body := a.get("/").Body.String()
	help := between(t, body, "<h2>Set It Up</h2>", "</section>")
	var summaries []string
	for _, found := range regexp.MustCompile(`<details class="device">\s*<summary>([^<]+)</summary>`).FindAllStringSubmatch(help, -1) {
		summaries = append(summaries, found[1])
	}
	if strings.Join(summaries, "|") != "Chrome and Edge|Firefox|Android|iPhone and iPad" {
		t.Fatalf("devices %v", summaries)
	}
	iphone := between(t, help, "<summary>iPhone and iPad</summary>", "</details>")
	if !strings.Contains(iphone, "Use an app that takes a DNS-over-HTTPS address") {
		t.Fatalf("iPhone: %s", iphone)
	}
	has(t, a.get("/"), http.StatusOK, "Every device of yours uses this one address. Lost a device", "can see the names")
	lacks(t, help, " open", "<ul>")
}

const privateDNSWarning = `<p class="note">This hostname carries your private address, so the network your phone is on can see it. The address in a browser is the private choice.</p>`

func dotReady() adguard.Encryption {
	return adguard.Encryption{Enabled: true, ServerName: "Q.Example", PortHTTPS: 443, PortDNSOverTLS: 853, DNSNames: []string{"dns.example", "*.q.example"}, ValidChain: true, NotAfter: "2027-03-01T00:00:00Z"}
}

func TestAndroidGetsAHostnameOnlyWhenAdGuardServesDoT(t *testing.T) {
	a := newApp(t)
	a.setUp()
	join(t, a)
	id := a.state().People[0].ClientIDs[0]
	host := id + ".q.example"
	line := "Settings, Network, Private DNS, then enter this hostname."
	android := func() string {
		return between(t, a.get("/").Body.String(), "<summary>Android</summary>", "</details>")
	}
	a.dns.encryption = dotReady()
	got := android()
	for _, part := range []string{line, `<code class="well">` + host + `</code>`, `data-copy="` + host + `"`, privateDNSWarning} {
		if !strings.Contains(got, part) {
			t.Fatalf("missing %q in %s", part, got)
		}
	}
	for name, change := range map[string]func(*adguard.Encryption){
		"encryption off":      func(e *adguard.Encryption) { e.Enabled = false },
		"DoT off":             func(e *adguard.Encryption) { e.PortDNSOverTLS = 0 },
		"DoT on another port": func(e *adguard.Encryption) { e.PortDNSOverTLS = 8853 },
		"no wildcard name":    func(e *adguard.Encryption) { e.DNSNames = []string{"dns.example"} },
		"an unverified chain": func(e *adguard.Encryption) { e.ValidChain = false },
		"an expired cert":     func(e *adguard.Encryption) { e.NotAfter = "2026-12-04T09:00:00Z" },
		"no expiry":           func(e *adguard.Encryption) { e.NotAfter = "" },
	} {
		encryption := dotReady()
		change(&encryption)
		a.dns.encryption = encryption
		got := android()
		if strings.Contains(got, host) || strings.Contains(got, line) || strings.Contains(got, "carries your private address") || !strings.Contains(got, "Use a browser or an app that takes a DNS-over-HTTPS address") {
			t.Fatalf("%s: %s", name, got)
		}
	}
	a.dns.encryption = dotReady()
	a.dns.encryption.ServerName = ""
	lacks(t, a.get("/").Body.String(), ".q.example", "Private DNS, then")
	a.dns.encryption = dotReady()
	a.dns.encryption.ServerName = "<b>x</b>"
	a.dns.encryption.DNSNames = []string{"*.<b>x</b>"}
	got = android()
	if strings.Contains(got, "<b>") || !strings.Contains(got, id+".&lt;b&gt;x&lt;/b&gt;") {
		t.Fatalf("the hostname is not escaped: %s", got)
	}
}

func TestTheSignInCardSaysWhatItIsFor(t *testing.T) {
	a := newApp(t)
	a.setUp()
	signOut(a)
	card := between(t, a.get("/").Body.String(), `<section class="card">`, "</section>")
	if !strings.Contains(card, "<h1>Sign In</h1>\n<p>A private DNS address for the people the admin invites.</p>") {
		t.Fatalf("card %s", card)
	}
	lacks(t, card, "<h1>dnsea</h1>", "Admin Sign-In")
}

const adminFooter = `<footer class="foot"><a href="/admin/login">Admin Sign-In</a></footer>`

func TestPublicPagesLinkTheAdminSignInInTheFooter(t *testing.T) {
	a := newApp(t)
	a.setUp()
	a.provide()
	link := a.inviteLink()
	for path, page := range map[string]string{"admin": a.get("/admin").Body.String(), "settings": a.get("/admin/settings").Body.String()} {
		lacks(t, page, adminFooter)
		if !strings.Contains(page, `<footer class="foot">dnsea 9.9.9</footer>`) {
			t.Fatalf("%s has no version footer", path)
		}
	}
	signOut(a)
	pages := map[string]string{
		"signin":  a.get("/").Body.String(),
		"invite":  a.get(link).Body.String(),
		"message": a.get("/invite/" + strings.Repeat("a", 32)).Body.String(),
	}
	a.post(link)
	a.provider.person.AuthTime = a.now
	a.callback()
	pages["person"] = a.get("/").Body.String()
	for name, body := range pages {
		if !strings.Contains(body, adminFooter) {
			t.Fatalf("%s has no admin footer: %s", name, body)
		}
		lacks(t, between(t, body, "<main", "</main>"), "/admin/login")
	}
	lacks(t, a.get("/admin/login").Body.String(), "<footer")
}

func TestTheLoginPutsTheProviderFirstWhenLinked(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	signOut(a)
	local := a.get("/admin/login").Body.String()
	lacks(t, local, `class="or"`, "/admin/login/provider")
	if !strings.Contains(local, "<button type=\"submit\">Next</button>") {
		t.Fatalf("local only: %s", local)
	}
	a.signInLocally(key)
	a.connect(key)
	signOut(a)
	body := a.get("/admin/login").Body.String()
	provider := strings.Index(body, `<form method="post" action="/admin/login/provider" class="form"><button type="submit">Sign In with Acme</button></form>`)
	or := strings.Index(body, `<p class="or">Or</p>`)
	form := strings.Index(body, `<form method="post" action="/admin/login" class="form">`)
	if provider < 0 || or < provider || form < or {
		t.Fatalf("order %d %d %d in %s", provider, or, form, body)
	}
	has(t, a.get("/admin/login"), http.StatusOK, `<button type="submit" class="quiet">Next</button>`)
}

func TestTheInviteFormFoldsWhenThereAreInvites(t *testing.T) {
	a := newApp(t)
	a.setUp()
	opened := `<details class="fold" open>`
	has(t, a.get("/admin"), http.StatusOK, opened, "<summary>New Invite</summary>")
	r := a.post("/admin/invites", "note", "Mum")
	has(t, r, http.StatusOK, opened)
	page := a.get("/admin").Body.String()
	if !strings.Contains(page, `<details class="fold">`) {
		t.Fatalf("not folded: %s", page)
	}
	lacks(t, page, opened)
	has(t, a.post("/admin/invites", "email", "iris@gmail"), http.StatusBadRequest, opened)
	has(t, a.post("/admin/invites", "lasts", "bogus"), http.StatusBadRequest, opened)
}

func TestEveryPersonRowHasOneLayout(t *testing.T) {
	a := newApp(t)
	a.setUp()
	join(t, a)
	joined := `<span>Joined <time data-local datetime="2026-12-04T09:01:00Z">4 Dec 2026</time></span>`
	has(t, a.get("/admin"), http.StatusOK,
		`<div class="what stack">`+"\n"+`<span class="name">Alice</span>`+"\n"+`<span class="sub"><span>alice@example.com</span><span>Mum</span><span>Active</span>`+joined+`</span>`,
		`aria-label="Actions for Alice, alice@example.com"`,
	)
	css, _ := static.ReadFile("static/app.css")
	if !strings.Contains(string(css), ".sub > span::before {") || strings.Contains(string(css), ".sub > :not(:last-child)::after") {
		t.Fatal("the separators can end a line")
	}
	if err := a.server.Service.Store.Update(func(state *store.State) error {
		state.People[0].Name, state.People[0].Note = "", ""
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	has(t, a.get("/admin"), http.StatusOK,
		`<span class="name">alice@example.com</span>`+"\n"+`<span class="sub"><span>Active</span>`+joined+`</span>`,
		`aria-label="Actions for alice@example.com"`,
	)
}

func TestOnlyRevokedShowsAsAPill(t *testing.T) {
	a := newApp(t)
	a.setUp()
	join(t, a)
	lacks(t, a.get("/admin").Body.String(), `class="status`)
	a.post("/admin/people/" + a.state().People[0].ID + "/revoke")
	has(t, a.get("/admin"), http.StatusOK, `<span><span class="status">Revoked</span></span>`)
	css, _ := static.ReadFile("static/app.css")
	rule := between(t, string(css), ".status {\n  border", "}")
	if !strings.Contains(rule, "background: var(--problem)") || !strings.Contains(rule, "color: var(--danger)") {
		t.Fatalf("the pill is not danger on problem: %s", rule)
	}
}

func TestTheDurationIsThreeSegments(t *testing.T) {
	a := newApp(t)
	a.setUp()
	body := a.get("/admin").Body.String()
	lacks(t, body, "<select", "<option")
	if got := len(regexp.MustCompile(`<input type="radio" name="lasts"`).FindAllString(body, -1)); got != 3 {
		t.Fatalf("%d radios", got)
	}
	css, _ := static.ReadFile("static/app.css")
	if !strings.Contains(string(css), ".segmented input:focus-visible + span {\n  outline: 2px solid var(--accent);") {
		t.Fatal("no visible focus on the segments")
	}
	a.post("/admin/invites", "lasts", "1h")
	if invites := a.state().Invites; len(invites) != 1 || !invites[0].Expires.Equal(a.now.Add(time.Hour)) {
		t.Fatalf("invites %#v", invites)
	}
}

func TestANewInviteLinkHasAQRAndAShareButton(t *testing.T) {
	a := newApp(t)
	a.setUp()
	body := a.post("/admin/invites", "note", "Mum").Body.String()
	link := regexp.MustCompile(regexp.QuoteMeta(origin) + `/invite/[0-9a-f]{32}`).FindString(body)
	notice := between(t, body, `<div class="notice" role="status">`, "</div>\n</div>")
	if !strings.Contains(notice, `<button type="button" class="quiet" data-share="`+link+`" hidden>Share</button>`) || !strings.Contains(notice, `<div class="qr"><svg`) {
		t.Fatalf("notice %s", body)
	}
	lacks(t, a.get("/admin").Body.String(), "data-share", `class="qr"`)
	script, _ := static.ReadFile("static/app.js")
	for _, part := range []string{`typeof navigator.share === "function"`, `querySelectorAll("[data-share]")`, "sharer.hidden = false"} {
		if !strings.Contains(string(script), part) {
			t.Fatalf("app.js lacks %q", part)
		}
	}
}

func TestAnEmptyInviteListSaysSo(t *testing.T) {
	a := newApp(t)
	a.setUp()
	has(t, a.get("/admin"), http.StatusOK, `<p class="empty">No open invites.</p>`)
	a.invite("note", "Mum")
	lacks(t, a.get("/admin").Body.String(), "No open invites.")
}

func TestSettingsListTheirCardsAtTheTop(t *testing.T) {
	a := newApp(t)
	a.setUp()
	body := a.get("/admin/settings").Body.String()
	nav := between(t, body, `<nav class="contents" aria-label="Contents">`, "</nav>")
	for _, id := range []string{"status", "provider", "admin-sign-in", "password", "authenticator", "backup-codes", "sessions"} {
		if !strings.Contains(nav, `<a href="#`+id+`">`) {
			t.Fatalf("no link to %s in %s", id, nav)
		}
		if got := strings.Count(body, `id="`+id+`"`); got != 1 {
			t.Fatalf("%d elements with id %s", got, id)
		}
		if !strings.Contains(body, `<section class="card" id="`+id+`">`) {
			t.Fatalf("%s is not a card", id)
		}
	}
	has(t, a.get("/admin/settings"), http.StatusOK, `<label for="new-password">New Password</label>`+"\n"+`<input id="new-password" name="password"`)
}

func TestTheSignInCardIsSplitInTwo(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	body := a.get("/admin/settings").Body.String()
	admin := between(t, body, `<section class="card" id="admin-sign-in">`, "</section>")
	if !strings.Contains(admin, `<p class="hint">Save a provider first.</p>`) {
		t.Fatalf("admin sign-in without a provider: %s", admin)
	}
	a.provide()
	body = a.get("/admin/settings").Body.String()
	provider := between(t, body, `<section class="card" id="provider">`, "</section>")
	admin = between(t, body, `<section class="card" id="admin-sign-in">`, "</section>")
	for _, part := range []string{"<h2>Provider</h2>", origin + "/auth/callback", origin + backchannelPath, `action="/admin/settings/provider"`, `name="issuer"`, `name="client_id"`, `name="client_secret"`, `name="name"`, `<button type="submit">Save</button>`} {
		if !strings.Contains(provider, part) {
			t.Fatalf("provider lacks %q", part)
		}
	}
	for _, part := range []string{"<h2>Admin Sign-In</h2>", "In Use: <strong>Local Only</strong>", `action="/admin/settings/connect"`} {
		if !strings.Contains(admin, part) {
			t.Fatalf("admin sign-in lacks %q", part)
		}
	}
	lacks(t, provider, "/admin/settings/connect")
	lacks(t, admin, "/admin/settings/provider")
	a.connect(key)
	admin = between(t, a.get("/admin/settings").Body.String(), `<section class="card" id="admin-sign-in">`, "</section>")
	for _, part := range []string{`action="/admin/settings/disconnect"`, `action="/admin/settings/local-off"`, "Turn Off Local Sign-In"} {
		if !strings.Contains(admin, part) {
			t.Fatalf("admin sign-in lacks %q", part)
		}
	}
}

func TestStatusShowsADotAndWordsAndTheVersionMovesToTheFooter(t *testing.T) {
	a := newApp(t)
	a.setUp()
	status := between(t, a.get("/admin/settings").Body.String(), `<section class="card" id="status">`, "</section>")
	if !strings.Contains(status, `<p class="health"><span class="dot"></span>AdGuard Connected</p>`) {
		t.Fatalf("status %s", status)
	}
	lacks(t, status, "9.9.9", "Not Answering")
	a.dns.tlsErr = errors.New("down")
	status = between(t, a.get("/admin/settings").Body.String(), `<section class="card" id="status">`, "</section>")
	if !strings.Contains(status, `<p class="health"><span class="dot down"></span>AdGuard Not Answering</p>`) {
		t.Fatalf("status %s", status)
	}
	has(t, a.get("/admin"), http.StatusOK, `<footer class="foot">dnsea 9.9.9</footer>`)
}

func TestSignOutEverywhereAsksFirstAndWorksWithoutScript(t *testing.T) {
	a := newApp(t)
	a.setUp()
	body := a.get("/admin/settings").Body.String()
	if strings.Count(body, `action="/admin/settings/signout"`) != 1 {
		t.Fatal("more than one sign-out form")
	}
	form := between(t, body, `<form method="post" action="/admin/settings/signout">`, "</form>")
	dialog := between(t, form, `<dialog id="signout-everywhere">`, "</dialog>")
	if !strings.Contains(dialog, `<button type="button" class="quiet" data-close>Cancel</button><button type="submit" class="danger">Sign Out Everywhere</button>`) {
		t.Fatalf("dialog %s", dialog)
	}
	if !strings.Contains(form, `<button type="submit" class="danger" data-confirm="signout-everywhere">Sign Out Everywhere</button>`) {
		t.Fatalf("without script the button does not submit: %s", form)
	}
	script, _ := static.ReadFile("static/app.js")
	for _, part := range []string{`closest("[data-confirm]")`, "event.preventDefault();", "dialog.showModal();"} {
		if !strings.Contains(string(script), part) {
			t.Fatalf("app.js lacks %q", part)
		}
	}
}

var inputTag = regexp.MustCompile(`<input [^>]*>`)

func TestEveryFieldTellsPasswordManagersWhatItIs(t *testing.T) {
	source, err := templates.ReadFile("templates/pages.html")
	if err != nil {
		t.Fatal(err)
	}
	attr := func(tag, name string) string {
		found := regexp.MustCompile(`\s` + name + `="([^"]*)"`).FindStringSubmatch(tag)
		if found == nil {
			return ""
		}
		return found[1]
	}
	numeric := 0
	for _, block := range strings.Split(string(source), "{{define ")[1:] {
		view, _, _ := strings.Cut(block, "}}")
		for _, tag := range inputTag.FindAllString(block, -1) {
			name, kind, complete := attr(tag, "name"), attr(tag, "type"), attr(tag, "autocomplete")
			want := ""
			switch {
			case name == "code":
				want = "one-time-code"
				if attr(tag, "inputmode") == "numeric" {
					numeric++
					if view != `"view-authenticator"` {
						t.Errorf("%s: a code field that takes letters is numeric: %s", view, tag)
					}
				}
			case name == "username":
				want = "username"
			case name == "current":
				want = "current-password"
			case kind == "password" && name == "password" && view == `"view-login"`:
				want = "current-password"
			case kind == "password" && (name == "password" || name == "again"):
				want = "new-password"
			}
			if want != "" && complete != want {
				t.Errorf("%s: %s wants autocomplete %q", view, tag, want)
			}
		}
	}
	if numeric != 1 {
		t.Fatalf("%d numeric code fields, want the authenticator's one", numeric)
	}
}

func TestAnExpiredSignInLeadsBackToWhereItStarted(t *testing.T) {
	a := newApp(t)
	key, _ := a.setUp()
	a.provide()
	a.post("/auth/signin")
	a.jar[signinCookie] = a.server.sealCookie(sealed{Purpose: "person", State: "other", Expires: a.now.Add(time.Minute).Unix()}, signinCookie)
	r := a.callback()
	has(t, r, http.StatusBadRequest, "This Sign-In Has Expired", `<p class="actions start"><a class="button" href="/">Start Again</a></p>`)
	lacks(t, r.Body.String(), "Back to dnsea")
	for purpose, back := range map[string]string{"admin": "/admin/login", "link": "/admin/settings", "fresh": "/admin/settings"} {
		a.jar[signinCookie] = a.server.sealCookie(sealed{Purpose: purpose, State: "s", Expires: a.now.Add(time.Minute).Unix()}, signinCookie)
		has(t, a.get("/auth/callback?code=good&state=other"), http.StatusBadRequest, `<a class="button" href="`+back+`">Start Again</a><a class="button quiet" href="/">Back to dnsea</a>`)
	}
	a.post("/admin/settings/connect", "current", password, "code", a.code(key))
	delete(a.jar, adminCookie)
	a.provider.person.AuthTime = a.now
	has(t, a.callback(), http.StatusBadRequest, `href="/admin/settings">Start Again</a>`)
	has(t, a.get("/invite/"+strings.Repeat("a", 32)), http.StatusNotFound, `<p class="actions start"><a class="button" href="/">Back to dnsea</a></p>`)
	a.signInLocally(key)
	code := a.invite("note", "Mum")
	signOut(a)
	a.post("/invite/" + code)
	flow := a.flow()
	flow.State = "s"
	a.jar[signinCookie] = a.server.sealCookie(flow, signinCookie)
	has(t, a.get("/auth/callback?code=good&state=other"), http.StatusBadRequest, `<a class="button" href="/invite/`+code+`">Start Again</a><a class="button quiet" href="/">Back to dnsea</a>`)
}

func TestTheVersionIsOnlyForASignedInAdmin(t *testing.T) {
	a := newApp(t)
	pages := map[string]string{"setup": a.get("/setup").Body.String()}
	r := a.post("/setup", "code", a.setupCode(), "username", "Root.Admin", "password", password, "again", password)
	pages["authenticator"] = r.Body.String()
	pages["codes"] = a.post("/setup/authenticator", "code", a.code(a.key(r))).Body.String()
	a.now = a.now.Add(time.Minute)
	pages["admin"] = a.get("/admin").Body.String()
	signOut(a)
	pages["login"] = a.get("/admin/login").Body.String()
	pages["signin"] = a.get("/").Body.String()
	for name, body := range pages {
		shown := strings.Contains(body, "9.9.9")
		if shown != (name == "codes" || name == "admin") {
			t.Errorf("%s shows the version: %v", name, shown)
		}
	}
}

func TestTheTideIsServedLikeTheFavicon(t *testing.T) {
	a := newApp(t)
	favicon := a.get("/static/favicon.svg")
	tide := a.get("/static/tide.svg")
	has(t, tide, http.StatusOK, "<svg")
	if tide.Body.Len() > 1024 {
		t.Fatalf("tide is %d bytes", tide.Body.Len())
	}
	for name := range favicon.Header() {
		if name == "Content-Length" || name == "Last-Modified" || name == "Etag" {
			continue
		}
		if got, want := tide.Header().Values(name), favicon.Header().Values(name); !slices.Equal(got, want) {
			t.Fatalf("%s is %q, the favicon's %q", name, got, want)
		}
	}
	if len(tide.Header()) != len(favicon.Header()) {
		t.Fatalf("tide headers %v, favicon headers %v", tide.Header(), favicon.Header())
	}
	if tide.Header().Get("Cache-Control") != "" {
		t.Fatalf("tide cache %q", tide.Header().Get("Cache-Control"))
	}
	css, err := static.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, found := range regexp.MustCompile(`url\("([^"]+)"\)`).FindAllStringSubmatch(string(css), -1) {
		if r := a.get(found[1]); r.Code != http.StatusOK {
			t.Fatalf("%s answers %d", found[1], r.Code)
		}
	}
}

func TestEachPageTakesItsLayout(t *testing.T) {
	a := newApp(t)
	layout := func(body string) string {
		return strings.TrimPrefix(between(t, body, `<main class="`, `">`), `<main class="`)
	}
	if got := layout(a.get("/setup").Body.String()); got != "single" {
		t.Fatalf("setup is %q", got)
	}
	a.setUp()
	a.provide()
	link := a.inviteLink()
	if got := layout(a.get("/admin").Body.String()); got != "wide people" {
		t.Fatalf("people is %q", got)
	}
	if got := layout(a.get("/admin/settings").Body.String()); got != "wide settings" {
		t.Fatalf("settings is %q", got)
	}
	if got := layout(a.get(link).Body.String()); got != "single" {
		t.Fatalf("invite is %q", got)
	}
	if got := layout(a.get("/invite/" + strings.Repeat("a", 32)).Body.String()); got != "single" {
		t.Fatalf("message is %q", got)
	}
	a.post(link)
	a.provider.person.AuthTime = a.now
	a.callback()
	if got := layout(a.get("/").Body.String()); got != "wide person" {
		t.Fatalf("person is %q", got)
	}
	encryption := a.dns.encryption
	a.dns.encryption = adguard.Encryption{}
	if got := layout(a.get("/").Body.String()); got != "single" {
		t.Fatalf("person with no address is %q", got)
	}
	a.dns.encryption = encryption
	person := a.state().People[0]
	a.post("/admin/people/" + person.ID + "/revoke")
	if body := a.get("/").Body.String(); !strings.Contains(body, "No Access") || layout(body) != "single" {
		t.Fatalf("no access is %q", layout(body))
	}
}

func TestEmptyPeopleStackInOneColumn(t *testing.T) {
	css, err := static.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`main\.people:has\(>\s*section:first-of-type\s*>\s*\.empty\)\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*35rem\);`).MatchString(string(css)) {
		t.Fatal("no one-column rule for an empty People")
	}
	a := newApp(t)
	a.setUp()
	body := a.get("/admin").Body.String()
	people := between(t, body, "<section", "</section>")
	if !strings.Contains(people, `<p class="empty">Nobody yet. Make an invite to add someone.</p>`) || strings.Contains(people, "Invites") {
		t.Fatalf("the first section is not an empty People: %s", people)
	}
}

func TestTheSettingsListSpansEveryCard(t *testing.T) {
	css, err := static.ReadFile("static/app.css")
	if err != nil {
		t.Fatal(err)
	}
	found := regexp.MustCompile(`main\.settings > \.contents \{[^}]*grid-row: span (\d+);`).FindStringSubmatch(string(css))
	if found == nil {
		t.Fatal("no span on the settings list")
	}
	a := newApp(t)
	a.setUp()
	cards := strings.Count(a.get("/admin/settings").Body.String(), `<section class="card"`)
	if found[1] != strconv.Itoa(cards) {
		t.Fatalf("the list spans %s rows for %d cards", found[1], cards)
	}
}
