package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

var (
	rsaKey, _ = rsa.GenerateKey(rand.Reader, 2048)
	ecKey, _  = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now       = time.Unix(1_800_000_000, 0)
)

func b64(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

func sign(t *testing.T, alg, kid string, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid, "typ": "JWT"})
	body, _ := json.Marshal(claims)
	input := b64(header) + "." + b64(body)
	sum := sha256.Sum256([]byte(input))
	var signature []byte
	switch alg {
	case "RS256":
		signature, _ = rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, sum[:])
	case "ES256":
		r, s, _ := ecdsa.Sign(rand.Reader, ecKey, sum[:])
		signature = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	case "HS256":
		mac := hmac.New(sha256.New, []byte("secret"))
		mac.Write([]byte(input))
		signature = mac.Sum(nil)
	}
	return input + "." + b64(signature)
}

type fake struct {
	server  *httptest.Server
	issuer  string
	token   string
	form    url.Values
	user    string
	pass    string
	answer  int
	jwksHit int
	metaHit int
	iss     bool
	logout  bool
	rotated bool
}

func newFake(t *testing.T) *fake {
	f := &fake{answer: http.StatusOK}
	mux := http.NewServeMux()
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	f.issuer = f.server.URL
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		f.metaHit++
		w.WriteHeader(f.answer)
		meta := map[string]any{
			"issuer":                 f.issuer,
			"authorization_endpoint": f.server.URL + "/authorize?tenant=a",
			"token_endpoint":         f.server.URL + "/token",
			"jwks_uri":               f.server.URL + "/jwks",
		}
		if f.iss {
			meta["authorization_response_iss_parameter_supported"] = true
		}
		if f.logout {
			meta["backchannel_logout_supported"] = true
		}
		json.NewEncoder(w).Encode(meta)
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		f.jwksHit++
		rsaKid := "r1"
		if f.rotated {
			rsaKid = "r2"
		}
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{
			{"kty": "RSA", "kid": rsaKid, "n": b64(rsaKey.N.Bytes()), "e": b64(big.NewInt(int64(rsaKey.E)).Bytes())},
			{"kty": "EC", "kid": "e1", "crv": "P-256", "x": b64(ecKey.X.FillBytes(make([]byte, 32))), "y": b64(ecKey.Y.FillBytes(make([]byte, 32)))},
		}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.form = r.PostForm
		f.user, f.pass, _ = r.BasicAuth()
		json.NewEncoder(w).Encode(map[string]string{"id_token": f.token, "access_token": "x"})
	})
	return f
}

func (f *fake) provider() *Provider {
	p := New(f.issuer, "client 1", "s3cr+t", "https://dns.example/auth/callback")
	p.Now = func() time.Time { return now }
	return p
}

func (f *fake) claims() map[string]any {
	return map[string]any{
		"iss": f.issuer, "aud": "client 1", "sub": "person-1", "nonce": "n1",
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(),
		"email": "Mum@Example.com", "email_verified": true, "name": " Mum ", "preferred_username": "mum",
	}
}

func TestRS256AndES256TokensAreAccepted(t *testing.T) {
	f := newFake(t)
	for _, signed := range []struct{ alg, kid string }{{"RS256", "r1"}, {"ES256", "e1"}} {
		f.token = sign(t, signed.alg, signed.kid, f.claims())
		person, err := f.provider().Exchange(context.Background(), "code-1", "verifier-1", "n1")
		if err != nil || person != (Person{Sub: "person-1", Email: "Mum@Example.com", Name: "Mum"}) {
			t.Fatalf("%s: got %+v, %v", signed.alg, person, err)
		}
	}
	if f.form.Get("grant_type") != "authorization_code" || f.form.Get("code") != "code-1" || f.form.Get("code_verifier") != "verifier-1" || f.form.Get("redirect_uri") != "https://dns.example/auth/callback" {
		t.Fatalf("token form %v", f.form)
	}
	if f.user != "client%201" || f.pass != "s3cr%2Bt" {
		t.Fatalf("basic auth %q %q", f.user, f.pass)
	}
}

func TestBadTokensAreRefused(t *testing.T) {
	f := newFake(t)
	cases := map[string]func() string{
		"none":         func() string { return sign(t, "none", "r1", f.claims()) },
		"HS256":        func() string { return sign(t, "HS256", "r1", f.claims()) },
		"alg mismatch": func() string { return sign(t, "ES256", "r1", f.claims()) },
		"unknown kid":  func() string { return sign(t, "RS256", "r9", f.claims()) },
		"wrong issuer": func() string { c := f.claims(); c["iss"] = "https://other"; return sign(t, "RS256", "r1", c) },
		"wrong aud":    func() string { c := f.claims(); c["aud"] = []string{"other"}; return sign(t, "RS256", "r1", c) },
		"wrong nonce":  func() string { c := f.claims(); c["nonce"] = "n2"; return sign(t, "RS256", "r1", c) },
		"expired": func() string {
			c := f.claims()
			c["exp"] = now.Add(-2 * time.Minute).Unix()
			return sign(t, "RS256", "r1", c)
		},
		"no exp": func() string { c := f.claims(); delete(c, "exp"); return sign(t, "RS256", "r1", c) },
		"no iat": func() string { c := f.claims(); delete(c, "iat"); return sign(t, "RS256", "r1", c) },
		"future iat": func() string {
			c := f.claims()
			c["iat"] = now.Add(5 * time.Minute).Unix()
			return sign(t, "RS256", "r1", c)
		},
		"empty sub":     func() string { c := f.claims(); c["sub"] = " "; return sign(t, "RS256", "r1", c) },
		"bad signature": func() string { s := sign(t, "RS256", "r1", f.claims()); return s[:len(s)-4] + "AAAA" },
		"two parts":     func() string { return "a.b" },
		"garbage":       func() string { return "!!.??.##" },
	}
	for name, token := range cases {
		f.token = token()
		if _, err := f.provider().Exchange(context.Background(), "c", "v", "n1"); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestAnUnverifiedEmailIsDroppedAndTheNameFallsBack(t *testing.T) {
	f := newFake(t)
	c := f.claims()
	c["email_verified"] = false
	delete(c, "name")
	f.token = sign(t, "RS256", "r1", c)
	person, err := f.provider().Exchange(context.Background(), "c", "v", "n1")
	if err != nil || person.Email != "" || person.Name != "mum" {
		t.Fatalf("got %+v, %v", person, err)
	}
}

func TestAVerifiedEmailIsTrimmedButNeverFolded(t *testing.T) {
	f := newFake(t)
	for _, claim := range []string{"İris@gmail.com", "Kris@gmail.com", "Iris@Gmail.COM"} {
		c := f.claims()
		c["email"] = "  " + claim + " "
		f.token = sign(t, "RS256", "r1", c)
		person, err := f.provider().Exchange(context.Background(), "c", "v", "n1")
		if err != nil || person.Email != claim {
			t.Fatalf("%q: got %q, %v", claim, person.Email, err)
		}
		if person.Email == "iris@gmail.com" || person.Email == "kris@gmail.com" {
			t.Fatalf("%q was folded to %q", claim, person.Email)
		}
	}
}

func TestDiscoveryMustNameTheSameIssuer(t *testing.T) {
	f := newFake(t)
	f.issuer = "https://elsewhere.example"
	p := New(f.server.URL, "c", "s", "https://dns.example/auth/callback")
	if _, err := p.Discover(context.Background()); err == nil {
		t.Fatal("another issuer was accepted")
	}
	f.issuer, f.answer = f.server.URL, http.StatusInternalServerError
	if _, err := New(f.server.URL, "c", "s", "r").Discover(context.Background()); err == nil {
		t.Fatal("a failing discovery was accepted")
	}
}

func TestTheAuthorizeURLKeepsItsQueryAndAsksForPKCE(t *testing.T) {
	f := newFake(t)
	address, err := f.provider().AuthorizeURL(context.Background(), "st", "nc", Challenge("verifier"), false)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _ := url.Parse(address)
	q := parsed.Query()
	for name, want := range map[string]string{
		"tenant": "a", "client_id": "client 1", "redirect_uri": "https://dns.example/auth/callback", "response_type": "code",
		"scope": "openid email profile", "state": "st", "nonce": "nc", "code_challenge_method": "S256",
		"code_challenge": "iMnq5o6zALKXGivsnlom_0F5_WYda32GHkxlV7mq7hQ",
	} {
		if q.Get(name) != want {
			t.Errorf("%s = %q, want %q", name, q.Get(name), want)
		}
	}
}

func TestAShortRSAKeyIsRefusedEvenWhenPadded(t *testing.T) {
	short, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	e := b64(big.NewInt(int64(short.E)).Bytes())
	padded := short.N.FillBytes(make([]byte, 256))
	if key := (jwk{Kty: "RSA", N: b64(padded), E: e}).public(); key != nil {
		t.Fatal("a 1024-bit modulus padded to 256 bytes was accepted")
	}
	full := jwk{Kty: "RSA", N: b64(rsaKey.N.Bytes()), E: b64(big.NewInt(int64(rsaKey.E)).Bytes())}
	if full.public() == nil {
		t.Fatal("a 2048-bit key was refused")
	}
}

func TestAnUnknownKidFetchesTheKeysAtMostOnceAMinute(t *testing.T) {
	f := newFake(t)
	p := f.provider()
	f.token = sign(t, "RS256", "r9", f.claims())
	p.Exchange(context.Background(), "c", "v", "n1")
	p.Exchange(context.Background(), "c", "v", "n1")
	if f.jwksHit != 1 {
		t.Fatalf("keys fetched %d times", f.jwksHit)
	}
}

func TestRandomValuesDiffer(t *testing.T) {
	if a, b := Random(), Random(); a == b || len(a) != 43 {
		t.Fatal("random values")
	}
}

func TestAFreshSignInAsksForLoginAndMaxAgeZero(t *testing.T) {
	f := newFake(t)
	for _, fresh := range []bool{true, false} {
		address, err := f.provider().AuthorizeURL(context.Background(), "st", "nc", Challenge("verifier"), fresh)
		if err != nil {
			t.Fatal(err)
		}
		parsed, _ := url.Parse(address)
		q := parsed.Query()
		if q.Get("tenant") != "a" {
			t.Errorf("fresh %v: tenant %q", fresh, q.Get("tenant"))
		}
		if fresh && (q.Get("prompt") != "login" || q.Get("max_age") != "0") {
			t.Errorf("fresh: %v", q)
		}
		if !fresh && (q.Has("prompt") || q.Has("max_age")) {
			t.Errorf("not fresh: %v", q)
		}
	}
}

func TestAuthTimeAndSidAreRead(t *testing.T) {
	f := newFake(t)
	c := f.claims()
	c["auth_time"] = now.Add(-30 * time.Second).Unix()
	c["sid"] = "s1"
	f.token = sign(t, "RS256", "r1", c)
	person, err := f.provider().Exchange(context.Background(), "c", "v", "n1")
	if err != nil || !person.AuthTime.Equal(now.Add(-30*time.Second)) || person.SID != "s1" {
		t.Fatalf("got %+v, %v", person, err)
	}
	f.token = sign(t, "RS256", "r1", f.claims())
	person, err = f.provider().Exchange(context.Background(), "c", "v", "n1")
	if err != nil || !person.AuthTime.IsZero() || person.SID != "" {
		t.Fatalf("without: got %+v, %v", person, err)
	}
}

func TestTheIssParameterIsCheckedWhenAdvertised(t *testing.T) {
	f := newFake(t)
	for _, advertised := range []bool{true, false} {
		f.iss = advertised
		p := f.provider()
		for iss, want := range map[string]error{"": ErrIssuer, "https://evil": ErrIssuer, f.issuer: nil} {
			if !advertised && iss == "" {
				want = nil
			}
			if err := p.CheckIssuer(context.Background(), iss); !errors.Is(err, want) {
				t.Errorf("advertised %v, iss %q: got %v, want %v", advertised, iss, err, want)
			}
		}
	}
}

func TestAzpIsRequiredForSeveralAudiences(t *testing.T) {
	f := newFake(t)
	for azp, ok := range map[string]bool{"": false, "other": false, "client 1": true} {
		c := f.claims()
		c["aud"] = []string{"client 1", "other"}
		if azp != "" {
			c["azp"] = azp
		}
		f.token = sign(t, "RS256", "r1", c)
		_, err := f.provider().Exchange(context.Background(), "c", "v", "n1")
		if ok && err != nil || !ok && !errors.Is(err, ErrDenied) {
			t.Errorf("azp %q: got %v", azp, err)
		}
	}
	c := f.claims()
	c["azp"] = "other"
	f.token = sign(t, "RS256", "r1", c)
	if _, err := f.provider().Exchange(context.Background(), "c", "v", "n1"); !errors.Is(err, ErrDenied) {
		t.Errorf("one audience, another azp: got %v", err)
	}
}

func TestFeaturesComeFromDiscovery(t *testing.T) {
	f := newFake(t)
	features, err := f.provider().Discover(context.Background())
	if err != nil || features != (Features{}) {
		t.Fatalf("absent: got %+v, %v", features, err)
	}
	f.iss, f.logout = true, true
	features, err = f.provider().Discover(context.Background())
	if err != nil || features != (Features{IssParameter: true, BackchannelLogout: true}) {
		t.Fatalf("advertised: got %+v, %v", features, err)
	}
}

func (f *fake) logoutClaims() map[string]any {
	return map[string]any{
		"iss": f.issuer, "aud": "client 1", "iat": now.Unix(), "exp": now.Add(2 * time.Minute).Unix(), "jti": "j1", "sub": "person-1", "sid": "s1",
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	}
}

func TestALogoutTokenIsChecked(t *testing.T) {
	f := newFake(t)
	for _, signed := range []struct{ alg, kid string }{{"RS256", "r1"}, {"ES256", "e1"}} {
		got, err := f.provider().Logout(context.Background(), sign(t, signed.alg, signed.kid, f.logoutClaims()))
		if err != nil || got != (Logout{Sub: "person-1", SID: "s1", JTI: "j1"}) {
			t.Fatalf("%s: got %+v, %v", signed.alg, got, err)
		}
	}
	accepted := map[string]func(map[string]any){
		"sid alone":        func(c map[string]any) { delete(c, "sub") },
		"sub alone":        func(c map[string]any) { delete(c, "sid") },
		"exp in the skew":  func(c map[string]any) { c["exp"] = now.Add(-30 * time.Second).Unix() },
		"typ ignored":      func(c map[string]any) {},
		"several, azp":     func(c map[string]any) { c["aud"] = []string{"client 1", "other"}; c["azp"] = "client 1" },
		"iat four minutes": func(c map[string]any) { c["iat"] = now.Add(-4 * time.Minute).Unix() },
	}
	for name, change := range accepted {
		c := f.logoutClaims()
		change(c)
		if _, err := f.provider().Logout(context.Background(), sign(t, "RS256", "r1", c)); err != nil {
			t.Errorf("%s: got %v", name, err)
		}
	}
	changed := func(change func(map[string]any)) string {
		c := f.logoutClaims()
		change(c)
		return sign(t, "RS256", "r1", c)
	}
	refused := map[string]func() string{
		"bad signature": func() string { s := sign(t, "RS256", "r1", f.logoutClaims()); return s[:len(s)-4] + "AAAA" },
		"HS256":         func() string { return sign(t, "HS256", "r1", f.logoutClaims()) },
		"none":          func() string { return sign(t, "none", "r1", f.logoutClaims()) },
		"alg mismatch":  func() string { return sign(t, "ES256", "r1", f.logoutClaims()) },
		"other iss":     func() string { return changed(func(c map[string]any) { c["iss"] = "https://other" }) },
		"other aud":     func() string { return changed(func(c map[string]any) { c["aud"] = "other" }) },
		"no events":     func() string { return changed(func(c map[string]any) { delete(c, "events") }) },
		"other event": func() string {
			return changed(func(c map[string]any) { c["events"] = map[string]any{"http://example/other": map[string]any{}} })
		},
		"event not an object": func() string {
			return changed(func(c map[string]any) {
				c["events"] = map[string]any{"http://schemas.openid.net/event/backchannel-logout": "yes"}
			})
		},
		"a nonce":        func() string { return changed(func(c map[string]any) { c["nonce"] = "n1" }) },
		"an empty nonce": func() string { return changed(func(c map[string]any) { c["nonce"] = "" }) },
		"a null nonce":   func() string { return changed(func(c map[string]any) { c["nonce"] = nil }) },
		"no exp":         func() string { return changed(func(c map[string]any) { delete(c, "exp") }) },
		"neither sub nor sid": func() string {
			return changed(func(c map[string]any) { delete(c, "sub"); delete(c, "sid") })
		},
		"no jti":         func() string { return changed(func(c map[string]any) { delete(c, "jti") }) },
		"no iat":         func() string { return changed(func(c map[string]any) { delete(c, "iat") }) },
		"stale iat":      func() string { return changed(func(c map[string]any) { c["iat"] = now.Add(-6 * time.Minute).Unix() }) },
		"future iat":     func() string { return changed(func(c map[string]any) { c["iat"] = now.Add(2 * time.Minute).Unix() }) },
		"exp past":       func() string { return changed(func(c map[string]any) { c["exp"] = now.Add(-2 * time.Minute).Unix() }) },
		"several no azp": func() string { return changed(func(c map[string]any) { c["aud"] = []string{"client 1", "other"} }) },
		"other azp":      func() string { return changed(func(c map[string]any) { c["azp"] = "other" }) },
		"two parts":      func() string { return "a.b" },
		"garbage":        func() string { return "!!.??.##" },
		"empty":          func() string { return "" },
	}
	for name, token := range refused {
		if _, err := f.provider().Logout(context.Background(), token()); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

func TestAMalformedTokenNeverFetchesKeys(t *testing.T) {
	f := newFake(t)
	good := sign(t, "RS256", "r1", f.logoutClaims())
	parts := strings.Split(good, ".")
	for name, token := range map[string]string{
		"payload not base64":   parts[0] + ".!!." + parts[2],
		"payload not JSON":     parts[0] + "." + b64([]byte("nope")) + "." + parts[2],
		"signature not base64": parts[0] + "." + parts[1] + ".!!",
		"header not JSON":      b64([]byte("nope")) + "." + parts[1] + "." + parts[2],
		"alg none":             sign(t, "none", "r1", f.logoutClaims()),
	} {
		if _, err := f.provider().Logout(context.Background(), token); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: got %v", name, err)
		}
		f.token = token
		if _, err := f.provider().Exchange(context.Background(), "c", "v", "n1"); !errors.Is(err, ErrDenied) {
			t.Errorf("%s as an ID token: got %v", name, err)
		}
	}
	if f.jwksHit != 0 {
		t.Fatalf("keys fetched %d times", f.jwksHit)
	}
}

func TestADroppedRequestStillRefreshesTheKeys(t *testing.T) {
	f := newFake(t)
	p := f.provider()
	if _, err := p.Logout(context.Background(), sign(t, "RS256", "r1", f.logoutClaims())); err != nil {
		t.Fatal(err)
	}
	f.rotated = true
	dropped, cancel := context.WithCancel(context.Background())
	cancel()
	p.Now = func() time.Time { return now.Add(2 * time.Minute) }
	p.Logout(dropped, sign(t, "RS256", "r9", f.logoutClaims()))
	c := f.logoutClaims()
	c["iat"], c["exp"] = now.Add(2*time.Minute).Unix(), now.Add(4*time.Minute).Unix()
	if _, err := p.Logout(context.Background(), sign(t, "RS256", "r2", c)); err != nil || f.jwksHit != 2 {
		t.Fatalf("after a dropped request: %v, keys fetched %d times", err, f.jwksHit)
	}
}

func TestAFailedDiscoveryIsRememberedForThirtySeconds(t *testing.T) {
	f := newFake(t)
	f.answer = http.StatusInternalServerError
	p := f.provider()
	clock := now
	p.Now = func() time.Time { return clock }
	if _, err := p.Discover(context.Background()); err == nil || f.metaHit != 1 {
		t.Fatalf("first: %v, %d requests", err, f.metaHit)
	}
	f.answer = http.StatusOK
	clock = now.Add(failFor - time.Second)
	if _, err := p.Discover(context.Background()); err == nil {
		t.Fatal("the failure was forgotten")
	}
	if _, err := p.AuthorizeURL(context.Background(), "st", "nc", "ch", false); err == nil {
		t.Fatal("the authorize URL was built inside the failure window")
	}
	if err := p.CheckIssuer(context.Background(), ""); err == nil || f.metaHit != 1 {
		t.Fatalf("inside the window: %v, %d requests", err, f.metaHit)
	}
	clock = now.Add(failFor)
	if _, err := p.Discover(context.Background()); err != nil || f.metaHit != 2 {
		t.Fatalf("after the window: %v, %d requests", err, f.metaHit)
	}
}

func TestASuccessAfterAFailureClearsTheMemory(t *testing.T) {
	f := newFake(t)
	f.answer = http.StatusInternalServerError
	p := f.provider()
	clock := now
	p.Now = func() time.Time { return clock }
	p.Discover(context.Background())
	f.answer = http.StatusOK
	clock = now.Add(failFor)
	if _, err := p.Discover(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.answer = http.StatusInternalServerError
	clock = now.Add(failFor + time.Second)
	if _, err := p.Discover(context.Background()); err != nil || f.metaHit != 2 {
		t.Fatalf("after a success: %v, %d requests", err, f.metaHit)
	}
}

func TestACancelledCallerIsNotRememberedAsAFailure(t *testing.T) {
	f := newFake(t)
	p := f.provider()
	dropped, cancel := context.WithCancel(context.Background())
	cancel()
	p.Discover(dropped)
	if _, err := p.Discover(context.Background()); err != nil {
		t.Fatalf("a cancelled caller poisoned discovery: %v", err)
	}
}
