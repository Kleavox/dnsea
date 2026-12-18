package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	leeway       = time.Minute
	refetch      = time.Minute
	fetchFor     = 10 * time.Second
	failFor      = 30 * time.Second
	logoutMaxAge = 5 * time.Minute
	scope        = "openid email profile"
	logoutEvent  = "http://schemas.openid.net/event/backchannel-logout"
)

var (
	ErrDenied = errors.New("the provider's ID token was not accepted")
	ErrIssuer = errors.New("the authorization response names another issuer")
)

type Person struct {
	Sub, Email, Name, SID string
	AuthTime              time.Time
}

type Features struct {
	IssParameter, BackchannelLogout bool
}

type Logout struct {
	Sub, SID, JTI string
}

type Provider struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	RedirectURI  string
	HTTP         *http.Client
	Now          func() time.Time

	mu      sync.Mutex
	keys    map[string]crypto.PublicKey
	fetched time.Time

	looking  sync.Mutex
	meta     *metadata
	failure  error
	failedAt time.Time
}

type metadata struct {
	Issuer        string `json:"issuer"`
	Authorization string `json:"authorization_endpoint"`
	Token         string `json:"token_endpoint"`
	JWKS          string `json:"jwks_uri"`
	IssParameter  bool   `json:"authorization_response_iss_parameter_supported"`
	Backchannel   bool   `json:"backchannel_logout_supported"`
}

func New(issuer, clientID, secret, redirectURI string) *Provider {
	return &Provider{
		Issuer:       strings.TrimSuffix(strings.TrimSpace(issuer), "/"),
		ClientID:     clientID,
		ClientSecret: secret,
		RedirectURI:  redirectURI,
		HTTP:         &http.Client{Timeout: fetchFor},
		Now:          time.Now,
	}
}

func Random() string {
	buffer := make([]byte, 32)
	rand.Read(buffer)
	return base64.RawURLEncoding.EncodeToString(buffer)
}

func Challenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func (p *Provider) get(ctx context.Context, address string, into any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return err
	}
	return p.do(request, into)
}

func (p *Provider) do(request *http.Request, into any) error {
	response, err := p.HTTP.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
		return fmt.Errorf("%s answered %d", request.URL.Path, response.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(into)
}

func (p *Provider) Discover(ctx context.Context) (Features, error) {
	meta, err := p.discover(ctx)
	if err != nil {
		return Features{}, err
	}
	return Features{IssParameter: meta.IssParameter, BackchannelLogout: meta.Backchannel}, nil
}

func (p *Provider) CheckIssuer(ctx context.Context, iss string) error {
	meta, err := p.discover(ctx)
	if err != nil {
		return err
	}
	if iss == "" && meta.IssParameter || iss != "" && iss != meta.Issuer {
		return ErrIssuer
	}
	return nil
}

func (p *Provider) discover(ctx context.Context) (*metadata, error) {
	p.looking.Lock()
	defer p.looking.Unlock()
	if p.meta != nil {
		return p.meta, nil
	}
	if p.failure != nil && p.Now().Sub(p.failedAt) < failFor {
		return nil, p.failure
	}
	fetch, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchFor)
	defer cancel()
	meta, err := p.lookUp(fetch)
	if err != nil {
		p.failure, p.failedAt = err, p.Now()
		return nil, err
	}
	p.meta, p.failure = meta, nil
	return meta, nil
}

func (p *Provider) lookUp(ctx context.Context) (*metadata, error) {
	var meta metadata
	if err := p.get(ctx, p.Issuer+"/.well-known/openid-configuration", &meta); err != nil {
		return nil, err
	}
	if meta.Issuer != p.Issuer {
		return nil, fmt.Errorf("the provider calls itself %q, not %q", meta.Issuer, p.Issuer)
	}
	if meta.Authorization == "" || meta.Token == "" || meta.JWKS == "" {
		return nil, errors.New("the provider's discovery document lacks its endpoints")
	}
	return &meta, nil
}

func (p *Provider) AuthorizeURL(ctx context.Context, state, nonce, challenge string, fresh bool) (string, error) {
	meta, err := p.discover(ctx)
	if err != nil {
		return "", err
	}
	target, err := url.Parse(meta.Authorization)
	if err != nil {
		return "", err
	}
	query := target.Query()
	for name, value := range map[string]string{
		"client_id":             p.ClientID,
		"redirect_uri":          p.RedirectURI,
		"response_type":         "code",
		"scope":                 scope,
		"state":                 state,
		"nonce":                 nonce,
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
	} {
		query.Set(name, value)
	}
	if fresh {
		query.Set("prompt", "login")
		query.Set("max_age", "0")
	}
	target.RawQuery = query.Encode()
	return target.String(), nil
}

func escape(value string) string {
	return strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
}

func (p *Provider) Exchange(ctx context.Context, code, verifier, nonce string) (Person, error) {
	meta, err := p.discover(ctx)
	if err != nil {
		return Person{}, err
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {p.RedirectURI},
		"code_verifier": {verifier},
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, meta.Token, strings.NewReader(form.Encode()))
	if err != nil {
		return Person{}, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	request.SetBasicAuth(escape(p.ClientID), escape(p.ClientSecret))
	var tokens struct {
		IDToken string `json:"id_token"`
	}
	if err := p.do(request, &tokens); err != nil {
		return Person{}, err
	}
	return p.verify(ctx, meta, tokens.IDToken, nonce)
}

type audience []string

func (a *audience) UnmarshalJSON(raw []byte) error {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

type claims struct {
	Issuer   string                     `json:"iss"`
	Audience audience                   `json:"aud"`
	Party    string                     `json:"azp"`
	Subject  string                     `json:"sub"`
	Session  string                     `json:"sid"`
	ID       string                     `json:"jti"`
	Email    string                     `json:"email"`
	Verified bool                       `json:"email_verified"`
	Name     string                     `json:"name"`
	Username string                     `json:"preferred_username"`
	Nonce    json.RawMessage            `json:"nonce"`
	Expires  *int64                     `json:"exp"`
	Issued   *int64                     `json:"iat"`
	AuthTime *int64                     `json:"auth_time"`
	Events   map[string]json.RawMessage `json:"events"`
}

func (c claims) foreign(meta *metadata, clientID string, now time.Time) bool {
	return c.Issuer != meta.Issuer ||
		!slices.Contains(c.Audience, clientID) ||
		len(c.Audience) > 1 && c.Party == "" ||
		c.Party != "" && c.Party != clientID ||
		c.Expires != nil && now.After(time.Unix(*c.Expires, 0).Add(leeway)) ||
		c.Issued != nil && now.Add(leeway).Before(time.Unix(*c.Issued, 0))
}

func (c claims) nonce() string {
	var value string
	if json.Unmarshal(c.Nonce, &value) != nil {
		return ""
	}
	return value
}

func decode(part string, into any) error {
	raw, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, into)
}

func check(alg string, key crypto.PublicKey, digest, signature []byte) bool {
	switch key := key.(type) {
	case *rsa.PublicKey:
		return alg == "RS256" && rsa.VerifyPKCS1v15(key, crypto.SHA256, digest, signature) == nil
	case *ecdsa.PublicKey:
		if alg != "ES256" || len(signature) != 64 {
			return false
		}
		r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])
		return ecdsa.Verify(key, digest, r, s)
	}
	return false
}

func (p *Provider) signed(ctx context.Context, meta *metadata, token string, into *claims) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ErrDenied
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if decode(parts[0], &header) != nil || (header.Alg != "RS256" && header.Alg != "ES256") {
		return ErrDenied
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || decode(parts[1], into) != nil {
		return ErrDenied
	}
	key, err := p.key(ctx, meta, header.Kid)
	if err != nil {
		return ErrDenied
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !check(header.Alg, key, sum[:], signature) {
		return ErrDenied
	}
	return nil
}

func (p *Provider) verify(ctx context.Context, meta *metadata, token, nonce string) (Person, error) {
	var c claims
	if err := p.signed(ctx, meta, token, &c); err != nil {
		return Person{}, err
	}
	switch {
	case c.foreign(meta, p.ClientID, p.Now()),
		strings.TrimSpace(c.Subject) == "",
		nonce == "" || c.nonce() != nonce,
		c.Expires == nil,
		c.Issued == nil:
		return Person{}, ErrDenied
	}
	person := Person{Sub: c.Subject, Name: strings.TrimSpace(c.Name), SID: c.Session}
	if person.Name == "" {
		person.Name = strings.TrimSpace(c.Username)
	}
	if c.Verified {
		person.Email = strings.TrimSpace(c.Email)
	}
	if c.AuthTime != nil {
		person.AuthTime = time.Unix(*c.AuthTime, 0)
	}
	return person, nil
}

func (p *Provider) Logout(ctx context.Context, token string) (Logout, error) {
	meta, err := p.discover(ctx)
	if err != nil {
		return Logout{}, err
	}
	var c claims
	if err := p.signed(ctx, meta, token, &c); err != nil {
		return Logout{}, err
	}
	var event map[string]json.RawMessage
	now := p.Now()
	switch {
	case c.foreign(meta, p.ClientID, now),
		c.Issued == nil || time.Unix(*c.Issued, 0).Before(now.Add(-logoutMaxAge)),
		json.Unmarshal(c.Events[logoutEvent], &event) != nil || event == nil,
		c.Nonce != nil,
		c.Expires == nil,
		strings.TrimSpace(c.Subject) == "" && strings.TrimSpace(c.Session) == "",
		strings.TrimSpace(c.ID) == "":
		return Logout{}, ErrDenied
	}
	return Logout{Sub: c.Subject, SID: c.Session, JTI: c.ID}, nil
}

type jwk struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Use string `json:"use"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (k jwk) public() crypto.PublicKey {
	part := func(text string) []byte {
		raw, err := base64.RawURLEncoding.DecodeString(text)
		if err != nil {
			return nil
		}
		return raw
	}
	switch {
	case k.Use != "" && k.Use != "sig":
		return nil
	case k.Kty == "EC" && k.Crv == "P-256":
		x, y := part(k.X), part(k.Y)
		if len(x) != 32 || len(y) != 32 {
			return nil
		}
		key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
		if err != nil {
			return nil
		}
		return key
	case k.Kty == "RSA":
		n, e := part(k.N), part(k.E)
		modulus := new(big.Int).SetBytes(n)
		if modulus.BitLen() < 2048 || len(e) == 0 || len(e) > 4 {
			return nil
		}
		exponent := int(new(big.Int).SetBytes(e).Int64())
		if exponent < 3 {
			return nil
		}
		return &rsa.PublicKey{N: modulus, E: exponent}
	}
	return nil
}

func (p *Provider) key(ctx context.Context, meta *metadata, kid string) (crypto.PublicKey, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if key, found := p.keys[kid]; found {
		return key, nil
	}
	if !p.fetched.IsZero() && p.Now().Sub(p.fetched) < refetch {
		return nil, ErrDenied
	}
	p.fetched = p.Now()
	var listed struct {
		Keys []jwk `json:"keys"`
	}
	fetch, cancel := context.WithTimeout(context.WithoutCancel(ctx), fetchFor)
	defer cancel()
	if err := p.get(fetch, meta.JWKS, &listed); err != nil {
		return nil, err
	}
	keys := map[string]crypto.PublicKey{}
	for _, entry := range listed.Keys {
		if key := entry.public(); key != nil {
			keys[entry.Kid] = key
		}
	}
	p.keys = keys
	if key, found := keys[kid]; found {
		return key, nil
	}
	return nil, ErrDenied
}
