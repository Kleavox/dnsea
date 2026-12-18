package main

import (
	"bytes"
	"encoding/base64"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

var key = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))

func env(values map[string]string) func(string) string {
	full := map[string]string{
		"ADGUARD_URL":      "http://host.docker.internal:3000",
		"ADGUARD_USERNAME": "enroll",
		"ADGUARD_PASSWORD": "pw",
		"ENCRYPTION_KEY":   key,
		"PUBLIC_ORIGIN":    "https://dns.example/",
	}
	for name, value := range values {
		full[name] = value
	}
	return func(name string) string { return full[name] }
}

func TestAFullConfigurationIsRead(t *testing.T) {
	c, problems := load(env(map[string]string{"TRUSTED_PROXIES": "127.0.0.1, 172.16.0.0/12 ,::1"}))
	if len(problems) != 0 {
		t.Fatal(problems)
	}
	if c.Origin != "https://dns.example" || c.DataDir != "/data" || c.Listen != ":8080" || !bytes.Equal(c.Key, bytes.Repeat([]byte{9}, 32)) {
		t.Fatalf("got %+v", c)
	}
	want := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("172.16.0.0/12"), netip.MustParsePrefix("::1/128")}
	if !slices.Equal(c.Trusted, want) {
		t.Fatalf("trusted %v", c.Trusted)
	}
}

func TestEveryMissingOrMalformedValueIsNamedNeverShown(t *testing.T) {
	_, problems := load(func(string) string { return "" })
	for _, name := range []string{"ADGUARD_URL", "ADGUARD_USERNAME", "ADGUARD_PASSWORD", "ENCRYPTION_KEY", "PUBLIC_ORIGIN"} {
		if !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, name) }) {
			t.Errorf("%s not named in %v", name, problems)
		}
	}
	for name, value := range map[string]string{
		"ENCRYPTION_KEY":  base64.StdEncoding.EncodeToString([]byte("too short secret")),
		"PUBLIC_ORIGIN":   "http://dns.example",
		"TRUSTED_PROXIES": "10.0.0.0/8, nonsense-value",
	} {
		_, problems := load(env(map[string]string{name: value}))
		if len(problems) != 1 || !strings.Contains(problems[0], name) || strings.Contains(problems[0], value) {
			t.Errorf("%s: %v", name, problems)
		}
	}
	for _, origin := range []string{"https://dns.example/app", "https://dns.example?x=1", "https://"} {
		if _, problems := load(env(map[string]string{"PUBLIC_ORIGIN": origin})); len(problems) != 1 {
			t.Errorf("%s accepted", origin)
		}
	}
}

func TestAURLSafeKeyIsAccepted(t *testing.T) {
	raw := bytes.Repeat([]byte{0xfb}, 32)
	c, problems := load(env(map[string]string{"ENCRYPTION_KEY": base64.RawURLEncoding.EncodeToString(raw)}))
	if len(problems) != 0 || !bytes.Equal(c.Key, raw) {
		t.Fatal(problems)
	}
}

func TestSettingsNoLongerReadAreNamedWithWhy(t *testing.T) {
	c, _ := load(env(map[string]string{"PAWL_ISSUER": "https://paw.example", "ADMIN_SUBJECTS": "abc", "DOH_HOST": "x", "SESSION_KEY": "k", "CARD_ADGUARD_TIMEOUT": "4s"}))
	if len(c.Retired) != 5 || !strings.Contains(strings.Join(c.Retired, "\n"), "ADMIN_SUBJECTS is no longer read") {
		t.Fatalf("got %v", c.Retired)
	}
	if strings.Contains(strings.Join(c.Retired, "\n"), "abc") {
		t.Fatal("a value was shown")
	}
}

func TestLocalSignInVariable(t *testing.T) {
	if c, problems := load(env(map[string]string{"LOCAL_SIGN_IN": "true"})); len(problems) != 0 || !c.ForceLocal {
		t.Fatalf("true: %v %v", c.ForceLocal, problems)
	}
	if c, problems := load(env(nil)); len(problems) != 0 || c.ForceLocal {
		t.Fatalf("empty: %v %v", c.ForceLocal, problems)
	}
	for _, value := range []string{"yes", "TRUE", "1"} {
		c, problems := load(env(map[string]string{"LOCAL_SIGN_IN": value}))
		if c.ForceLocal || !slices.Equal(problems, []string{"LOCAL_SIGN_IN must be true or left empty"}) {
			t.Errorf("%s: %v %v", value, c.ForceLocal, problems)
		}
	}
}
