package main

import (
	"encoding/base64"
	"net/netip"
	"net/url"
	"strings"
)

var retired = []struct{ name, why string }{
	{"PAWL_ISSUER", "the sign-in provider is set in the app's settings"},
	{"PAWL_CLIENT_ID", "the sign-in provider is set in the app's settings"},
	{"PAWL_CLIENT_SECRET", "the sign-in provider is set in the app's settings"},
	{"ADMIN_SUBJECTS", "the app has its own admin account"},
	{"ADMIN_EMAILS", "the app has its own admin account"},
	{"ACCESS_TEAM", "sign-in goes through the app's provider"},
	{"ACCESS_AUD", "sign-in goes through the app's provider"},
	{"DOH_HOST", "the address comes from AdGuard's server name"},
	{"SESSION_KEY", "sessions are sealed with a key derived from ENCRYPTION_KEY"},
	{"CARD_ADGUARD_TIMEOUT", "the app no longer answers Pawl's card"},
}

type config struct {
	AdGuardURL      string
	AdGuardUser     string
	AdGuardPassword string
	Key             []byte
	Origin          string
	Trusted         []netip.Prefix
	DataDir         string
	Listen          string
	Retired         []string
	ForceLocal      bool
}

func decodeKey(text string) []byte {
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err := encoding.DecodeString(text); err == nil {
			return raw
		}
	}
	return nil
}

func origin(text string) (string, bool) {
	text = strings.TrimSuffix(text, "/")
	parsed, err := url.Parse(text)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return "", false
	}
	return text, true
}

func prefixes(text string) ([]netip.Prefix, bool) {
	var out []netip.Prefix
	for item := range strings.SplitSeq(text, ",") {
		if item = strings.TrimSpace(item); item == "" {
			continue
		}
		if prefix, err := netip.ParsePrefix(item); err == nil {
			out = append(out, prefix.Masked())
			continue
		}
		address, err := netip.ParseAddr(item)
		if err != nil {
			return nil, false
		}
		out = append(out, netip.PrefixFrom(address, address.BitLen()))
	}
	return out, true
}

func load(getenv func(string) string) (config, []string) {
	value := func(name string) string { return strings.TrimSpace(getenv(name)) }
	c := config{
		AdGuardURL:      value("ADGUARD_URL"),
		AdGuardUser:     value("ADGUARD_USERNAME"),
		AdGuardPassword: getenv("ADGUARD_PASSWORD"),
		DataDir:         value("DATA_DIR"),
		Listen:          value("LISTEN"),
	}
	var problems []string
	for _, required := range []string{"ADGUARD_URL", "ADGUARD_USERNAME", "ADGUARD_PASSWORD"} {
		if value(required) == "" {
			problems = append(problems, "set "+required)
		}
	}
	if c.Key = decodeKey(value("ENCRYPTION_KEY")); len(c.Key) != 32 {
		problems = append(problems, "ENCRYPTION_KEY must be 32 random bytes in base64, such as the output of: openssl rand -base64 32")
	}
	var ok bool
	if c.Origin, ok = origin(value("PUBLIC_ORIGIN")); !ok {
		problems = append(problems, "PUBLIC_ORIGIN must be this app's https:// address without a path, such as https://dns.example.com")
	}
	if c.Trusted, ok = prefixes(value("TRUSTED_PROXIES")); !ok {
		problems = append(problems, "TRUSTED_PROXIES must be a comma-separated list of addresses or ranges, such as 127.0.0.1,172.16.0.0/12")
	}
	switch value("LOCAL_SIGN_IN") {
	case "":
	case "true":
		c.ForceLocal = true
	default:
		problems = append(problems, "LOCAL_SIGN_IN must be true or left empty")
	}
	for _, old := range retired {
		if value(old.name) != "" {
			c.Retired = append(c.Retired, old.name+" is no longer read; "+old.why)
		}
	}
	if c.DataDir == "" {
		c.DataDir = "/data"
	}
	if c.Listen == "" {
		c.Listen = ":8080"
	}
	return c, problems
}
