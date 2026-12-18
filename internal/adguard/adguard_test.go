package adguard

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type fake struct {
	mu       sync.Mutex
	clients  []map[string]any
	access   map[string]any
	tls      map[string]any
	querylog map[string]any
	calls    []string
	fail     string
}

func newFake() *fake {
	return &fake{
		clients:  []map[string]any{{"name": "Laptop by hand", "ids": []any{"manual0123"}, "use_global_settings": false, "filtering_enabled": false, "upstreams": []any{"9.9.9.9"}}},
		access:   map[string]any{"allowed_clients": []any{"100.64.0.0/10", "fd7a:115c:a1e0::/48", "manual0123"}, "disallowed_clients": []any{}, "blocked_hosts": []any{"version.bind"}},
		tls:      map[string]any{"enabled": true, "server_name": "resolver.example.test", "force_https": true, "port_https": 443, "port_dns_over_tls": 853, "port_dns_over_quic": 853, "dns_names": []any{"resolver.example.test", "*.resolver.example.test"}, "private_key_saved": true, "valid_pair": true},
		querylog: map[string]any{"enabled": true, "interval": 7776000000, "anonymize_client_ip": false, "ignored": []any{}},
	}
}

func (f *fake) server(t *testing.T) *Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls = append(f.calls, r.Method+" "+r.URL.Path)
		if user, pass, ok := r.BasicAuth(); !ok || user != "enroll" || pass != "secret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if f.fail == r.URL.Path {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		var body map[string]any
		if r.Method == http.MethodPost {
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
		}
		switch r.URL.Path {
		case "/control/clients":
			json.NewEncoder(w).Encode(map[string]any{"clients": f.clients, "auto_clients": []any{}, "supported_tags": []any{}})
		case "/control/clients/add":
			f.clients = append(f.clients, body)
		case "/control/clients/update":
			for index, client := range f.clients {
				if client["name"] == body["name"] {
					f.clients[index] = body["data"].(map[string]any)
				}
			}
		case "/control/clients/delete":
			f.clients = slices.DeleteFunc(f.clients, func(client map[string]any) bool { return client["name"] == body["name"] })
		case "/control/access/list":
			json.NewEncoder(w).Encode(f.access)
		case "/control/access/set":
			f.access = body
		case "/control/tls/status":
			json.NewEncoder(w).Encode(f.tls)
		case "/control/querylog/config":
			json.NewEncoder(w).Encode(f.querylog)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return New(server.URL, "enroll", "secret", server.Client())
}

func (f *fake) allowed() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var list []string
	for _, item := range f.access["allowed_clients"].([]any) {
		list = append(list, item.(string))
	}
	return list
}

func (f *fake) client(name string) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, client := range f.clients {
		if client["name"] == name {
			return client
		}
	}
	return nil
}

func TestAddingAClientUsesTheGlobalSettings(t *testing.T) {
	f := newFake()
	api := f.server(t)
	if err := api.Add(context.Background(), "Phone · owner@example.com · a1", "0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	client := f.client("Phone · owner@example.com · a1")
	if client == nil || client["use_global_settings"] != true || client["use_global_blocked_services"] != true {
		t.Fatalf("client %#v", client)
	}
	if ids := client["ids"].([]any); len(ids) != 1 || ids[0] != "0123456789abcdef0123456789abcdef" {
		t.Fatalf("ids %#v", ids)
	}
}

func TestChangingAnIDKeepsEveryOtherSettingOfTheClient(t *testing.T) {
	f := newFake()
	api := f.server(t)
	if err := api.SetIDs(context.Background(), "Laptop by hand", []string{"manual0123", "fresh4567"}); err != nil {
		t.Fatal(err)
	}
	client := f.client("Laptop by hand")
	if client["use_global_settings"] != false || client["filtering_enabled"] != false || client["upstreams"].([]any)[0] != "9.9.9.9" {
		t.Fatalf("settings were lost: %#v", client)
	}
	if ids := client["ids"].([]any); len(ids) != 2 || ids[1] != "fresh4567" {
		t.Fatalf("ids %#v", ids)
	}
	if err := api.SetIDs(context.Background(), "nobody@example.com", []string{"x"}); !errors.Is(err, ErrNoClient) || strings.Contains(err.Error(), "nobody") {
		t.Fatalf("a missing client: %v", err)
	}
}

func TestAllowingTouchesOnlyTheGivenID(t *testing.T) {
	f := newFake()
	api := f.server(t)
	ctx := context.Background()
	if err := api.Allow(ctx, "0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if err := api.Allow(ctx, "0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	want := []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48", "manual0123", "0123456789abcdef0123456789abcdef"}
	if got := f.allowed(); !slices.Equal(got, want) {
		t.Fatalf("allowed %v", got)
	}
	if err := api.Disallow(ctx, "0123456789abcdef0123456789abcdef", "notthere"); err != nil {
		t.Fatal(err)
	}
	if got := f.allowed(); !slices.Equal(got, want[:3]) {
		t.Fatalf("allowed %v", got)
	}
	f.mu.Lock()
	hosts := f.access["blocked_hosts"].([]any)
	f.mu.Unlock()
	if len(hosts) != 1 || hosts[0] != "version.bind" {
		t.Fatalf("the rest of the access list changed: %#v", hosts)
	}
}

func TestRemovingTheLastAllowedEntryLeavesAdGuardAnsweringNobody(t *testing.T) {
	f := newFake()
	f.access["allowed_clients"] = []any{"0123456789abcdef0123456789abcdef"}
	api := f.server(t)
	ctx := context.Background()
	if err := api.Disallow(ctx, "0123456789abcdef0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	if got := f.allowed(); !slices.Equal(got, []string{"192.0.2.1"}) {
		t.Fatalf("an empty list lets everyone in; allowed %v", got)
	}
	if err := api.Allow(ctx, "fedcba9876543210fedcba9876543210"); err != nil {
		t.Fatal(err)
	}
	if got := f.allowed(); !slices.Equal(got, []string{"fedcba9876543210fedcba9876543210"}) {
		t.Fatalf("the placeholder stays after a real entry; allowed %v", got)
	}
}

func TestDeletingAClientAndListingClients(t *testing.T) {
	f := newFake()
	api := f.server(t)
	ctx := context.Background()
	if err := api.Add(ctx, "Phone", "abc"); err != nil {
		t.Fatal(err)
	}
	clients, err := api.Clients(ctx)
	if err != nil || len(clients) != 2 || clients[1].Name != "Phone" || !slices.Equal(clients[1].IDs, []string{"abc"}) {
		t.Fatalf("clients %#v err %v", clients, err)
	}
	if err := api.Delete(ctx, "Phone"); err != nil {
		t.Fatal(err)
	}
	if f.client("Phone") != nil {
		t.Fatal("the client is still there")
	}
}

func TestTheAddressComesFromAdGuardsServerName(t *testing.T) {
	f := newFake()
	api := f.server(t)
	const id = "0123456789abcdef0123456789abcdef"
	encryption, err := api.Encryption(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := encryption.DoH(id); got != "https://resolver.example.test/dns-query/"+id {
		t.Fatalf("DoH %q", got)
	}
	f.tls = map[string]any{"enabled": false, "server_name": "q.example.test"}
	encryption, _ = api.Encryption(context.Background())
	if got := encryption.DoH(id); got != "https://q.example.test/dns-query/"+id {
		t.Fatalf("behind a proxy: %q", got)
	}
}

func TestThePrivateDNSHostnameNeedsAdGuardToServeDoT(t *testing.T) {
	f := newFake()
	f.tls["valid_chain"] = true
	f.tls["not_after"] = "2027-03-01T10:47:32Z"
	api := f.server(t)
	const id = "0123456789abcdef0123456789abcdef"
	now := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	encryption, err := api.Encryption(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if encryption.PortDNSOverTLS != 853 || !encryption.ValidChain || encryption.NotAfter != "2027-03-01T10:47:32Z" || !slices.Contains(encryption.DNSNames, "*.resolver.example.test") {
		t.Fatalf("read as %#v", encryption)
	}
	if got := encryption.DoT(id, now); got != id+".resolver.example.test" {
		t.Fatalf("DoT %q", got)
	}
	ready := func() Encryption {
		return Encryption{Enabled: true, ServerName: " Q.Example.Test ", PortDNSOverTLS: 853, DNSNames: []string{"q.example.test", "*.Q.EXAMPLE.test"}, ValidChain: true, NotAfter: "2027-03-01T10:47:32Z"}
	}
	if got := ready().DoT(id, now); got != id+".q.example.test" {
		t.Fatalf("DoT %q", got)
	}
	for name, change := range map[string]func(*Encryption){
		"encryption off":         func(e *Encryption) { e.Enabled = false },
		"DoT off":                func(e *Encryption) { e.PortDNSOverTLS = 0 },
		"DoT on another port":    func(e *Encryption) { e.PortDNSOverTLS = 8853 },
		"no server name":         func(e *Encryption) { e.ServerName = " " },
		"no wildcard name":       func(e *Encryption) { e.DNSNames = []string{"q.example.test"} },
		"a wildcard for another": func(e *Encryption) { e.DNSNames = []string{"*.other.example.test"} },
		"no names":               func(e *Encryption) { e.DNSNames = nil },
		"an unverified chain":    func(e *Encryption) { e.ValidChain = false },
		"expired":                func(e *Encryption) { e.NotAfter = "2026-12-16T09:00:00Z" },
		"no expiry":              func(e *Encryption) { e.NotAfter = "" },
		"an unreadable expiry":   func(e *Encryption) { e.NotAfter = "soon" },
	} {
		encryption := ready()
		change(&encryption)
		if got := encryption.DoT(id, now); got != "" {
			t.Errorf("%s: DoT %q", name, got)
		}
	}
}

func TestThePortIsAddedOnlyWhenAdGuardServesHTTPSOnAnotherPort(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	for _, tc := range []struct {
		name       string
		encryption Encryption
		want       string
	}{
		{"own HTTPS on 8443", Encryption{Enabled: true, ServerName: " Q.Example.Test ", PortHTTPS: 8443}, "https://q.example.test:8443/dns-query/" + id},
		{"own HTTPS on 443", Encryption{Enabled: true, ServerName: "q.example.test", PortHTTPS: 443}, "https://q.example.test/dns-query/" + id},
		{"encryption on, HTTPS off", Encryption{Enabled: true, ServerName: "q.example.test"}, "https://q.example.test/dns-query/" + id},
		{"encryption off, port left", Encryption{ServerName: "q.example.test", PortHTTPS: 8443}, "https://q.example.test/dns-query/" + id},
		{"no server name", Encryption{Enabled: true, PortHTTPS: 443}, ""},
		{"blank server name", Encryption{ServerName: "  "}, ""},
	} {
		if got := tc.encryption.DoH(id); got != tc.want {
			t.Errorf("%s: %q", tc.name, got)
		}
	}
}

func TestTheQueryLogSettingIsRead(t *testing.T) {
	f := newFake()
	api := f.server(t)
	if logged, err := api.QueryLog(context.Background()); err != nil || !logged {
		t.Fatalf("logged %v %v", logged, err)
	}
	f.querylog["enabled"] = false
	if logged, err := api.QueryLog(context.Background()); err != nil || logged {
		t.Fatalf("logged %v %v", logged, err)
	}
	f.fail = "/control/querylog/config"
	if _, err := api.QueryLog(context.Background()); err == nil {
		t.Fatal("a failure is reported")
	}
}

func TestAFailureSaysWhereWithoutTheBodyOfSecrets(t *testing.T) {
	f := newFake()
	api := f.server(t)
	f.fail = "/control/access/set"
	err := api.Allow(context.Background(), "abc")
	if err == nil || !strings.Contains(err.Error(), "access/set") || !strings.Contains(err.Error(), "500") {
		t.Fatalf("err %v", err)
	}
	wrong := New(strings.TrimSuffix(api.base, "/"), "enroll", "wrong", nil)
	if _, err := wrong.Clients(context.Background()); err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("err %v", err)
	}
}
