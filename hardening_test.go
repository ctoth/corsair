package main

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestPrivateTargetsAreRefusedByDefault(t *testing.T) {
	s, err := newServer(config{domains: "*", cacheSize: 100})
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	var hits int32
	internal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Write([]byte("internal secret"))
	}))
	defer internal.Close()
	proxy := httptest.NewServer(s)
	defer proxy.Close()

	resp, body := doProxy(t, proxy, "GET", internal.URL+"/admin", nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d body = %q, want 403", resp.StatusCode, body)
	}
	if strings.Contains(body, "secret") {
		t.Fatalf("internal body leaked: %q", body)
	}
	if got := atomic.LoadInt32(&hits); got != 0 {
		t.Fatalf("internal server hits = %d, want 0", got)
	}
}

func TestAddressAllowed(t *testing.T) {
	for addr, want := range map[string]bool{
		"8.8.8.8":                true,
		"38.49.209.87":           true,
		"2606:4700::1111":        true,
		"127.0.0.1":              false,
		"127.8.9.10":             false,
		"::1":                    false,
		"::ffff:127.0.0.1":       false,
		"10.1.2.3":               false,
		"172.16.0.1":             false,
		"192.168.1.1":            false,
		"169.254.169.254":        false,
		"100.64.0.1":             false,
		"0.0.0.0":                false,
		"0.1.2.3":                false,
		"255.255.255.255":        false,
		"224.0.0.1":              false,
		"fd00::1":                false,
		"fe80::1":                false,
		"::":                     false,
		"::ffff:169.254.169.254": false,
	} {
		if got := addressAllowed(netip.MustParseAddr(addr)); got != want {
			t.Errorf("addressAllowed(%s) = %v, want %v", addr, got, want)
		}
	}
}

func TestMetricsDoNotLabelByPath(t *testing.T) {
	s := newTestServer(t, "*", 5)
	proxy := httptest.NewServer(s)
	defer proxy.Close()

	before := testutil.CollectAndCount(requestCounter)
	for _, path := range []string{"/a", "/b", "/c/d", "/e?x=1"} {
		resp, err := proxy.Client().Get(proxy.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		readResponseBody(t, resp)
	}
	req, _ := http.NewRequest("BREW", proxy.URL+"/f", nil)
	resp, err := proxy.Client().Do(req)
	if err != nil {
		t.Fatalf("BREW: %v", err)
	}
	readResponseBody(t, resp)

	// At most two new series: GET and OTHER, on the one endpoint label.
	if added := testutil.CollectAndCount(requestCounter) - before; added > 2 {
		t.Fatalf("requests on 5 paths added %d request series, want at most 2", added)
	}
}

func TestPreflightAllowsRequestedAuthHeaders(t *testing.T) {
	s := newTestServer(t, "*", 5)
	proxy := httptest.NewServer(s)
	defer proxy.Close()

	req, _ := http.NewRequest("OPTIONS", proxiedURL(proxy.URL, "https://api.example.com/items"), nil)
	req.Header.Set("Origin", "https://app.example")
	req.Header.Set("Access-Control-Request-Method", "PUT")
	req.Header.Set("Access-Control-Request-Headers", "authorization, x-api-key")
	resp, err := proxy.Client().Do(req)
	if err != nil {
		t.Fatalf("preflight: %v", err)
	}
	readResponseBody(t, resp)
	assertHeader(t, resp.Header, "Access-Control-Allow-Methods", "PUT")
	assertHeader(t, resp.Header, "Access-Control-Allow-Headers", "authorization, x-api-key")
}

func TestMalformedEnvironmentIsAnError(t *testing.T) {
	for _, key := range []string{"CORSAIR_PORT", "CORSAIR_TIMEOUT", "CORSAIR_CACHE_SIZE"} {
		env := map[string]string{key: "abc"}
		_, err := parseConfig(nil, func(k string) (string, bool) { v, ok := env[k]; return v, ok })
		if err == nil || !strings.Contains(err.Error(), key) {
			t.Errorf("%s=abc: err = %v, want an error naming %s", key, err, key)
		}
	}
}

func TestConfigFlagsOverrideEnvironment(t *testing.T) {
	env := map[string]string{"CORSAIR_PORT": "9000", "CORSAIR_DOMAINS": "a.com", "CORSAIR_TIMEOUT": "7"}
	cfg, err := parseConfig([]string{"-port", "9081"}, func(k string) (string, bool) { v, ok := env[k]; return v, ok })
	if err != nil {
		t.Fatalf("parseConfig: %v", err)
	}
	if cfg.port != 9081 || cfg.domains != "a.com" || cfg.timeout.Seconds() != 7 || cfg.iface != "localhost" || cfg.cacheSize != 100 {
		t.Fatalf("config = %+v", cfg)
	}
	if cfg.allowPrivateNetworks {
		t.Fatal("private networks allowed by default")
	}
}

func TestInvalidConfigIsRejected(t *testing.T) {
	noEnv := func(string) (string, bool) { return "", false }
	for _, args := range [][]string{{"-port", "0"}, {"-port", "70000"}, {"-cache-size", "0"}, {"-timeout", "-1"}, {"stray"}} {
		if _, err := parseConfig(args, noEnv); err == nil {
			t.Errorf("parseConfig(%v) accepted invalid config", args)
		}
	}
}

func TestHTTPServerBoundsHeaderReads(t *testing.T) {
	cfg := config{port: 9081, iface: "localhost", domains: "*", cacheSize: 1}
	s, err := newServer(cfg)
	if err != nil {
		t.Fatalf("newServer: %v", err)
	}
	srv := newHTTPServer(cfg, s)
	if srv.ReadHeaderTimeout <= 0 {
		t.Fatal("http.Server has no ReadHeaderTimeout")
	}
	if srv.Addr != "localhost:9081" {
		t.Fatalf("Addr = %q", srv.Addr)
	}
}

func TestHealthAndFaviconEndpoints(t *testing.T) {
	proxy := httptest.NewServer(newTestServer(t, "*", 5))
	defer proxy.Close()
	resp, err := proxy.Client().Get(proxy.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	if body := readResponseBody(t, resp); resp.StatusCode != 200 || body != "OK" {
		t.Fatalf("/health = %d %q", resp.StatusCode, body)
	}
	resp, err = proxy.Client().Get(proxy.URL + "/favicon.ico")
	if err != nil {
		t.Fatal(err)
	}
	readResponseBody(t, resp)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("/favicon.ico = %d", resp.StatusCode)
	}
}
