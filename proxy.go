package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	requestCounter = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "corsair_requests_total",
			Help: "Total number of processed requests.",
		},
		[]string{"method", "endpoint"},
	)
	requestDuration = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name: "corsair_request_duration_seconds",
			Help: "Histogram of request durations.",
		},
		[]string{"endpoint"},
	)
	cacheHitCounter = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "corsair_cache_hits_total",
			Help: "Total number of cache hits.",
		},
	)
	cacheMissCounter = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "corsair_cache_misses_total",
			Help: "Total number of cache misses.",
		},
	)
)

func init() {
	prometheus.MustRegister(requestCounter, requestDuration, cacheHitCounter, cacheMissCounter)
}

// proxyEndpoint is the metrics label for every proxied request. The proxy
// answers on any path, so labelling by path would mint a new series for each
// path a client invents.
const proxyEndpoint = "/"

// metricMethod bounds the method label to the standard methods.
func metricMethod(method string) string {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodOptions, http.MethodConnect, http.MethodTrace:
		return method
	}
	return "OTHER"
}

// server is the proxy: its target policy, upstream client and cache.
type server struct {
	allowAllDomains bool
	allowedDomains  map[string]bool
	client          *http.Client
	cache           *responseCache
	// now is the cache's clock; tests replace it.
	now func() time.Time
	mux *http.ServeMux
}

func newServer(cfg config) (*server, error) {
	cache, err := newResponseCache(cfg.cacheSize, maxCacheBytes, maxCacheEntryBytes)
	if err != nil {
		return nil, fmt.Errorf("create cache: %w", err)
	}
	s := &server{
		allowedDomains: make(map[string]bool),
		cache:          cache,
		now:            time.Now,
	}
	if cfg.domains == "*" {
		s.allowAllDomains = true
	} else {
		for _, domain := range strings.Split(cfg.domains, ",") {
			if domain = strings.ToLower(strings.TrimSpace(domain)); domain != "" {
				s.allowedDomains[domain] = true
			}
		}
	}
	s.client = newUpstreamClient(cfg.timeout, cfg.allowPrivateNetworks, s.checkRedirect)

	s.mux = http.NewServeMux()
	s.mux.HandleFunc("/", s.proxyHandler)
	s.mux.HandleFunc("/health", healthCheckHandler)
	s.mux.HandleFunc("/favicon.ico", faviconHandler)
	s.mux.Handle("/metrics", promhttp.Handler())
	return s, nil
}

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// errAddressNotAllowed marks a dial to an address the proxy refuses to reach.
var errAddressNotAllowed = errors.New("target address is not allowed")

// blockedPrefixes are special-purpose ranges not covered by the netip
// predicates in addressAllowed.
var blockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),      // "this network"
	netip.MustParsePrefix("100.64.0.0/10"),  // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),   // IETF protocol assignments
	netip.MustParsePrefix("198.18.0.0/15"),  // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),    // reserved, includes broadcast
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
	netip.MustParsePrefix("2001:db8::/32"),  // documentation
	netip.MustParsePrefix("fec0::/10"),      // deprecated site-local
}

// addressAllowed reports whether the proxy may connect to ip: only public
// unicast addresses, so a public proxy cannot be pointed at the host it runs
// on or the network behind it.
func addressAllowed(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() {
		return false
	}
	for _, prefix := range blockedPrefixes {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}

// refusePrivateAddresses is a net.Dialer Control hook. It sees the resolved
// address of every connection, so it also covers redirects and DNS names
// that resolve to internal addresses.
func refusePrivateAddresses(network, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip, err := netip.ParseAddr(host)
	if err != nil || !addressAllowed(ip) {
		return errAddressNotAllowed
	}
	return nil
}

// newUpstreamClient builds the origin client. Live sources have no total body
// deadline: the connection, TLS handshake and response headers are bounded,
// and the request context ends the body when the client leaves. A zero
// responseHeaderTimeout waits for headers indefinitely. No environment proxy
// is used: the address check must see the target, not a proxy.
func newUpstreamClient(responseHeaderTimeout time.Duration, allowPrivateNetworks bool, checkRedirect func(*http.Request, []*http.Request) error) *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if !allowPrivateNetworks {
		dialer.Control = refusePrivateAddresses
	}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ResponseHeaderTimeout: responseHeaderTimeout,
		// Relay the origin's bytes untouched; transparent decompression
		// would change lengths and byte-range coordinates.
		DisableCompression: true,
	}
	return &http.Client{
		Transport:     transport,
		CheckRedirect: checkRedirect,
	}
}

// maxRedirects is the number of redirects the proxy follows for one request.
const maxRedirects = 10

var (
	errTooManyRedirects   = fmt.Errorf("stopped after %d redirects", maxRedirects)
	errRedirectNotAllowed = errors.New("redirect target is not allowed")
)

// checkRedirect caps redirect chains and re-applies the target rules (scheme,
// host and domain allowlist) to every hop, so a redirect cannot reach a target
// the proxy would refuse if it were requested directly.
func (s *server) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) > maxRedirects {
		return errTooManyRedirects
	}
	if validateTarget(req.URL) != nil || !s.isDomainAllowed(req.URL) {
		return errRedirectNotAllowed
	}
	return nil
}

func healthCheckHandler(w http.ResponseWriter, r *http.Request) {
	io.WriteString(w, "OK")
}

func faviconHandler(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) proxyHandler(w http.ResponseWriter, r *http.Request) {
	timer := prometheus.NewTimer(requestDuration.WithLabelValues(proxyEndpoint))
	defer timer.ObserveDuration()
	requestCounter.WithLabelValues(metricMethod(r.Method), proxyEndpoint).Inc()

	setCorsHeaders(w)
	if r.Method == http.MethodOptions {
		answerPreflight(w, r)
		return
	}

	target, err := parseTargetURL(r.URL.Query())
	if err != nil {
		http.Error(w, fmt.Sprintf("Invalid target URL: %v", err), http.StatusBadRequest)
		return
	}
	if !s.isDomainAllowed(target) {
		http.Error(w, "Domain not allowed", http.StatusForbidden)
		return
	}

	useCache := isCacheableRequest(r)
	var stale *cacheEntry
	if useCache {
		if entry, ok := s.cache.get(target.String()); ok {
			if s.now().Before(entry.expires) {
				cacheHitCounter.Inc()
				serveCachedEntry(w, r, entry)
				return
			}
			stale = entry
		}
		cacheMissCounter.Inc()
	}

	s.forwardRequest(w, r, target, useCache, stale)
}

// serveCachedEntry answers from a fresh or just-revalidated entry, honouring
// the client's own validators.
func serveCachedEntry(w http.ResponseWriter, r *http.Request, entry *cacheEntry) {
	copyResponseHeaders(w.Header(), entry.headers)
	if clientHasCurrentCopy(r, entry) {
		w.Header().Del("Content-Length")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(entry.statusCode)
	w.Write(entry.content) // a failed write means the client left
}

// clientHasCurrentCopy evaluates If-None-Match (weak comparison) or, when
// that is absent, If-Modified-Since against a cached entry.
func clientHasCurrentCopy(r *http.Request, entry *cacheEntry) bool {
	if inm := r.Header.Get("If-None-Match"); inm != "" {
		if entry.etag == "" {
			return false
		}
		for _, tag := range strings.Split(inm, ",") {
			tag = strings.TrimSpace(tag)
			if tag == "*" || strings.TrimPrefix(tag, "W/") == strings.TrimPrefix(entry.etag, "W/") {
				return true
			}
		}
		return false
	}
	ims, err := http.ParseTime(r.Header.Get("If-Modified-Since"))
	if err != nil {
		return false
	}
	lastModified, err := http.ParseTime(entry.lastModified)
	if err != nil {
		return false
	}
	return !lastModified.After(ims)
}

// The CORS policy sent on every response. A preflight is answered with the
// method and headers it asks for, so browsers can send any header the target
// needs (Authorization, API keys); these lists are the answer when it asks for
// none.
const (
	corsAllowMethods  = "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"
	corsAllowHeaders  = "Content-Type, Range, If-Range, If-None-Match, If-Modified-Since"
	corsExposeHeaders = "Content-Length, Content-Range, Accept-Ranges, ETag, Last-Modified, Content-Type"
)

func setCorsHeaders(w http.ResponseWriter) {
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", corsAllowMethods)
	w.Header().Set("Access-Control-Allow-Headers", corsAllowHeaders)
	w.Header().Set("Access-Control-Expose-Headers", corsExposeHeaders)
}

// answerPreflight answers an OPTIONS request without contacting the origin,
// allowing the method and headers the browser asks for.
func answerPreflight(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Add("Vary", "Access-Control-Request-Method")
	h.Add("Vary", "Access-Control-Request-Headers")
	if method := r.Header.Get("Access-Control-Request-Method"); method != "" {
		h.Set("Access-Control-Allow-Methods", method)
	}
	if headers := r.Header.Values("Access-Control-Request-Headers"); len(headers) > 0 {
		h.Set("Access-Control-Allow-Headers", strings.Join(headers, ", "))
	}
}

// parseTargetURL extracts the target from the "url" query parameter. Errors
// never quote the raw value, which may carry signed-URL secrets.
func parseTargetURL(query url.Values) (*url.URL, error) {
	raw := query.Get("url")
	if raw == "" {
		return nil, errors.New("query parameter 'url' is missing")
	}

	target, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("target is not a parseable URL")
	}
	if err := validateTarget(target); err != nil {
		return nil, err
	}
	return target, nil
}

// validateTarget accepts only absolute HTTP(S) URLs with a host and without
// embedded credentials.
func validateTarget(target *url.URL) error {
	if target.Scheme != "http" && target.Scheme != "https" {
		return errors.New("target must be an absolute http or https URL")
	}
	if target.Hostname() == "" {
		return errors.New("target URL has no host")
	}
	if target.User != nil {
		return errors.New("target URL must not contain credentials")
	}
	return nil
}

func (s *server) isDomainAllowed(target *url.URL) bool {
	return s.allowAllDomains || s.allowedDomains[strings.ToLower(target.Hostname())]
}

// redactURL renders a URL for logs and error messages without its query
// string, fragment or credentials.
func redactURL(u *url.URL) string {
	redacted := *u
	redacted.User = nil
	redacted.Fragment = ""
	redacted.RawFragment = ""
	if redacted.RawQuery != "" {
		redacted.RawQuery = "REDACTED"
	}
	return redacted.String()
}

// upstreamErrorReason describes a client.Do failure without the request URL
// that *url.Error would otherwise embed.
func upstreamErrorReason(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return urlErr.Err
	}
	return err
}

// forwardRequest relays the request to the origin. When stale is non-nil it
// is an expired cache entry for this target, revalidated with its validators.
func (s *server) forwardRequest(w http.ResponseWriter, r *http.Request, target *url.URL, useCache bool, stale *cacheEntry) {
	targetURL := target.String()
	var body io.Reader
	if r.ContentLength != 0 {
		body = r.Body
	}
	// Bound the upstream fetch to the client's request: a departing client
	// cancels it.
	req, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, body)
	if err != nil {
		log.Printf("Error creating request for %s: %v", redactURL(target), err)
		http.Error(w, "Error creating upstream request", http.StatusInternalServerError)
		return
	}
	req.ContentLength = r.ContentLength
	req.Header = upstreamRequestHeaders(r.Header)

	if stale != nil {
		if stale.etag == "" && stale.lastModified == "" {
			// Nothing to revalidate with: drop it and fetch afresh.
			s.cache.remove(targetURL)
			stale = nil
		} else {
			// Revalidate with the stored validators, not the client's; the
			// client's own validators are applied to the refreshed entry.
			req.Header.Del("If-None-Match")
			req.Header.Del("If-Modified-Since")
			if stale.etag != "" {
				req.Header.Set("If-None-Match", stale.etag)
			}
			if stale.lastModified != "" {
				req.Header.Set("If-Modified-Since", stale.lastModified)
			}
		}
	}

	resp, err := s.client.Do(req)
	if err != nil {
		if r.Context().Err() != nil {
			// The client left; there is nobody to answer and nothing failed.
			log.Printf("Client disconnected before %s responded", redactURL(target))
			return
		}
		reason := upstreamErrorReason(err)
		log.Printf("Upstream request for %s failed: %v", redactURL(target), reason)
		switch {
		case errors.Is(reason, errRedirectNotAllowed):
			http.Error(w, "Redirect target not allowed", http.StatusForbidden)
		case errors.Is(reason, errAddressNotAllowed):
			http.Error(w, "Target address not allowed", http.StatusForbidden)
		default:
			http.Error(w, fmt.Sprintf("Upstream request failed: %v", reason), http.StatusBadGateway)
		}
		return
	}
	defer resp.Body.Close()

	responseHeaders := upstreamResponseHeaders(resp)

	if stale != nil {
		if resp.StatusCode == http.StatusNotModified {
			refreshed := stale.refreshed(responseHeaders, s.now())
			if sharedCacheAllowed(refreshed.headers) && s.now().Before(refreshed.expires) {
				s.cache.add(targetURL, refreshed)
			} else {
				s.cache.remove(targetURL)
			}
			serveCachedEntry(w, r, refreshed)
			return
		}
		s.cache.remove(targetURL)
	}

	if useCache {
		if lifetime := cacheLifetime(resp, target, s.now()); lifetime > 0 {
			// cacheLifetime admits only known lengths within the entry cap,
			// so buffering is bounded. The entry is stored before the client
			// sees the last byte, so an immediate repeat request hits it.
			content := make([]byte, resp.ContentLength)
			if _, err := io.ReadFull(resp.Body, content); err != nil {
				if r.Context().Err() != nil {
					log.Printf("Client disconnected before %s responded", redactURL(target))
					return
				}
				log.Printf("Error reading response for %s: %v", redactURL(target), err)
				http.Error(w, "Upstream response was truncated", http.StatusBadGateway)
				return
			}
			s.cache.add(targetURL, &cacheEntry{
				content:      content,
				headers:      responseHeaders,
				statusCode:   resp.StatusCode,
				etag:         resp.Header.Get("ETag"),
				lastModified: resp.Header.Get("Last-Modified"),
				expires:      s.now().Add(lifetime),
			})
			copyResponseHeaders(w.Header(), responseHeaders)
			w.WriteHeader(resp.StatusCode)
			w.Write(content) // a failed write means the client left
			return
		}
	}

	copyResponseHeaders(w.Header(), responseHeaders)
	w.WriteHeader(resp.StatusCode)
	log.Printf("Streaming response for %s", redactURL(target))

	if err := streamBody(w, resp.Body); err != nil {
		var writeErr *clientWriteError
		if r.Context().Err() != nil || errors.As(err, &writeErr) {
			log.Printf("Client disconnected while streaming %s", redactURL(target))
			return
		}
		// Headers are already sent, so an error status is impossible. Abort
		// the connection so the client sees a truncated response instead of
		// a clean end or an error message appended to the body.
		log.Printf("Error streaming response for %s: %v", redactURL(target), err)
		panic(http.ErrAbortHandler)
	}
}

// streamBuffer is the copy buffer size for proxied bodies.
const streamBuffer = 32 * 1024

// clientWriteError marks a failure writing to the downstream client, as
// opposed to reading from the upstream.
type clientWriteError struct{ err error }

func (e *clientWriteError) Error() string { return "write to client: " + e.err.Error() }
func (e *clientWriteError) Unwrap() error { return e.err }

// streamBody copies src to w through a bounded buffer, flushing after every
// chunk so live and progressively loaded media reach the client promptly.
func streamBody(w http.ResponseWriter, src io.Reader) error {
	controller := http.NewResponseController(w)
	buf := make([]byte, streamBuffer)
	for {
		n, readErr := src.Read(buf)
		if n > 0 {
			if _, err := w.Write(buf[:n]); err != nil {
				return &clientWriteError{err}
			}
			if err := controller.Flush(); err != nil && !errors.Is(err, http.ErrNotSupported) {
				return &clientWriteError{err}
			}
		}
		if readErr == io.EOF {
			return nil
		}
		if readErr != nil {
			return readErr
		}
	}
}
