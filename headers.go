package main

import (
	"net/http"
	"strings"
)

// hopByHopHeaders are connection-scoped (RFC 9110 section 7.6.1) and are
// never forwarded in either direction.
var hopByHopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// removeHopByHopHeaders deletes the standard hop-by-hop headers and every
// header named by a Connection header.
func removeHopByHopHeaders(h http.Header) {
	for _, value := range h.Values("Connection") {
		for _, name := range strings.Split(value, ",") {
			if name = strings.TrimSpace(name); name != "" {
				h.Del(name)
			}
		}
	}
	for _, name := range hopByHopHeaders {
		h.Del(name)
	}
}

// upstreamRequestHeaders derives the headers sent to the origin from the
// client's request headers.
func upstreamRequestHeaders(clientHeaders http.Header) http.Header {
	h := clientHeaders.Clone()
	if h == nil {
		h = make(http.Header)
	}
	removeHopByHopHeaders(h)
	// The outgoing request's own body and target determine these.
	h.Del("Host")
	h.Del("Content-Length")
	// Compressed bytes do not share the coordinates of the byte range the
	// client asked for.
	if h.Get("Range") != "" || h.Get("If-Range") != "" {
		h.Set("Accept-Encoding", "identity")
	}
	return h
}

// upstreamResponseHeaders returns the end-to-end headers of an origin
// response that may be relayed to the client. Content-Length survives only
// when the body bytes are relayed unchanged.
func upstreamResponseHeaders(resp *http.Response) http.Header {
	h := resp.Header.Clone()
	if h == nil {
		h = make(http.Header)
	}
	removeHopByHopHeaders(h)
	for name := range h {
		if strings.HasPrefix(http.CanonicalHeaderKey(name), "Access-Control-") {
			delete(h, name)
		}
	}
	if resp.Uncompressed {
		h.Del("Content-Length")
	}
	return h
}

// copyResponseHeaders copies relayable headers into dst. Upstream CORS
// headers never override the proxy's own policy.
func copyResponseHeaders(dst, src http.Header) {
	for name, values := range src {
		if strings.HasPrefix(http.CanonicalHeaderKey(name), "Access-Control-") {
			continue
		}
		dst[name] = append([]string(nil), values...)
	}
}
