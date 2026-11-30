package main

import (
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hashicorp/golang-lru/v2/simplelru"
)

type cacheEntry struct {
	content      []byte
	headers      http.Header
	statusCode   int
	etag         string
	lastModified string
	// expires is when the entry stops being fresh and must be revalidated.
	expires time.Time
}

// isCacheableRequest reports whether a request may be answered from, or
// populate, the shared cache. Credentialed and partial requests never are:
// a cached whole object must never answer a range request.
func isCacheableRequest(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	for _, name := range []string{"Authorization", "Cookie", "Range", "If-Range"} {
		if r.Header.Get(name) != "" {
			return false
		}
	}
	return true
}

// cacheLifetime returns how long an origin response may be served from the
// cache, or zero when it must not be stored at all.
func cacheLifetime(resp *http.Response, target *url.URL, now time.Time) time.Duration {
	if resp.StatusCode != http.StatusOK || !sharedCacheAllowed(resp.Header) {
		return 0
	}
	// Media is streamed and seeked by range; manifests change underneath
	// their URL. Neither belongs in the cache.
	if isMediaOrManifest(resp.Header.Get("Content-Type"), target) {
		return 0
	}
	// Unknown or oversized bodies are streamed without buffering.
	if resp.ContentLength < 0 || resp.ContentLength > maxCacheEntryBytes {
		return 0
	}
	return freshnessLifetime(resp.Header, now)
}

// sharedCacheAllowed reports whether headers permit serving the response to
// other clients: nothing per-user, nothing varying, nothing the origin has
// forbidden a shared cache to keep.
func sharedCacheAllowed(h http.Header) bool {
	if h.Get("Set-Cookie") != "" || h.Get("Vary") != "" {
		return false
	}
	directives := cacheControlDirectives(h)
	for _, name := range []string{"private", "no-store", "no-cache"} {
		if _, ok := directives[name]; ok {
			return false
		}
	}
	return true
}

// manifestTypes are playlist and manifest MIME types.
var manifestTypes = map[string]bool{
	"application/vnd.apple.mpegurl": true,
	"application/x-mpegurl":         true,
	"audio/mpegurl":                 true,
	"audio/x-mpegurl":               true,
	"application/dash+xml":          true,
	"application/vnd.ms-sstr+xml":   true,
}

// manifestExtensions identify playlists served with a generic MIME type.
var manifestExtensions = []string{".m3u8", ".m3u", ".mpd"}

func isMediaOrManifest(contentType string, target *url.URL) bool {
	mediaType, _, err := mime.ParseMediaType(contentType)
	if err != nil {
		mediaType = strings.ToLower(strings.TrimSpace(contentType))
	}
	if strings.HasPrefix(mediaType, "audio/") || strings.HasPrefix(mediaType, "video/") || manifestTypes[mediaType] {
		return true
	}
	p := strings.ToLower(target.Path)
	for _, ext := range manifestExtensions {
		if strings.HasSuffix(p, ext) {
			return true
		}
	}
	return false
}

// cacheControlDirectives parses Cache-Control into lower-case directive
// names mapped to their (unquoted) arguments.
func cacheControlDirectives(h http.Header) map[string]string {
	directives := make(map[string]string)
	for _, value := range h.Values("Cache-Control") {
		for _, part := range strings.Split(value, ",") {
			name, arg, _ := strings.Cut(strings.TrimSpace(part), "=")
			if name = strings.ToLower(strings.TrimSpace(name)); name != "" {
				directives[name] = strings.Trim(strings.TrimSpace(arg), `"`)
			}
		}
	}
	return directives
}

// freshnessLifetime computes a response's remaining freshness from
// s-maxage, max-age or Expires (relative to Date), less its Age. Responses
// without explicit freshness get zero: the proxy never guesses.
func freshnessLifetime(h http.Header, now time.Time) time.Duration {
	directives := cacheControlDirectives(h)
	var lifetime time.Duration
	if seconds, ok := directiveSeconds(directives, "s-maxage"); ok {
		lifetime = seconds
	} else if seconds, ok := directiveSeconds(directives, "max-age"); ok {
		lifetime = seconds
	} else if expires := h.Get("Expires"); expires != "" {
		expiresAt, err := http.ParseTime(expires)
		if err != nil {
			return 0 // invalid Expires means already expired
		}
		date, err := http.ParseTime(h.Get("Date"))
		if err != nil {
			date = now
		}
		lifetime = expiresAt.Sub(date)
	} else {
		return 0
	}
	if age, err := strconv.Atoi(strings.TrimSpace(h.Get("Age"))); err == nil && age > 0 {
		lifetime -= time.Duration(age) * time.Second
	}
	if lifetime < 0 {
		return 0
	}
	return lifetime
}

func directiveSeconds(directives map[string]string, name string) (time.Duration, bool) {
	arg, ok := directives[name]
	if !ok {
		return 0, false
	}
	seconds, err := strconv.ParseInt(arg, 10, 64)
	if err != nil || seconds < 0 {
		return 0, true
	}
	return time.Duration(seconds) * time.Second, true
}

// refreshed merges the headers of a 304 revalidation into a copy of the
// entry (RFC 9111 section 4.3.4) and recomputes its freshness. The stored
// body and its length are kept. The stored Age described the old response;
// only an Age sent with the 304 applies to the refreshed one.
func (e *cacheEntry) refreshed(notModified http.Header, now time.Time) *cacheEntry {
	headers := e.headers.Clone()
	headers.Del("Age")
	for name, values := range notModified {
		if strings.EqualFold(name, "Content-Length") {
			continue
		}
		headers[name] = append([]string(nil), values...)
	}
	updated := *e
	updated.headers = headers
	if etag := headers.Get("ETag"); etag != "" {
		updated.etag = etag
	}
	if lastModified := headers.Get("Last-Modified"); lastModified != "" {
		updated.lastModified = lastModified
	}
	updated.expires = now.Add(freshnessLifetime(headers, now))
	return &updated
}

// Cache limits. The entry count is configurable with -cache-size.
const (
	maxCacheEntryBytes = 1 << 20  // largest body stored
	maxCacheBytes      = 32 << 20 // total body bytes stored
)

// responseCache is an LRU of whole 200 responses bounded by entry count,
// total body bytes and per-entry body bytes. It is safe for concurrent use.
type responseCache struct {
	mu            sync.Mutex
	entries       *simplelru.LRU[string, *cacheEntry]
	bytes         int64
	maxEntries    int
	maxBytes      int64
	maxEntryBytes int64
}

func newResponseCache(maxEntries int, maxBytes, maxEntryBytes int64) (*responseCache, error) {
	c := &responseCache{maxEntries: maxEntries, maxBytes: maxBytes, maxEntryBytes: maxEntryBytes}
	entries, err := simplelru.NewLRU(maxEntries, func(_ string, entry *cacheEntry) {
		// Called synchronously from Add/Remove/RemoveOldest, with c.mu held.
		c.bytes -= int64(len(entry.content))
	})
	if err != nil {
		return nil, err
	}
	c.entries = entries
	return c, nil
}

func (c *responseCache) get(key string) (*cacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.entries.Get(key)
}

// add stores an entry, evicting least-recently-used entries until the byte
// budget holds. It refuses entries above the per-entry cap.
func (c *responseCache) add(key string, entry *cacheEntry) bool {
	size := int64(len(entry.content))
	if size > c.maxEntryBytes || size > c.maxBytes {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries.Remove(key) // re-account a replaced entry
	for c.bytes+size > c.maxBytes {
		if _, _, ok := c.entries.RemoveOldest(); !ok {
			break
		}
	}
	c.entries.Add(key, entry)
	c.bytes += size
	return true
}

func (c *responseCache) remove(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries.Remove(key)
}

func (c *responseCache) stats() (entries int, bytes int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.entries.Len(), c.bytes
}
