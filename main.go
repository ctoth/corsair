// Corsair is a CORS proxy: it fetches ?url=<target> and returns the response
// with permissive CORS headers, streaming media and caching small responses.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"
)

// Set at build time with -ldflags "-X main.Version=...".
var (
	Version   = "dev"
	GitCommit = "none"
	BuildDate = "unknown"
)

// readHeaderTimeout bounds how long a client may take to send its request
// headers. There is no write timeout: streamed responses are long-lived.
const readHeaderTimeout = 10 * time.Second

type config struct {
	showVersion bool
	port        int
	iface       string
	domains     string
	// timeout bounds the wait for upstream response headers; zero waits
	// indefinitely. Streamed bodies have no total deadline.
	timeout   time.Duration
	cacheSize int
	// allowPrivateNetworks lets targets resolve to loopback, private and
	// link-local addresses. Only tests set it.
	allowPrivateNetworks bool
}

// parseConfig reads flags from args, defaulting each to its CORSAIR_*
// environment variable. A malformed variable is an error, not a silent default.
func parseConfig(args []string, lookupEnv func(string) (string, bool)) (config, error) {
	env := func(key, fallback string) string {
		if value, ok := lookupEnv(key); ok {
			return value
		}
		return fallback
	}
	envInt := func(key string, fallback int) (int, error) {
		value, ok := lookupEnv(key)
		if !ok {
			return fallback, nil
		}
		n, err := strconv.Atoi(value)
		if err != nil {
			return 0, fmt.Errorf("%s=%q is not an integer", key, value)
		}
		return n, nil
	}

	var cfg config
	port, err := envInt("CORSAIR_PORT", 8080)
	if err != nil {
		return cfg, err
	}
	timeoutSeconds, err := envInt("CORSAIR_TIMEOUT", 0)
	if err != nil {
		return cfg, err
	}
	cacheSize, err := envInt("CORSAIR_CACHE_SIZE", 100)
	if err != nil {
		return cfg, err
	}

	fs := flag.NewFlagSet("corsair", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&cfg.showVersion, "version", false, "Show version information")
	fs.IntVar(&cfg.port, "port", port, "Port to run the proxy server on")
	fs.StringVar(&cfg.iface, "interface", env("CORSAIR_INTERFACE", "localhost"), "Network interface to listen on")
	fs.StringVar(&cfg.domains, "domains", env("CORSAIR_DOMAINS", "*"), "Comma-separated list of allowed target hosts, or '*' for all")
	fs.IntVar(&timeoutSeconds, "timeout", timeoutSeconds, "Seconds to wait for upstream response headers (0 = no limit); streamed bodies have no total deadline")
	fs.IntVar(&cfg.cacheSize, "cache-size", cacheSize, "Maximum number of cached responses")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fs.SetOutput(os.Stderr)
			fs.PrintDefaults()
		}
		return cfg, err
	}
	if fs.NArg() > 0 {
		return cfg, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}

	if cfg.port < 1 || cfg.port > 65535 {
		return cfg, fmt.Errorf("invalid port: %d", cfg.port)
	}
	if timeoutSeconds < 0 {
		return cfg, fmt.Errorf("invalid timeout: %d", timeoutSeconds)
	}
	if cfg.cacheSize < 1 {
		return cfg, fmt.Errorf("invalid cache size: %d", cfg.cacheSize)
	}
	cfg.timeout = time.Duration(timeoutSeconds) * time.Second
	return cfg, nil
}

// newHTTPServer wires the proxy and its auxiliary endpoints into a listener.
func newHTTPServer(cfg config, proxy *server) *http.Server {
	return &http.Server{
		Addr:              net.JoinHostPort(cfg.iface, strconv.Itoa(cfg.port)),
		Handler:           proxy,
		ReadHeaderTimeout: readHeaderTimeout,
	}
}

func main() {
	cfg, err := parseConfig(os.Args[1:], os.LookupEnv)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		log.Fatal(err)
	}
	if cfg.showVersion {
		fmt.Printf("Version: %s\nGit commit: %s\nBuild date: %s\n", Version, GitCommit, BuildDate)
		return
	}

	proxy, err := newServer(cfg)
	if err != nil {
		log.Fatal(err)
	}
	srv := newHTTPServer(cfg, proxy)
	log.Printf("Proxy server started on %s", srv.Addr)
	log.Fatal(srv.ListenAndServe())
}
