# Unfuck corsair

## Goal
Q: "This was one of the first things I ever vibecoded, unfuck it?" Clean up the repo so it is
correct, safe to expose, tested in CI and honestly documented. No commit/push/PR until Q orders it.

## State (read 2026-11-29)
Read: main.go, main_test.go (function list), README.md, Dockerfile, go.mod,
.github/workflows/release.yml, .gitignore, `out`, `pyghidra_mcp_projects/`.
`go vet` clean, `go test -count=1 ./...` passes (Go 1.26 locally). PRs #1-#4 already rewrote the
proxy core (CORS, streaming, range, cache freshness, 304 revalidation); that part is sound.
No open PRs or issues.

## What is still broken, with the fix
1. Open proxy reaches internal addresses. Default `--domains *`, and the Dockerfile sets
   `CORSAIR_INTERFACE=0.0.0.0`; nothing stops `?url=http://169.254.169.254/` or
   `http://localhost:...` (main.go:144-165, no dial check). Fix: a `net.Dialer.Control` that refuses
   loopback, private, link-local and unspecified IPs. It runs at dial time, so it also covers
   redirects and DNS rebinding. Tests (httptest on 127.0.0.1) turn it off through the config struct
   in item 3, not through a user flag.
2. Unbounded Prometheus label cardinality. `"/"` catches every path and main.go:199,202 label metrics
   with `r.URL.Path`, so each distinct path creates a new time series forever. Fix: fixed labels
   (`proxy`), the method label limited to known methods.
3. Everything is package globals (main.go:24-41): flags, client, cache, allowlist; `configure()`
   calls `os.Exit`. Fix: a `config` struct parsed from flags and env, and a `server` type holding
   client, cache and allowlist and implementing `http.Handler`. Tests build a server instead of
   mutating globals (`resetProxyState`, `configureForTest`).
4. Bad env values are ignored without a word: `CORSAIR_PORT=abc` silently becomes 8080
   (main.go:830-838). Fix: fail at startup and name the variable.
5. No server timeouts: `http.ListenAndServe` (main.go:102) has no `ReadHeaderTimeout` (slowloris).
   Fix: `http.Server{ReadHeaderTimeout: 10s}`. No write timeout, because streams are long-lived.
6. A CORS proxy that blocks auth headers: the preflight allows only a fixed header list
   (main.go:277-279), so a browser can never send `Authorization` or `X-Api-Key` through it.
   The advertised methods are GET/HEAD/POST but every method is forwarded. Fix: echo
   `Access-Control-Request-Headers` and `-Method` on preflight (cors-anywhere does the same); the
   cache already refuses requests carrying `Authorization` or `Cookie` (main.go:513-523).
7. No CI on pull requests; only a release workflow. Fix: `.github/workflows/test.yml` running gofmt,
   `go vet` and `go test -race` on push and PR.
8. The release workflow is rotten: `actions/create-release@v1` is archived, `checkout@v3` runs on
   node16, and `govvv` is unmaintained. Fix: checkout@v4, create the release with
   `gh release create --generate-notes`, inject Version/GitCommit/BuildDate with `-ldflags` and drop
   govvv (check go-release-action's docs for `ldflags` before editing).
9. The Dockerfile is from a template: `go get -d` (deprecated), `-a -installsuffix cgo` (obsolete),
   unpinned `alpine:latest`, runs as root, no EXPOSE, no layer caching. Fix: copy go.mod/go.sum and
   `go mod download` first, `CGO_ENABLED=0 go build -trimpath`, a `gcr.io/distroless/static:nonroot`
   runtime, `EXPOSE 8080`.
10. Toolchain and dependencies: `go 1.21.4` (EOL) with old prometheus/lru. Fix: go directive set to
    the oldest supported Go release, `go get -u` + `go mod tidy`, golang-lru v1 -> v2 (typed, drops the
    `interface{}` casts at main.go:692-710).
11. README lies: `DEBUG=1` verbose logging does not exist (nothing reads DEBUG), the clone URL says
    `yourusername`, "Go 1.16 or higher" is wrong (the code needs 1.20+ for ResponseController),
    and it advertises "high-performance". Fix: correct those and document items 1, 4 and 6.
12. Junk: untracked `out` (a Feb 2025 diff of code since replaced), untracked
    `pyghidra_mcp_projects/` (empty Ghidra MCP tool output), and `agent-notes/notes-304-revalidation.md`
    (says "Uncommitted, awaiting Q"; it shipped as PR #4). Fix: delete all three, add
    `pyghidra_mcp_projects/` to .gitignore.
13. Small stuff: the `shoVersion` typo, the "New handler" comment at main.go:98, unchecked
    `w.Write` returns.

## Not included
Commit, push, PR, merge, tagging a release, publishing a Docker image.

## Deployment (found 2026-11-29)
Q: "Make it so! and then pr the work and get it deployed to mongoose.world". Live host is
`ssh root@mongoose.world` (hostname `new`, x86_64). systemd `corsair.service`, User=mongoose,
`ExecStart=/home/mongoose/corsair -port 9081`; Caddy serves it publicly as `mongoose.world:9080`
(/etc/caddy/Caddyfile:249). Old binaries are kept next to it (`corsair.9c1a253`, `corsair-v0.5.x/`).
Live traffic is https://mongoose.world/sounds/... and https://tts.mongoose.world/... audio; both
resolve to the public 38.49.209.87 on that host (/etc/hosts), so the private-address block does not
break them. Source of these facts: ~/code/server-migration/audits/new.mongoose.world/moo-setup.md
and the live box.

## Decisions
- Private-address block has no user flag; tests turn it off through the server config.
- `http.ProxyFromEnvironment` dropped: with an env proxy the dial check would see the proxy's
  address, not the target's.
- Metrics keep their names and label names; values are fixed (`endpoint="/"`, known methods).

## Built (branch `unfuck`)
- Items 1-13 done. Code split into main.go (config, listener), proxy.go (server, handler, address
  guard, CORS), cache.go, headers.go. New tests in hardening_test.go; with the guard and the
  metric labels reverted, TestPrivateTargetsAreRefusedByDefault and TestMetricsDoNotLabelByPath fail.
- `go vet`, gofmt, `go test -race -count=1 ./...` pass locally (Go 1.26.0). The Docker build is
  checked in CI (test.yml), not locally.
- Action versions verified 2026-11-29: checkout v7, setup-go v7, go-release-action v1.55 (supports
  `goversion: go.mod` and `ldflags`).
- Q added mid-task: "also zizmore/general ci hardening?" Done in a second commit: actions SHA-pinned,
  base images digest-pinned, `permissions: {}` + per-job grants, persist-credentials false, env
  instead of template expansion, concurrency, timeouts, zizmor job (pedantic, clean),
  dependabot.yml with 7-day cooldown.
- PR #7 open, all checks green (build+test incl. docker build, zizmor, dependabot).
- Deployed PR head to mongoose.world 2026-11-30 03:54 UTC: /home/mongoose/corsair (version
  `pr7-unfuck`); rollback copy /home/mongoose/corsair.5703aa9. Verified live: health 200, sounds m4a
  range 206, loopback and 169.254.169.254 targets 403, preflight echoes, tts host unchanged.

## Surprises
- Local master was behind origin by PRs #5/#6 (release matrix); rebased. The local-only commit
  "Move root agent notes into agent-notes/" rides along in PR #7.
- Uploaded files land root-owned and not executable; chown mongoose + chmod 755 before the swap.

## Next step
Not merged (Q did not order a merge). After merge, a `v*` tag runs the new release workflow, which
has not run yet. Rollback: `cp -p /home/mongoose/corsair.5703aa9 /home/mongoose/corsair &&
systemctl restart corsair`.
