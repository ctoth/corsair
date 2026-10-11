# 304 revalidation fixes (PR #4)

## State
- Verified two review findings in main.go against the code:
  1. `refreshed()` + re-store at main.go:415 skips the Set-Cookie/Vary/private/no-store/no-cache
     checks that `cacheLifetime` applies to 200s -> per-user 304 headers cached for everyone.
  2. Stored headers keep the original `Age`; `freshnessLifetime` subtracts it again on refresh.
- Added regression tests `TestUncacheable304HeadersEvictTheEntry` (5 subcases) and
  `Test304WithoutAgeRestartsFreshness` in main_test.go. All fail on current code (confirmed).

## Done
- Extracted `sharedCacheAllowed(h)` from `cacheLifetime`; the 304 path re-stores only when it
  passes, else removes the entry.
- `refreshed()` deletes the stored `Age` before merging the 304's headers.
- gofmt/go vet clean; `go test -count=1 ./...` and `-race` pass. README needs no change.
- Uncommitted, awaiting Q.
