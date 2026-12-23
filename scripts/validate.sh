#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
export GODEBUG="${GODEBUG:+$GODEBUG,}http2xconnect=1"

# Compare the patch, so local changes made before validation are allowed.
tracked_changes() {
  git diff --binary --no-ext-diff HEAD -- . | git hash-object --stdin
}
before=$(tracked_changes)

echo "Check Go formatting and module files"
unformatted=$(git ls-files -z --cached --others --exclude-standard -- '*.go' | xargs -0 gofmt -l)
if [[ -n "$unformatted" ]]; then
  printf 'Run gofmt on these files\n%s\n' "$unformatted" >&2
  exit 1
fi
go mod tidy -diff
go mod verify

# Go's ./... pattern skips the sample server under testdata.
packages=(./... ./testdata/origin)
echo "Run vet and the linters in .golangci.yml"
go vet "${packages[@]}"
go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0 run "${packages[@]}"

echo "Run the race detector and measure statement coverage"
RFC_TESTS_REQUIRE_NEGATIVES=1 go test -race -timeout 18m -count=1 -covermode=atomic -coverpkg=./...,./testdata/origin -coverprofile=coverage.out "${packages[@]}"

# Reuse the Sonar profile. Every internal package must reach 80%.
awk -v prefix="$(go list -m)/internal/" '
  index($1, prefix) == 1 {
    # -coverpkg repeats each block for every test binary.
    if (!($1 in statements)) statements[$1] = $2
    if ($3 > 0) hit[$1] = 1
  }
  END {
    for (block in statements) {
      pkg = block
      sub(/\/[^/]+$/, "", pkg)
      total[pkg] += statements[block]
      if (hit[block]) covered[pkg] += statements[block]
    }
    for (pkg in total) {
      if (!total[pkg]) continue
      seen = 1
      pct = 100 * covered[pkg] / total[pkg]
      printf "%s coverage %.2f%% (minimum 80%%)\n", pkg, pct
      if (pct < 80) failed = 1
    }
    exit (!seen || failed)
  }
' coverage.out

if [[ "$before" != "$(tracked_changes)" ]]; then
  echo "Validation changed tracked files" >&2
  exit 1
fi
