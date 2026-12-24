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
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cover=(-race -covermode=atomic -coverpkg=./...,./testdata/origin)
verify=$(go list ./internal/verify)
others=()
while IFS= read -r pkg; do
  [[ "$pkg" == "$verify" ]] || others+=("$pkg")
done < <(go list "${packages[@]}")
go test "${cover[@]}" -timeout 18m -count=1 -coverprofile=coverage.out "${others[@]}"

# The verifier tests mostly wait on timers, so share them between processes.
# Each process still runs one test at a time. RFC_TESTS_SHARDS=1 restores one process.
go test "${cover[@]}" -coverpkg=./... -c -o "$work/verify.test" ./internal/verify
(cd internal/verify && GOCOVERDIR="$work" "$work/verify.test" -test.list '^(Test|Fuzz|Example)') > "$work/tests"
shards=${RFC_TESTS_SHARDS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)}
shards=$((shards > 4 ? 4 : shards < 1 ? 1 : shards))
pids=()
for ((i = 0; i < shards; i++)); do
  names=$(awk -v n="$shards" -v i="$i" 'NR % n == i' "$work/tests" | paste -sd '|' -)
  (cd internal/verify && RFC_TESTS_MISSING_NEGATIVES="$work/missing.$i" exec "$work/verify.test" \
    -test.paniconexit0 -test.timeout 18m -test.run "^($names)\$" -test.coverprofile "$work/cover.$i") > "$work/log.$i" 2>&1 &
  pids+=($!)
done
failed=0
for ((i = 0; i < shards; i++)); do
  if wait "${pids[$i]}"; then
    echo "Verifier tests $((i + 1))/$shards passed"
  else
    failed=1
    echo "Verifier tests $((i + 1))/$shards failed"
    cat "$work/log.$i"
  fi
done
((failed == 0)) || exit 1

# A rule needs a failure or warning in at least one process.
missing=$(sort "$work"/missing.* | uniq -c | awk -v n="$shards" '$1 == n { print $2 }')
if [[ -n "$missing" ]]; then
  printf 'Missing failure or warning example for\n%s\n' "$missing" >&2
  exit 1
fi
for ((i = 0; i < shards; i++)); do
  tail -n +2 "$work/cover.$i" >> coverage.out
done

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
