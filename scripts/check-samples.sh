#!/usr/bin/env bash
# Run the README application target and measure which handlers the validator exercised.
set -euo pipefail

out="${1:?Supply an output directory}"
mkdir -p "$out"
export COMPOSE_PROJECT_NAME=rfc-tests-samples
export TARGET_FILE=./testdata/application.json RFC_TESTS_FORMAT=json RFC_TESTS_FAIL_ON=none
export VALIDATOR_IMAGE=${VALIDATOR_IMAGE:-rfc-tests-validator}
export SERVER_IMAGE
compose=(docker compose -f check.yaml)
trap '"${compose[@]}" down' EXIT

for app in fastapi spring-boot; do
  SERVER_IMAGE="rfc-tests-$app:coverage"
  docker build --platform linux/amd64 --target coverage -t "$SERVER_IMAGE" "testdata/servers/$app"
  "${compose[@]}" run --rm -T validator > "$out/$app.json"
  # All configured routes must be ready. The failures must match the reviewed list.
  python - "$out/$app.json" "$app" <<'PY'
import difflib, json, sys
with open(sys.argv[1]) as file:
    report = json.load(file)
scopes = report["scopes"]
if len(scopes) != 14 or any(scope["gate"] != "ready" for scope in scopes):
    sys.exit(f"Unexpected sample readiness: {scopes}")
with open("testdata/servers/violations.json") as file:
    expected = sorted(json.load(file)[sys.argv[2]])
# A server that rejects a request can reset the connection before the client reads
# the response. Which rejections show a missing Date then varies between runs.
date = "R9110-6.6.1-01.01"
failed = [finding for finding in report["findings"] if finding["outcome"] == "fail"]
actual = [f"{finding['rule']} {finding['scenario']}" for finding in failed if finding["rule"] != date]
if any(finding["rule"] == date for finding in failed):
    actual.append(date)
actual.sort()
if actual != expected:
    sys.exit("\n".join(difflib.unified_diff(expected, actual, "expected", sys.argv[2], n=0, lineterm="")))
PY
  # Both coverage agents flush their data at shutdown.
  "${compose[@]}" stop origin
  "${compose[@]}" cp origin:/tmp/coverage.dat "$out/$app.dat"
  if [[ $app == spring-boot ]]; then
    "${compose[@]}" cp origin:/app/target/classes "$out/classes"
    report='java -jar cli.jar report /tmp/coverage.dat --classfiles target/classes --xml /tmp/jacoco.xml --quiet && cat /tmp/jacoco.xml'
  else
    report='coverage xml -o -'
  fi
  docker run --rm -i --network none --entrypoint sh "$SERVER_IMAGE" \
    -c "cat > /tmp/coverage.dat && $report" < "$out/$app.dat" > "$out/$app.xml"
  "${compose[@]}" down
done
