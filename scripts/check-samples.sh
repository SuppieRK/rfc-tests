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
  # A sample can expose RFC violations. All configured routes must still be ready.
  python - "$out/$app.json" <<'PY'
import json, sys
with open(sys.argv[1]) as report:
    scopes = json.load(report)["scopes"]
if len(scopes) != 14 or any(scope["gate"] != "ready" for scope in scopes):
    sys.exit(f"Unexpected sample readiness: {scopes}")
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
