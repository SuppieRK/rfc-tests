# rfc-tests

Run a black-box conformance check against **one origin server container**. Choose the protocols your image offers. The validator checks readiness first and reports findings without failing the process by default.

## Server image checklist

These are the defaults for the five starter files bundled under `/targets/` in the validator image. You can [change the addresses, ports, paths and expected bytes](USAGE.md#handoff-to-the-test-runner).

| To test | What your image must provide |
|---|---|
| Always | Start with the normal entry point, without manual steps. Stay running. Listen on `0.0.0.0` inside the container and accept connections through the Docker alias `origin`. Serve the selected routes directly without login, cookies or redirects. |
| [HTTP/1.1](testdata/http1-only.json) | Plain TCP 8080, authority `app.example.test:8080`. `GET /static/file` with identity encoding returns 200 and exactly `0123456789`, ten ASCII bytes with no newline. Keep the representation stable across requests. |
| [HTTP/2](testdata/http2-only.json) | TCP 8443, TLS with ALPN `h2`, authority `app.example.test:8443`. Serve the same file. |
| [HTTP/3](testdata/http3-only.json) | UDP 8443, QUIC v1 with ALPN `h3`, authority `app.example.test:8443`. Serve the same file. |
| [WebSocket](testdata/websocket-only.json) | HTTP/1.1 Upgrade on `app.example.test:8080/websocket`. Accept version 13 without requiring a subprotocol or compression. Echo each complete valid text message unchanged. |
| [Server-Sent Events](testdata/sse-only.json) | `GET /events` on `app.example.test:8080` returns 200 with `Content-Type: text/event-stream`. Send a complete UTF-8 event such as `data: ready\n\n` with real newlines, then end the response. |

- Use a disposable instance on an isolated test network. The validator opens many short connections and includes malformed requests. Disable rate limits and automatic blocking **only on that instance**. No host ports need publishing.
- TLS listeners need a certificate valid for `app.example.test`. See [TLS setup](#tls-setup).
- WebSocket and SSE work independently of the file checks. For WebSocket over [HTTP/2](https://www.rfc-editor.org/rfc/rfc8441.html#section-3) or [HTTP/3](https://www.rfc-editor.org/rfc/rfc9220.html#section-3), select `extended-connect` and advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL=1`. See the [combined target](testdata/target.json) and [open SSE stream options](USAGE.md#choose-endpoints).
- For more HTTP/1.1 checks, see the [optional routes](USAGE.md#public-routes-for-the-extended-checks) for `/echo`, `/field`, `/message`, `/self` and `/busy`. A [static file base image](USAGE.md#build-the-static-file-base-image) is also available.

## Run your image

The published validator targets **Linux amd64**. Apple Silicon requires amd64 emulation for the bundled Autobahn runtime. Set `VALIDATOR_IMAGE=ghcr.io/suppierk/rfc-tests:0.1.0` to pin the version in Compose.

From the repository root, replace `my-server:1.0` with your image. [check.yaml](check.yaml) creates an internal network and waits up to 15 seconds for startup retries. Run these examples in a POSIX shell.

```sh
export SERVER_IMAGE=my-server:1.0
docker compose -f check.yaml up --abort-on-container-exit --exit-code-from validator
docker compose -f check.yaml down
```

For clean output, run the validator as a one-off service. Compose starts the origin automatically. To use a local build, first run `docker build -t rfc-tests:local .` and `export VALIDATOR_IMAGE=rfc-tests:local`.

```sh
TARGET_FILE=./testdata/sse-only.json RFC_TESTS_FORMAT=json \
  docker compose -f check.yaml run --rm -T validator > report.json
docker compose -f check.yaml down
```

## GitHub Actions example

Add these steps after checkout and building your server as `my-server:ci`. Keep [check.yaml](check.yaml), [the HTTP/1.1 target](testdata/http1-only.json) and the [trust directory](testdata/trust) in the same relative locations. The job fails on violations or blocked work.

```yaml
- name: Check HTTP/1.1 conformance
  env:
    SERVER_IMAGE: my-server:ci
    VALIDATOR_IMAGE: ghcr.io/suppierk/rfc-tests:0.1.0
    RFC_TESTS_FAIL_ON: incomplete
  run: |
    trap 'docker compose -f check.yaml down -v' EXIT
    docker compose -f check.yaml run --rm -T validator
```

## TLS setup

1. Configure your test server with its certificate chain and private key. Keep the key on the server.
2. Copy the issuing CA's **public PEM certificate** to `./trust/origin-ca.pem`. Give the validator user (UID 65532) read access. Mount only that trust directory. The starter's `trust` value `origin-ca` selects this file.
3. Run this standalone HTTP/2 example without cloning the repository. Replace the CA path and server image. For HTTP/3, change `http2-only.json` to `http3-only.json`.

```sh
mkdir -p trust
cp /path/to/issuing-ca.pem trust/origin-ca.pem
docker network create --internal rfc-check
docker run -d --name origin --network rfc-check my-server:1.0
docker run --rm --network rfc-check \
  --mount "type=bind,source=$PWD/trust,target=/trust,readonly" \
  ghcr.io/suppierk/rfc-tests:latest verify \
  --target /targets/http2-only.json --ca-dir /trust --wait 15s --format text
docker stop origin
docker rm origin
docker network rm rfc-check
```

With Compose, use `CA_DIR=./trust TARGET_FILE=./testdata/http2-only.json`. Custom targets can use `"trust": "system"` for a publicly trusted chain.

## Coverage and evidence

An omitted protocol schedules no work. A selected endpoint that fails readiness is **blocked**. Other ready endpoints still run. Coverage is partial, and an exit of zero alone says nothing about full conformance. HTTP/1.1 reports [unchecked request framing cases](RULES.md) even without an echo route.

Choose `json`, `csv`, `markdown` or `text` with `--format` or `RFC_TESTS_FORMAT`. The CLI defaults to JSON and `check.yaml` to text. Every reported rule, including coverage gaps, links to its source section in all four formats. Add `--verbose` for passing checks and all evidence in human-readable reports.

| `--fail-on` or `RFC_TESTS_FAIL_ON` | When the validator exits nonzero |
|---|---|
| `none` (default) | Only errors preventing a usable report (3). |
| `violation` | Any violation (1). |
| `warning` | Any violation or warning (1). |
| `incomplete` | Any violation (1), otherwise blocked work (2). |

Errors exit 3 under every policy. Unimplemented checks are coverage gaps. SSE uses the WHATWG HTML Standard and has a separate violation count.

[Usage and reporting](USAGE.md) · [Coverage limits](USAGE.md#coverage-and-evidence) · [Rule reference](RULES.md) · [Report schema](contracts/report.schema.json) · [MIT license](LICENSE) · [Third-party terms](USAGE.md#license)
