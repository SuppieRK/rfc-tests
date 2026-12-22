# rfc-tests

[![SonarQube Quality Gate](https://sonarcloud.io/api/project_badges/measure?project=SuppieRK_rfc-tests&metric=alert_status)](https://sonarcloud.io/summary/overall?id=SuppieRK_rfc-tests&branch=main)

Check one origin server container against selected HTTP standards. The validator treats the server as a black box. It checks readiness first, skips protocols you omit and reports violations without failing the run by default.

[Run your image](#run-your-image) · [CI example](#github-actions-example) · [Custom targets](#custom-targets) · [Report formats](#report-formats) · [Exit codes](#selection-and-outcomes) · [Coverage](#coverage-and-evidence)

## Server image checklist

Use a disposable **Linux amd64** server on an isolated network. Some checks send malformed requests. Keep test routes private. If rate limits or automatic blocking interfere, disable them only on this instance.

Start the server without manual steps. Listen on `0.0.0.0` and keep the process running. Use the Docker alias `origin`. Serve the selected routes directly without login, cookies or redirects. No host ports or Dockerfile `EXPOSE` lines are needed.

| Starter in `/targets/` | Default listener | What to serve |
|---|---|---|
| [HTTP/1.1](testdata/http1-only.json) | TCP 8080 | `GET /static/file` returns 200 and exactly `0123456789` with identity encoding. Use ten ASCII bytes with no newline. |
| [HTTP/2](testdata/http2-only.json) | TLS on TCP 8443, ALPN `h2` | Same file and response. |
| [HTTP/3](testdata/http3-only.json) | QUIC v1 on UDP 8443, ALPN `h3` | Same file and response. |
| [WebSocket](testdata/websocket-only.json) | HTTP/1.1 on TCP 8080 | Accept Upgrade version 13 at `/websocket` without requiring a subprotocol or compression. Echo each valid text message unchanged. |
| [SSE](testdata/sse-only.json) | HTTP/1.1 on TCP 8080 | `GET /events` returns 200 and `Content-Type: text/event-stream`. Send `data: ready\n\n` in UTF-8 with real newlines, then close the response. |

Accept `app.example.test:8080` or `app.example.test:8443` on the matching port. For HTTPS, see [TLS setup](#tls-setup). WebSocket and SSE work without a file. See [other stream options](#choose-endpoints) and [optional HTTP/1.1 routes](#public-routes-for-the-extended-checks).

## Run your image

Both Compose files use `linux/amd64`. ARM hosts need [amd64 emulation](https://docs.docker.com/build/building/multi-platform/).

| Image | Versioned tag |
|---|---|
| Validator | `ghcr.io/suppierk/rfc-tests:0.1.2` |
| [Server base](#build-the-static-file-base-image) with `/static/file` | `ghcr.io/suppierk/rfc-tests:static-files-0.1.2` |

[check.yaml](check.yaml) starts your server on a private network and checks HTTP/1.1. From the repository root, replace `my-server:1.0` with your image. To pin the release, run `export VALIDATOR_IMAGE=ghcr.io/suppierk/rfc-tests:0.1.2` first.

```sh
export SERVER_IMAGE=my-server:1.0
docker compose -f check.yaml up --abort-on-container-exit --exit-code-from validator
docker compose -f check.yaml down
```

Change `TARGET_FILE` to select another starter. This example writes only the SSE report to `report.json`.

```sh
TARGET_FILE=./testdata/sse-only.json RFC_TESTS_FORMAT=json \
  docker compose -f check.yaml run --rm -T validator > report.json
docker compose -f check.yaml down
```

<details>
<summary>Add the file to your server image</summary>

### Build the static file base image

If your image already serves the expected bytes, skip this step. The server base contains only the [read-only file](testdata/static/file) at `/static/file`. Your server must serve it.

Copy the file into your document root. Replace `your-server:tag` and `/srv/www` as needed.

```dockerfile
FROM ghcr.io/suppierk/rfc-tests:static-files-0.1.2 AS files
FROM your-server:tag
COPY --from=files /static/file /srv/www/static/file
```

For a standalone Linux amd64 executable that runs on scratch, use the base directly.

```dockerfile
FROM ghcr.io/suppierk/rfc-tests:static-files-0.1.2
COPY server /server
USER 65532:65532
ENTRYPOINT ["/server"]
```

Build with `docker build --platform linux/amd64 -t my-server:1.0 .`. Any binary you copy must already target Linux amd64. Then [run your image](#run-your-image).

To build the base locally, run this command and use `rfc-tests-static:local` in either example.

```sh
docker build --platform linux/amd64 --target static-files -t rfc-tests-static:local .
```

</details>

## Selection and outcomes

The CLI runs the [categories](#server-image-checklist) in your target. Use `--only http1,sse` to narrow the selection. `--only=` selects nothing. The client never switches protocols after a failed negotiation.

`--fail-on` overrides `RFC_TESTS_FAIL_ON`. It changes only the exit code.

| Policy | Exit for a usable report |
|---|---|
| `none` (default) | 0, including violations, warnings, blocked work and an empty selection. |
| `violation` | 1 for any violation, otherwise 0. |
| `warning` | 1 for any violation or warning, otherwise 0. |
| `incomplete` | 1 for any violation. Otherwise 2 if selected work was blocked, or 0. |

All policies return 3 for invalid input or an unusable report. Check `selection` for an empty run. A coverage gap alone never causes exit 2. [SSE](https://html.spec.whatwg.org/multipage/server-sent-events.html) has a separate violation count.

## Report formats

Choose `json`, `csv`, `markdown` or `text` with `--format` or `RFC_TESTS_FORMAT`. The flag takes priority. The CLI defaults to `json` and [check.yaml](check.yaml) defaults to `text`.

- `text` and `markdown` group scenarios by rule. Add `--verbose` for passes, readiness details, evidence and all gaps. Short names `txt` and `md` also work.
- `json` and `csv` include every observation. CSV has rows for readiness, findings and gaps. Empty selections have one summary row. An apostrophe protects spreadsheet-sensitive values.

Each finding links to its source. Use `outcome` to judge the result. A `fail` breaks a mandatory rule, including grammar. A `warning` flags a missed recommendation. A `pass` or `info` never fails the run.

<details>
<summary>Report fields, counts and file output</summary>

[Report revision 3](contracts/report.schema.json) requires `source` on findings and gaps. Update revision 2 readers. Each finding includes `level`, `requirement` and any applicable `condition`. The report includes `failOn` and `exitCode`.

`relatedSources` lists extra clauses or errata as a JSON array or space-separated CSV field. Markdown links each rule. Text prints the URLs below it. Autobahn errors cite the tool. Readiness has no standards verdict.

Summaries count each rule once per scope. A violation takes priority over a warning, then a pass, then an unchecked rule. Counts exclude information and inapplicable conditions.

The CLI writes one report to stdout and errors to stderr. Use `--report` for a file in a writable directory. The extension does not select the format. The CLI opens a temporary file before connecting and replaces the report after a successful write. Unix files use `0644` subject to umask and retain stricter read permissions on replacement.

</details>

## GitHub Actions example

After checkout, build your image as `my-server:ci`. Keep [check.yaml](check.yaml), [the HTTP/1.1 target](testdata/http1-only.json) and the [trust directory](testdata/trust) in the same relative locations. This step fails on violations or blocked work.

```yaml
- name: Check HTTP/1.1 conformance
  env:
    SERVER_IMAGE: my-server:ci
    VALIDATOR_IMAGE: ghcr.io/suppierk/rfc-tests:0.1.2
    RFC_TESTS_FAIL_ON: incomplete
  run: |
    trap 'docker compose -f check.yaml down -v' EXIT
    docker compose -f check.yaml run --rm -T validator
```

## TLS setup

Use a certificate valid for `app.example.test`. Keep the private key on the server. Copy only the issuing CA's public PEM certificate into `./trust/origin-ca.pem`. Give UID 65532 read access.

With Compose, set `CA_DIR=./trust TARGET_FILE=./testdata/http2-only.json`. For HTTP/3, use `http3-only.json`.

<details>
<summary>Run HTTP/2 or HTTP/3 without cloning the repository</summary>

Replace the CA path and server image. Change `http2-only.json` to `http3-only.json` for QUIC.

```sh
mkdir -p trust
cp /path/to/issuing-ca.pem trust/origin-ca.pem
docker network create --internal rfc-check
docker run --platform linux/amd64 -d --name origin --network rfc-check my-server:1.0
docker run --platform linux/amd64 --rm --network rfc-check \
  --mount "type=bind,source=$PWD/trust,target=/trust,readonly" \
  ghcr.io/suppierk/rfc-tests:latest verify \
  --target /targets/http2-only.json --ca-dir /trust --wait 15s --format text
docker stop origin
docker rm origin
docker network rm rfc-check
```

</details>

## Custom targets

Copy a starter or the [combined target](testdata/target.json). Pass the [target file](contracts/target.schema.json) to the validator with `TARGET_FILE` or `--target`.

- Set `container` to the network alias. Change `targetRevision` when the build or configuration changes.
- Give each listener an ID, destination, protocol, transport and authority. Reference its ID in `suites.http1[].endpoint` or the corresponding suite. For example, connect to `origin:8080` and send `app.example.test:8080` as the authority. Only the destination must resolve. Its host must match `container` or be loopback.
- For HTTP, set `path` and `identityHex` to the file path and known bytes in hex. Keep the file and its ETag stable across GET, HEAD and query changes.
- For TLS, match `serverName` and ALPN. Use `"trust": "system"` or set `trust` to the name of a `<name>.pem` bundle under `--ca-dir`.

Use `--wait 15s` to retry readiness checks during startup. The CLI defaults to zero and `check.yaml` to 15 seconds. All selected checks share this window. HTTP/2 and HTTP/3 retry until the file matches. If time runs out, the report keeps the last response and blocks file comparisons. Each exchange has its own `--timeout` of five seconds by default. The validator never retries verdicts.

<details>
<summary>WebSocket, SSE and optional HTTP/1.1 routes</summary>

### Choose endpoints

For WebSocket over [HTTP/2](https://www.rfc-editor.org/rfc/rfc8441.html#section-3) or [HTTP/3](https://www.rfc-editor.org/rfc/rfc9220.html#section-3), select `extended-connect` and advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL=1`.

SSE `finite` and `prefix` require 200 and one `text/event-stream` media type. A mismatch blocks the check. Use `finite` for a closed response up to 256 KiB. For an open stream, `prefix` reads up to 16 KiB once. It cannot judge the stream ending. Use `capacity` only to simulate exhaustion with `X-Example-Capacity: exhausted`. Without that marker, the recommendation is unobservable. No load is generated.

### Public routes for the extended checks

The [extended HTTP/1.1 target](testdata/http1.json) uses these routes. Omit keys for routes you do not serve. Only the file is required.

| Route | Key | Expected response |
|---|---|---|
| `GET /static/file` | `path` and `identityHex` | 200 with the same bytes even with an unrelated query parameter. |
| `POST /echo` | `echoPath` | Read the entire request. Return 200 with the decoded body only, including an empty body. The first request sends `test`. OPTIONS is optional. |
| `GET /field` | `fieldPath` | 200 with the first parsed `X-Example` value, initially `normal`. Preserve the bytes. |
| `POST /message` | `messagePath` | Read one `message/http` response as data. Return 200 with its first `X-Example` value, initially `normal`. Never forward the message. |
| `GET /self` | `uriPath` | 200 with the absolute URI, including the non-default port and original query order. Return plain text without a trailing newline. |
| `GET /busy` | `busyPath` | Always return 503 on this route only. Keep it out of health checks. |

### Virtual hosts, clock and request limits

For `alternateAuthority`, serve `/self` on both `app.example.test:8080` and `other.example.test:8080`. Each must return its own URI, such as `http://app.example.test:8080/self?part=one&part=two`. This adds a seventh readiness check. `OPTIONS *` needs no `/*` route. Conditional and range checks use the file. No `/conditional`, `/range`, `/health` or `/metrics` route is required.

Set `hasClock` only when known. With `true`, checks require Date on audited 2xx, 3xx and 4xx responses. With `false`, the server must omit Date. The validator checks the syntax of supplied dates. See [RFC 9110 section 6.6.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-6.6.1).

Declare `longestMethodBytes` (4–63) or `targetLimitBytes` (8–32768) only for known limits. The target length excludes method, separators and version. Allow query padding. Set `nonPersistent` only if the listener disables persistence.

</details>

## Coverage and evidence

**A zero exit code does not prove full conformance.** See the [rule reference](RULES.md) and [implemented plan](internal/verify/plan.go) (`origin-wire-9`). It uses only network exchanges, never follows redirects and performs no benchmarks.

- `complete` is true when all selected checks finish. A failed readiness check blocks only the checks that depend on it. Check the bind address, port, authority, status and exact file bytes first.
- `inventoryComplete` remains false. A `not-exercised` rule lacked an applicable observation. An `unimplemented` gap has no check.
- HTTP/1.1 lists six unchecked request framing requirements and two missing request scenarios on each echo route or the first file per endpoint. A passing response check says nothing about those requests.

<details>
<summary>Protocol checks and limits</summary>

### HTTP/1.1 checks

The file checks cover HTTP/1.0 compatibility, response syntax, conditional requests, ranges and connection handling. The server may ignore a range. A changed ETag prevents a stale length comparison. The echo route covers fixed and chunked bodies, incomplete TCP uploads, transfer coding, extensions and 100 Continue.

The client uses a fresh connection for each malformed request. Only valid requests share a pipeline. The validator checks MIME line limits where applicable and reads `message/http` and `application/http` bodies in memory without replay. It limits each header section to 64 KiB, interim replies to 32 and captured data to the expected size plus 256 KiB.

### Connection outcomes

A reset counts as closure only after a response with a known boundary. It cannot prove a graceful TLS shutdown. A silent EOF is valid after a truncated upload. Partial replies stay inconclusive.

[RFC 9112 section 9.6](https://www.rfc-editor.org/rfc/rfc9112.html#section-9.6) sets no deadline for closure. A timeout blocks a mandatory closure check. For the [section 2.2 recommendation](https://www.rfc-editor.org/rfc/rfc9112.html#section-2.2), a complete reply without observed closure gives a warning.

### Other protocols

- [HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2) and [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2) are experimental. The client reads raw GET and HEAD frames and checks field names, connection fields, pseudo-field order and status. HTTP/2 also checks initial SETTINGS and frame size. Framing, compression and QUIC coverage is partial. Neither h2spec nor h3spec runs.
- WebSocket uses [Autobahn Testsuite](https://github.com/crossbario/autobahn-testsuite) cases `6.2.3`, `6.3.1` and `6.3.2` for fragmented text and invalid UTF-8. Go handles [Upgrade](https://www.rfc-editor.org/rfc/rfc6455.html#section-4), [HTTP/2 CONNECT](https://www.rfc-editor.org/rfc/rfc8441.html#section-5) and [HTTP/3 CONNECT](https://www.rfc-editor.org/rfc/rfc9220.html#section-3). It checks the handshake, Ping/Pong, flags, control frames, selected Close codes and closure. Reports include the upstream case and result. Extensions are outside this plan.
- SSE checks opening status, media type, charset, UTF-8, lines and blocks. Browser dispatch, retry and replay are outside the sender checks.

</details>

## Local development

<details>
<summary>Docker commands, sample server and Go CLI</summary>

### Run a custom target with Docker

For a local Compose build, run `docker build --platform linux/amd64 -t rfc-tests:local .` and `export VALIDATOR_IMAGE=rfc-tests:local`.

Build from the repository root. Replace `your-server:tag` and wait for the server to start.

```sh
docker build --platform linux/amd64 -t rfc-tests .
docker network create --internal rfc-check
docker run --platform linux/amd64 -d --name origin --network rfc-check your-server:tag
```

```sh
docker run --platform linux/amd64 --rm --network rfc-check --mount "type=bind,source=$PWD/testdata/http1-only.json,target=/input/target.json,readonly" rfc-tests verify --target /input/target.json --only http1 --format json
```

Use `testdata/http1.json` for optional routes. Remove the temporary server and network after the run. For HTTP and SSE only, use `docker build --platform linux/amd64 --target http-only -t rfc-tests-http .`.

### Run the two-container example

The [sample origin](testdata/origin/main.go) runs all five suites on a private network. It shares only its temporary public certificate.

```sh
docker compose up --build --abort-on-container-exit --exit-code-from validator
docker compose down -v
```

To save reports without Compose logs, run the validator separately.

```sh
docker compose up -d --build --wait origin
docker compose build validator
docker compose run --rm --no-deps -T validator > report.json
docker compose run --rm --no-deps -T -e RFC_TESTS_FORMAT=csv validator > report.csv
docker compose run --rm --no-deps -T -e RFC_TESTS_FORMAT=markdown validator > report.md
docker compose run --rm --no-deps -T -e RFC_TESTS_FORMAT=text validator > report.txt
docker compose down -v
```

To select one suite after startup, use `docker compose run --rm --no-deps -T validator verify --target /input/target.json --ca-dir /trust --only http3`.

### Local Go workflow

Use Go 1.27.5 or later. Native WebSocket runs need `wstest` on PATH from Autobahn Testsuite 25.10.1. Missing or invalid upstream reports leave the run incomplete. For a published host port, set `destination` to `127.0.0.1:8080` and keep the virtual host in `authority`.

```powershell
$env:GODEBUG = "http2xconnect=1"  # Enable extended CONNECT on the Go test server
go test ./...
go vet ./...
go build -o rfc-tests.exe ./cmd/rfc-tests
./rfc-tests.exe verify --target ./target.json --timeout 5s --report ./report.json
```

[Target schema](contracts/target.schema.json) · [Report schema](contracts/report.schema.json)

</details>

<details>
<summary>Continuous integration and releases</summary>

Run `bash scripts/validate.sh` with Go, Git and a C compiler. It checks formatting, modules, vet, [lint rules](.golangci.yml), race tests and 80% statement coverage per internal package.

The [Build workflow](.github/workflows/build.yml) repeats these checks and tests the packaged validator and both TLS starters. SonarQube Cloud imports coverage on pushes to `main` and pull requests.

The [compatibility matrix](testdata/servers/Dockerfile) checks readiness, protocol, HEAD behavior and report fields. CI fails if the observed failures differ from the [reviewed list](testdata/servers/violations.json). These results apply only to the pinned samples.

| Sample | Observed behavior | Requirement |
|---|---|---|
| nginx | OPTIONS returned 405 without listing GET in Allow. | [RFC 9110 section 10.2.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.1) |
| Node and Jetty | A wildcard If-None-Match GET returned 200 for an existing file. | [RFC 9110 section 13.1.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.2) requires 304. |
| Apache and Node | Duplicate or invalid Host fields received 200 with absolute-form targets. Node also returned 200 for origin-form. | [RFC 9112 section 3.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2) requires 400. [Section 3.2.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.2) selects the authority from the absolute URI. We interpret that routing rule as independent of Host validation. |

To release, run **Build** on `main`, enable `publish` and enter an unused version such as `0.1.2`. CI requires passing tests, a passing Sonar quality gate and zero open issues for that commit. It publishes the tested images, creates the Git tag and generates a GitHub Release. Validator tags are `latest`, the full commit SHA and the version. The base uses `static-files`, `static-files-<SHA>` and `static-files-<version>`.

</details>

## License

The project's original code and documentation use the [MIT license](LICENSE). The [Autobahn case definitions](internal/verify/autobahn.go) retain their [Apache 2.0 license](third_party/autobahn/LICENSE). Third-party software retains its own terms.
