# rfc-tests

Run a black-box conformance check against **one origin server container**. Choose the protocols your image offers. The validator checks readiness first and reports findings without failing the process by default.

[Run your image](#run-your-image) · [CI example](#github-actions-example) · [Custom targets](#custom-targets) · [Report formats](#report-formats) · [Exit codes](#selection-and-outcomes) · [Coverage](#coverage-and-evidence)

## Server image checklist

These are the defaults for the five starter files bundled under `/targets/` in the validator image. You can [change the addresses, ports, paths and expected bytes](#custom-targets).

| To test | What your image must provide |
|---|---|
| Always | Start with the normal entry point, without manual steps. Stay running. Listen on `0.0.0.0` inside the container and accept connections through the Docker alias `origin`. Serve the selected routes directly without login, cookies or redirects. |
| [HTTP/1.1](testdata/http1-only.json) | Plain TCP 8080, authority `app.example.test:8080`. `GET /static/file` with identity encoding returns 200 and exactly `0123456789`, ten ASCII bytes with no newline. Keep the representation stable across requests. |
| [HTTP/2](testdata/http2-only.json) | TCP 8443, TLS with ALPN `h2`, authority `app.example.test:8443`. Serve the same file. |
| [HTTP/3](testdata/http3-only.json) | UDP 8443, QUIC v1 with ALPN `h3`, authority `app.example.test:8443`. Serve the same file. |
| [WebSocket](testdata/websocket-only.json) | HTTP/1.1 Upgrade on `app.example.test:8080/websocket`. Accept version 13 without requiring a subprotocol or compression. Echo each complete valid text message unchanged. |
| [Server-Sent Events](testdata/sse-only.json) | `GET /events` on `app.example.test:8080` returns 200 with `Content-Type: text/event-stream`. Send a complete UTF-8 event such as `data: ready\n\n` with real newlines, then end the response. |

- Use a disposable instance on an isolated test network. The validator opens many short connections and includes malformed requests. Disable rate limits and automatic blocking **only on that instance**. Neither a published host port nor a Dockerfile `EXPOSE` declaration is required.
- TLS listeners need a certificate valid for `app.example.test`. See [TLS setup](#tls-setup).
- WebSocket and SSE work independently of the file checks. For WebSocket over [HTTP/2](https://www.rfc-editor.org/rfc/rfc8441.html#section-3) or [HTTP/3](https://www.rfc-editor.org/rfc/rfc9220.html#section-3), select `extended-connect` and advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL=1`. See the [combined target](testdata/target.json) and [open SSE stream options](#choose-endpoints).
- For more HTTP/1.1 checks, see the [optional routes](#public-routes-for-the-extended-checks) for `/echo`, `/field`, `/message`, `/self` and `/busy`. A [static file base image](#build-the-static-file-base-image) is also available.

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

## Selection and outcomes

The five [independent categories](#server-image-checklist) are `http1`, `http2`, `http3`, `websocket` and `sse`. Without a filter, the CLI selects declared suite entries. `--only http1,sse` narrows them. `--only=` selects nothing. An omitted or empty category creates zero work. A declared endpoint that cannot be reached or negotiated blocks its dependent scopes.

Set `--fail-on` or `RFC_TESTS_FAIL_ON`. The flag overrides the environment. The policy changes the process exit code without changing any finding.

| Policy | Exit for a usable report |
|---|---|
| `none` (default) | 0, including violations, warnings, blocked work and an empty selection. |
| `violation` | 1 for any violation, otherwise 0. |
| `warning` | 1 for any violation or warning, otherwise 0. |
| `incomplete` | 1 for any violation. Otherwise 2 if selected work was blocked, or 0. |

All policies use exit 3 for invalid arguments, invalid configuration or an unusable report. Inspect `selection` to distinguish an empty run. A coverage gap alone never causes exit 2. SSE uses the [WHATWG HTML Standard](https://html.spec.whatwg.org/multipage/server-sent-events.html) and has a separate violation count.

## Report formats

The validator writes one report per run to standard output. Choose a format with `--format json|csv|markdown|text`. An explicit flag overrides `RFC_TESTS_FORMAT`, which defaults to `json` in the CLI and `text` in [check.yaml](check.yaml). Short forms `md` and `txt` also work. A filename extension never changes the format. JSON is validated against the report schema before any rendering. CSV includes readiness, finding and gap records, or one summary for an empty selection. Spreadsheet-sensitive values are prefixed with an apostrophe in CSV.

Text and Markdown count each rule once per scope, grouped by protocol and carrier. A violation takes priority over a warning, then a pass, then an unchecked rule. Information and inapplicable conditions do not add to the totals. Each rule appears once per scope in each outcome section, with the affected scenarios and their expected and observed results underneath. JSON and CSV keep individual observations. Use `--verbose` for passes, readiness details, evidence, and all gaps. JSON and CSV always include the details.

[Report revision 3](contracts/report.schema.json) requires a `source` URL on coverage gaps as well as findings. Update consumers that validate against revision 2. JSON and CSV carry the URL in `source`, Markdown links the rule identifier and plain text prints the URL beneath each displayed rule. The URLs lead to the relevant RFC section or appendix, or to the WHATWG HTML clause for SSE. When a rule also relies on another clause or erratum, `relatedSources` lists its URLs as a JSON array or a space-separated CSV field. Text and Markdown show these under the rule. Autobahn client errors cite the tool itself. Readiness describes the local test contract and has no standards verdict.

The report includes `failOn` and `exitCode`. Each finding carries the published `level`, `requirement`, applicable `condition` and source link. Read `outcome` to determine severity. A `fail` counts as a violation, including mandatory grammar and protocol requirements without a literal MUST keyword. A `warning` marks a missed recommendation such as SHOULD. A `pass` or `info` never triggers a failure. The [rule reference](RULES.md) preserves the source wording and descriptive labels.

Omit `--report` to print the chosen format to stdout. Errors go to stderr. The CLI opens a temporary file before contacting the origin and replaces the report after a successful write. The directory must exist and be writable. New Unix reports request mode `0644` subject to umask. Replacing an existing report preserves stricter read permissions. Each exchange gets its own deadline, defaulting to five seconds.

## Custom targets

Copy a starter or the [combined target](testdata/target.json) and edit it to match your image. The [target file](contracts/target.schema.json) stays with the validator. Set `TARGET_FILE` in Compose or pass `--target` to the CLI. Supply the server image tag or digest, required environment variables and mounts, startup command and readiness signal separately.

- `container` identifies the service name or alias on the shared network. `targetRevision` identifies the exact build and test configuration. Replace the sample revision with your own when recording results. Use a new revision when the build or configuration changes.
- For each listener, supply its ID, destination with internal port, protocol, transport and expected authority. `suites.http1[].endpoint` references that ID. Multiple listeners can belong to one container. The destination host must match `container` or be loopback. For example, the validator connects to `origin:8080` and sends `app.example.test:8080` as the HTTP authority. Only the destination needs to resolve on the network.
- For HTTP suites, set `path` and `identityHex` to the resource path and its independently known bytes in hexadecimal. The validator compares a fresh GET and HEAD. Keep the content and its validators stable, including across unrelated query variations. Use the server's own method and error handling and connect to it directly without an intermediary.
- For TLS, present a certificate for `serverName` and negotiate the ALPN value of the selected binding. Provide the public CA bundle to the validator if system trust is insufficient. Set `trust` to `system` or mount a named `<name>.pem` bundle under `--ca-dir` and use the bundle name. Keep the private key in the server's environment.
- Set `hasClock` on any HTTP/1.1, HTTP/2 or HTTP/3 suite entry when known. With `true`, the validator requires Date in audited 2xx, 3xx and 4xx responses. With `false`, the origin must omit Date. Omit the option when clock availability is unknown. The syntax check still runs on supplied dates. See [RFC 9110 section 6.6.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-6.6.1).
- Declare `longestMethodBytes` (4–63) or `targetLimitBytes` (8–32768) only for known limits. The latter is the request-target length, excluding method, separators and version. The boundary resource must accept padding in its query. Set `nonPersistent` only when the listener is configured without persistence.
- Leave absent protocols out of `suites`. The client never switches protocols after a failed negotiation.

### Choose endpoints

WebSocket and SSE each need only their own route and carrier binding. Neither requires a file or a separate HTTP suite.

For SSE, `finite` and `prefix` need status 200 and a single parseable `text/event-stream` media type. A missing route or another response blocks that scope without recording a server violation. The capacity sample is exempt. Use `prefix` for an open stream. The client takes one bounded read of up to 16 KiB. It cannot infer an invalid ending from its own stop. Finite samples have a 256 KiB observation limit. Use `capacity` only for a provider-supplied response simulating exhausted capacity. Include `X-Example-Capacity: exhausted` to identify that condition. This marker belongs to the test contract. Without it, the recommendation is unobservable. No load is generated.

### Public routes for the extended checks

The [extended target file](testdata/http1.json) selects all six paths below. Only the first is required for a minimal HTTP/1.1 entry. Omit an optional key in the runner configuration when your image does not provide that capability. Each declared route needs to be usable without credentials. Keep test-only routes on a private test network.

| Image must serve | Runner key | Contract for the image |
|---|---|---|
| `GET /static/file` | `path` and `identityHex` | Return the stable identity bytes above. Serve the same representation with an unrelated query parameter. Support normal GET and HEAD semantics. The runner also sends resource and server-wide OPTIONS. |
| `POST /echo` | `echoPath` | Read the entire request before returning success. Return **200** and the exact content bytes after HTTP transfer decoding. The initial POST contains `test`. Return exactly those four bytes. Preserve an empty body. Do not echo headers or framing. Optionally do the same for OPTIONS on this route. |
| `GET /field` | `fieldPath` | Return **200** with exactly the first parsed `X-Example` field value as body bytes. The initial value is `normal`. Preserve opaque octets, without transcoding or adding a newline. |
| `POST /message` | `messagePath` | Consume one `message/http` response carried as data. Return **200** with its first embedded `X-Example` value. The initial embedded value is `normal`. Never dispatch or forward the embedded message. |
| `GET /self` | `uriPath` | Return **200** with one absolute URI as plain text, built from the effective target. Include scheme, authority with non-default port, path and original query order. Return no HTML, quotes or trailing newline. For example, `http://app.example.test:8080/self?part=one&part=two`. |
| `GET /busy` | `busyPath` | Always return **503** for this one route. Keep the rest of the server available. This simulates temporary unavailability without generating load. |

For `alternateAuthority`, serve `/self` on **both** `app.example.test:8080` and `other.example.test:8080` on the same listener. Each ordinary GET must yield its own distinct absolute link. This adds a seventh readiness scope without adding another path or container. Omit `alternateAuthority` for a single virtual host.

`OPTIONS *` is a request to the server as a whole. It needs no `/*` route. The validator uses the static resource itself for conditional and range requests. No separate `/conditional`, `/range`, `/health` or `/metrics` route is required. An optional Docker health check should reflect readiness to serve the normal static resource. It must not depend on the deliberately unavailable `/busy` route.

### Build the static file base image

Build once from this repository on the same Docker builder as your server image.

```sh
docker build --target static-files -t rfc-tests-static:1 .
```

This local image contains a single [read-only file](testdata/static/file) at `/static/file` with the exact bytes expected by the sample target files. It contains no executable or entry point. The server container serves the file through its own HTTP implementation. No volume, initialization script or extra running container is required.

For an existing server image, copy the file to its document root during the build. Replace the server image and `/srv/www` with your own values.

```dockerfile
FROM rfc-tests-static:1 AS files
FROM your-server:tag
COPY --from=files /static/file /srv/www/static/file
```

For a self-contained server executable that runs on scratch, use the base image directly. Configure the executable to serve `/static/file` from disk.

```dockerfile
FROM rfc-tests-static:1
COPY server /server
USER 65532:65532
ENTRYPOINT ["/server"]
```

Start the resulting image using [Run your image](#run-your-image). The validator reads the expected bytes from `identityHex` and checks the public HTTP response independently. Your own stable file is also supported.

### Run a custom target with Docker

From the repository root, build the validator once. Replace `your-server:tag` with the image to test and supply its normal runtime options. The example uses a new private network and the minimum contract.

```sh
docker build -t rfc-tests .
docker network create --internal rfc-check
docker run -d --name origin --network rfc-check your-server:tag
```

Wait for the server's own startup signal. Then run the validator. This bind mount works in a POSIX shell and PowerShell from the repository root.

```sh
docker run --rm --network rfc-check --mount "type=bind,source=$PWD/testdata/http1-only.json,target=/input/target.json,readonly" rfc-tests verify --target /input/target.json --only http1 --format json
```

Use `testdata/http1.json` for the HTTP/1.1 routes, or substitute your own configuration file. When finished, stop and remove only the temporary container and network you created for this run.

If the static scope is blocked, check the bind address, service name, port, authority, status and exact response bytes first. A blocked scope contributes no RFC verdicts. Other ready scopes still run. An omitted route schedules no work. See [coverage](#coverage-and-evidence) and [exit codes](#selection-and-outcomes).

For HTTP and SSE only, build a smaller image with `docker build --target http-only -t rfc-tests-http .`. This image omits the upstream WebSocket runtime. Use the default image for WebSocket runs.

Use `--wait 15s` to retry blocked readiness checks during startup. For HTTP/2 and HTTP/3, the client retries until the expected file matches. If the window expires, the last response still supplies protocol evidence and missing file comparisons stay blocked. The window is shared across the selected scopes. It defaults to zero in the CLI and 15 seconds in [check.yaml](check.yaml). Individual exchanges still use `--timeout`. The client does not retry conformance verdicts.

## Coverage and evidence

The [implemented plan](internal/verify/plan.go) is versioned as `origin-wire-9`. Its coverage is partial.

- **HTTP/2 and HTTP/3 are experimental.** The validator reads GET and HEAD frames directly, including response fields before normalization. It checks [HTTP/2 field rules](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2) and [HTTP/3 field rules](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2), including names, connection fields, pseudo-field ordering and status. HTTP/2 also checks the initial SETTINGS and frame size limit. An incorrect file blocks file comparisons while preserving attributable protocol evidence. The report lists selected outstanding checks. Full framing, compression and QUIC transport coverage remains open. Neither h2spec nor h3spec runs.
- **WebSocket** uses [Autobahn Testsuite](https://github.com/crossbario/autobahn-testsuite) cases `6.2.3`, `6.3.1` and `6.3.2` for valid fragmented text and invalid UTF-8. Go establishes the actual [Upgrade](https://www.rfc-editor.org/rfc/rfc6455.html#section-4), [HTTP/2 CONNECT](https://www.rfc-editor.org/rfc/rfc8441.html#section-5) or [HTTP/3 CONNECT](https://www.rfc-editor.org/rfc/rfc9220.html#section-3) exchange. The packaged client supplies the case frames over loopback and receives the observed server frames. Go checks the opening, Ping/Pong, observed frame flags, control frames, selected Close codes and transport closure separately. Readiness requires the opening status, leaving handshake field checks to verification. A remote stream cancellation is distinct from a local timeout. See [RFC 8441 section 5](https://www.rfc-editor.org/rfc/rfc8441.html#section-5) and [RFC 9220 section 3](https://www.rfc-editor.org/rfc/rfc9220.html#section-3). Reports retain the case ID and upstream outcome. The full Autobahn suite and extension negotiation are outside this plan.
- **SSE** records opening status and media type, then checks applicable charset, UTF-8, line and block rules. Browser dispatch, retry and replay behavior are outside the sender checks.

The [rule reference](RULES.md) lists the reportable checks and their sources. HTTP/1.1 reports six unimplemented request framing requirements and two missing scenarios for partially covered rules. These gaps appear on each selected echo route or, without an echo route, on the endpoint's first file scope. A passing response check for a partially covered rule does not establish request coverage.

`complete` describes execution of the selected implemented plan. `inventoryComplete` remains false. A `not-exercised` gap means a selected rule had no applicable observation or separate result, for example when no ETag was supplied. It adds no violation and does not by itself block execution. An `unimplemented` gap identifies missing coverage and leaves the plan exit code unchanged. An exit of zero makes no claim of whole-RFC conformance. The report retains individual observations and counts each failing rule once per scope. Recommendations can produce warnings. Missing evidence, including timeouts, can block a check. Raw response parsing bounds each header section at 64 KiB, limits informational replies to 32 and bounds captured bytes by the expected resource size plus 256 KiB. No performance testing is performed.

### HTTP/1.1 checks

Every declared scope finishes readiness before any conformance verdict. A blocked scope has no verdicts. Other ready scopes continue. Use a disposable test instance with stable resources. The validator uses only public network exchanges. It never follows redirects or inspects the origin container.

The echo scope covers fixed and chunked requests, incomplete uploads on TCP, transfer coding, extensions and 100 Continue. The static scope includes HTTP/1.0 compatibility, HTTP/1.1 response syntax, conditional requests, ranges and connection handling.

The GET route also checks the declared MIME transfer line limits and inspects `message/http` or `application/http` bodies when present. Enclosed messages stay in memory and are never replayed. A public GET with no MIME feature incurs no MIME verdict.

A range request may be ignored. A different ETag prevents a length comparison against stale data. Each malformed request uses a fresh connection with no follow-up. Cases include malformed Host fields in both origin and absolute form, invalid percent escapes, missing colons, whitespace before the colon and nonnumeric Content-Length. The pipeline uses only well-formed requests.

### Connection outcomes

The report distinguishes an orderly EOF, a TCP reset and a local timeout. A reset counts as termination for a closure check only after a response whose boundary can be established independently. It cannot establish graceful TLS shutdown. A silent EOF is permitted after a truncated upload. Partial replies stay inconclusive.

[RFC 9112 section 9.6](https://www.rfc-editor.org/rfc/rfc9112.html#section-9.6) requires the server to initiate closure but specifies no time limit. A local timeout alone blocks a mandatory closure check. For the [section 2.2 recommendation](https://www.rfc-editor.org/rfc/rfc9112.html#section-2.2), a complete reply without observed closure by the deadline yields a warning.

## Run the two-container example

From the repository root with Docker Compose available, run

```sh
docker compose up --build --abort-on-container-exit --exit-code-from validator
docker compose down -v
```

This optional smoke test starts a [sample origin](testdata/origin/main.go) on an isolated network with all five suites. It creates a temporary certificate and shares only the public certificate with the validator. To run just one category, use `docker compose run --rm --no-deps -T validator verify --target /input/target.json --ca-dir /trust --only http3` after starting the origin and building the validator. Use [Run your image](#run-your-image) for your own server. To save a report without Compose log prefixes, run the validator as a one-off service.

```sh
docker compose up -d --build --wait origin
docker compose build validator
docker compose run --rm --no-deps -T validator > report.json
docker compose run --rm --no-deps -T -e RFC_TESTS_FORMAT=csv validator > report.csv
docker compose run --rm --no-deps -T -e RFC_TESTS_FORMAT=markdown validator > report.md
docker compose run --rm --no-deps -T -e RFC_TESTS_FORMAT=text validator > report.txt
docker compose down -v
```

## Continuous integration

The [Build workflow](.github/workflows/build.yml) runs Go vet, race-enabled tests with coverage, a packaged run with `--fail-on incomplete` and both bundled TLS starters. SonarQube Cloud imports the coverage report using GitHub OIDC on pushes to `main` and pull requests.

The [compatibility matrix](testdata/servers/Dockerfile) checks readiness, protocol, HEAD behavior, report metadata and the [reviewed failures](testdata/servers/violations.json) for each pinned sample. CI fails when a failing rule or scenario appears or disappears. Review the exchange against the relevant section before updating the baseline. These observations apply to the supplied configurations only.

| Sample | Observed behavior | Requirement |
|---|---|---|
| nginx | OPTIONS returned 405 without listing GET in Allow. | [RFC 9110 section 10.2.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.1) |
| Node and Jetty | A wildcard If-None-Match GET returned 200 for an existing file. | [RFC 9110 section 13.1.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.2) requires 304. |
| Apache and Node | Duplicate or invalid Host fields received 200 with absolute-form targets. Node also returned 200 for origin-form. | [RFC 9112 section 3.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2) requires 400. [Section 3.2.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.2) selects the authority from the absolute URI. We interpret that routing rule as independent of Host validation. |

To publish, tag the tested commit on `main` with a numeric version such as `0.1.0`, push the tag and run **Build** on `main` with `publish` enabled. After the tests and compatibility matrix pass, the workflow pushes the tested Linux amd64 image to `ghcr.io/suppierk/rfc-tests` under its full commit SHA, `latest` and any `MAJOR.MINOR.PATCH` tags pointing at that commit. Ordinary pushes and pull requests never publish an image.

## Local Go workflow

Use Go 1.27.5 or later. For WebSocket runs, the Docker image includes Autobahn Testsuite 25.10.1. A native run needs `wstest` on PATH for upstream reports. Missing or invalid reports leave the run incomplete. Other categories have no Autobahn dependency. These commands work from the repository root. The host example assumes a target listening at the destination in your file. For a locally published port, change `destination` to `127.0.0.1:8080` and preserve the intended virtual host in `authority`.

```powershell
$env:GODEBUG = "http2xconnect=1"  # Enable extended CONNECT on the Go test server
go test ./...
go vet ./...
go build -o rfc-tests.exe ./cmd/rfc-tests
./rfc-tests.exe verify --target ./target.json --timeout 5s --report ./report.json
```

[Target schema](contracts/target.schema.json) · [Report schema](contracts/report.schema.json)

## License

The project's original code and documentation use the [MIT license](LICENSE). The [Autobahn case definitions](internal/verify/autobahn.go) retain their [Apache 2.0 license](third_party/autobahn/LICENSE). Third-party software retains its own terms.
