# rfc-tests

Check HTTP/1.1 conformance of an origin server from a separate Docker container. The Go validator uses public HTTP exchanges, checks readiness first and reports each observed result with its RFC reference. It runs no benchmarks.

[Run your image](#run-your-image) | [Additional endpoints](#public-routes-for-the-extended-checks) | [Reports](#report-formats) | [Coverage](#coverage-and-evidence)

## What the Docker image under test must provide

Build **one image that starts your HTTP origin**. Run it as a long-lived service on a Docker network shared with the validator. The validator is a separate client. Your image needs no test library, agent, Docker socket, shell, report writer or special management API.

### Minimum HTTP/1.1 requirements

The following settings work with [the minimal target file](testdata/http1-only.json) unchanged.

1. Start the server with the image's normal entry point and any required runtime configuration. Seed the resource before declaring the service ready. Keep the process running for the whole run.
2. Name the service or network alias `origin`. Listen for plain HTTP/1.1 on `0.0.0.0:8080` inside the container, or on another interface reachable from the validator. Binding only to loopback prevents a separate container from connecting. A published host port and a Dockerfile `EXPOSE` declaration are unnecessary.
3. Accept the HTTP authority `app.example.test:8080`. The validator connects to `origin:8080` and sends that authority in the Host field. The virtual host name does not need its own DNS entry.
4. Serve `GET /static/file` directly, without authentication, redirection or a cookie prerequisite. With `Accept-Encoding: identity` return HTTP/1.1 status **200** and exactly the ten ASCII bytes `0123456789`. No newline, quotes, BOM or JSON wrapper. Keep the content and its validators stable between requests. The read-only resource must be safe for repeated requests, including unknown methods and query variations.

That is enough to start the HTTP/1.1 suite. The server's ordinary protocol implementation handles HEAD, OPTIONS, conditional requests, ranges, connection reuse and errors. The test runner judges the observed behavior. Do not hard-code success responses based on the test case or implement a second HTTP parser in front of the server.

**Using an existing image** is fine. The destination host must match `container` or be loopback. Give the runner your actual network alias, internal port, HTTP authority, resource path and independently known identity bytes. For a different body, change `identityHex` to its hex encoding. All sample names and paths are configurable. The runner must be able to reach the origin directly. Any reverse proxy or other intermediary would change what is being measured.

### Build the static file base image

Build once from this repository on the same Docker builder as your server image.

```sh
docker build --target static-files -t rfc-tests-static:1 .
```

This local image contains a single [read-only file](testdata/static/file) at `/static/file` with the exact bytes expected by both example target files. It contains no executable or entry point. The server container serves the file through its own HTTP implementation. No volume, initialization script or extra running container is required.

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

### Handoff to the test runner

Provide the image tag or digest, how to start it, required environment variables or mounts, a readiness signal, and the values for the [target configuration](contracts/target.schema.json). The runner owns this JSON file. It need not be included in the server image.

- `container` identifies the service name or alias on the shared network. `targetRevision` identifies the exact build and test configuration. Replace the sample revision with your own when recording results. Use a new revision when the build or configuration changes.
- For each listener, supply its ID, destination with internal port, protocol, transport and expected authority. `suites.http1[].endpoint` references that ID. More than one listener may belong to the same container.
- For HTTPS, the server must present a certificate for `serverName` and negotiate `http/1.1` over ALPN. Use `tls/tcp`. Provide the public CA bundle to the validator if system trust is insufficient. Set `trust` to `system` or mount a named `<name>.pem` bundle under `--ca-dir` and use the bundle name. Keep the private key in the server's environment.
- Set `hasClock` on an HTTP/1.1 entry when known. With `true`, the validator requires Date in audited 2xx, 3xx and 4xx responses. With `false`, the origin must omit Date. Omit the option when clock availability is unknown. The syntax check still runs on supplied dates. See [RFC 9110 section 6.6.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-6.6.1).
- Declare `longestMethodBytes` (4–63) or `targetLimitBytes` (8–32768) only for known limits. The latter is the request-target length, excluding method, separators and version. The boundary resource must accept padding in its query. Set `nonPersistent` only when the listener is configured without persistence.
- Leave absent protocols out of `suites`. HTTP/2, HTTP/3, WebSocket and SSE are independent. None is required for HTTP/1.1. The validator collects all evidence directly from the selected endpoints.

## Run your image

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

Use `testdata/http1.json` for all the routes above, or substitute your own configuration file. The validator supports `json`, `csv`, `markdown` and `text`. When finished, stop and remove only the temporary container and network you created for this run.

If the static scope is blocked, check the bind address, service name, port, authority, status and exact response bytes first. A blocked scope contributes no RFC verdicts. Other ready scopes still run. An omitted route schedules no work. See [coverage](#coverage-and-evidence) and [exit codes](#selection-and-outcomes).

## Report formats

The validator writes one report per run to standard output. Choose a format with `--format json|csv|markdown|text`. An explicit flag overrides `RFC_TESTS_FORMAT`, which defaults to `json`. Short forms `md` and `txt` also work. A filename extension never changes the format. JSON is validated against the report schema before any rendering. CSV includes readiness, finding and gap records, or one summary for an empty selection. Spreadsheet-sensitive values are prefixed with an apostrophe in CSV.

## Selection and outcomes

The five [independent categories](ENDPOINTS.md) are `http1`, `http2`, `http3`, `websocket` and `sse`. Without a filter, the CLI selects declared suite entries. `--only http1,sse` narrows them. `--only=` selects nothing. An omitted or empty category creates zero work. **Only http1 has a live adapter today.** Explicitly selected, unavailable adapters produce blocked scopes without contacting those endpoints. The SSE byte tests are offline examples.

| Exit | Meaning |
|---|---|
| 0 | No violations or blocked work in the selected plan, or no work was selected. Warnings are allowed. Check `selection` to distinguish these. |
| 1 | At least one violation, even if other checks were blocked. |
| 2 | Incomplete work without a violation. |
| 3 | Invalid arguments, invalid configuration or unusable report. |

## What this checks

Every declared scope finishes readiness before any conformance verdict. A blocked scope has no verdicts. Other ready scopes continue. Use a disposable test instance with stable resources. The validator uses only public network exchanges. It never follows redirects or inspects the origin container.

The echo scope covers fixed and chunked requests, incomplete uploads on TCP, transfer coding, extensions and 100 Continue. The static scope includes HTTP/1.0 compatibility, HTTP/1.1 response syntax, conditional requests, ranges and connection handling.

The GET route also checks the declared MIME transfer line limits and inspects `message/http` or `application/http` bodies when present. Enclosed messages stay in memory and are never replayed. A public GET with no MIME feature incurs no MIME verdict.

A range request may be ignored. A different ETag prevents a length comparison against stale data. Each malformed request uses a fresh connection with no follow-up. Cases include malformed Host fields in both origin and absolute form, invalid percent escapes, missing colons, whitespace before the colon and nonnumeric Content-Length. The pipeline uses only well-formed requests.

## Connection outcomes

The report distinguishes an orderly EOF, a TCP reset and a local timeout. A reset counts as termination for a closure check only after a response whose boundary can be established independently. It cannot establish graceful TLS shutdown. A silent EOF is permitted after a truncated upload. Partial replies stay inconclusive.

[RFC 9112 section 9.6](https://www.rfc-editor.org/rfc/rfc9112.html#section-9.6) requires the server to initiate closure but specifies no time limit. A local timeout alone blocks a mandatory closure check. For the [section 2.2 recommendation](https://www.rfc-editor.org/rfc/rfc9112.html#section-2.2), a complete reply without observed closure by the deadline yields a warning.

## Coverage and evidence

The local HTTP/1.1 inventory lists all 156 RFC 9112 records. Of these, 27 supply context and seven were classified as unobservable. The 122 exchange records break down as follows.

| Records | What the validator can establish |
|---:|---|
| 108 | At least one live scenario is implemented. Applicability depends on the selected routes, transport and observed responses. |
| 6 | **Not implemented.** The validator cannot currently verify six request framing obligations. Each selected echo route lists them as `unimplemented` gaps. They produce no verdicts. |
| 4 | Outside the direct origin profile. Two require a CONNECT tunnel, one concerns a client's trailer commitment and one concerns mail delivery. |
| 4 | No decisive black-box observation for very large numeric precision, two close-related processing order requirements and preparedness for incomplete TLS shutdown. |

The [Go plan](internal/verify/plan.go) also includes 52 shared RFC 9110 rules. The CLI runs independently of the local documentation.

`complete` describes execution of the selected implemented plan. `inventoryComplete` remains false. A `not-exercised` gap means a selected rule had no applicable observation or separate result, for example when no ETag was supplied. It adds no violation and does not by itself block execution. An `unimplemented` gap identifies missing coverage and leaves the plan exit code unchanged. An exit of zero makes no claim of whole-RFC conformance. The report retains individual observations and counts each failing rule once per scope. Recommendations can produce warnings. Missing evidence, including timeouts, can block a check. Raw response parsing bounds each header section at 64 KiB, limits informational replies to 32 and bounds captured bytes by the expected resource size plus 256 KiB. No performance testing is performed.

## Run the two-container example

From the repository root with Docker Compose available, run

```sh
docker compose up --build --abort-on-container-exit --exit-code-from validator
docker compose down
```

This optional smoke test starts a [sample origin](testdata/origin/main.go) on an isolated network. Use [Run your image](#run-your-image) for your own server. To save a report without Compose log prefixes, run the validator as a one-off service.

```sh
docker compose up -d --build --wait origin
docker compose build validator
docker compose run --rm --no-deps -T validator > report.json
docker compose run --rm --no-deps -T -e RFC_TESTS_FORMAT=csv validator > report.csv
docker compose run --rm --no-deps -T -e RFC_TESTS_FORMAT=markdown validator > report.md
docker compose run --rm --no-deps -T -e RFC_TESTS_FORMAT=text validator > report.txt
docker compose down
```

## Local Go workflow

Use Go 1.26 or later. These commands work from the repository root. The host example assumes a target listening at the destination in your file. For a locally published port, change `destination` to `127.0.0.1:8080` and preserve the intended virtual host in `authority`.

```powershell
go test ./...
go vet ./...
go build -o rfc-tests.exe ./cmd/rfc-tests
./rfc-tests.exe verify --target ./target.json --timeout 5s --report ./report.json
```

Omit `--report` to print the chosen format to stdout. Errors go to stderr. The report directory must already exist and be writable. Each exchange gets its own deadline, defaulting to five seconds.

[Target schema](contracts/target.schema.json) · [Report schema](contracts/report.schema.json) · [Implementation plan](IMPLEMENTATION-PLAN.md)
