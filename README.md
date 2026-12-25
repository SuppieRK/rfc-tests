# rfc-tests

[![SonarQube Quality Gate](https://sonarcloud.io/api/project_badges/measure?project=SuppieRK_rfc-tests&metric=alert_status)](https://sonarcloud.io/summary/overall?id=SuppieRK_rfc-tests&branch=main)

Run black-box conformance checks against one origin server in Docker. Select HTTP/1.1, HTTP/2, HTTP/3, WebSocket or Server-Sent Events (SSE) independently. The validator relies on network exchanges and runs no benchmarks.

**The default HTTP/1.1 check needs one GET route.** The three basic routes are `/static/file`, `/websocket` and `/events`. They can share one port. See the [complete Spring Boot and FastAPI examples](#try-a-sample-server).

[Server setup](#server-image-checklist) · [Run](#run-your-image) · [Sample servers](#try-a-sample-server) · [Read the report](#read-the-report) · [Choose protocols](#choose-endpoints) · [Optional routes](#public-routes-for-the-extended-checks) · [CI](#github-actions-example)

## Server image checklist

Use a disposable **Linux amd64** image that starts automatically and stays running. The validator sends malformed input. Use an isolated network and keep test routes private.

The [default target](testdata/http1-only.json) expects this setup.

1. Listen on `0.0.0.0:8080` inside the container. [Compose](check.yaml) gives it the network name `origin`. You do not need to publish a port.
2. Accept `Host: app.example.test:8080`. Serve the file directly, without a login, session cookie or redirect.
3. Return `200 OK` and exactly ten ASCII bytes for `GET /static/file`. Send `0123456789` uncompressed, with **no trailing newline**, quotes or HTML. The [file in this repository](testdata/static/file) contains the expected bytes.

The body below ends at `9`. The example omits unrelated headers.

```http
GET /static/file HTTP/1.1
Host: app.example.test:8080
Accept-Encoding: identity
Connection: close
```

```http
HTTP/1.1 200 OK
Content-Length: 10
Connection: close

0123456789
```

**Readiness** establishes a known response. **Conformance** depends on how the server handles the requests that follow. For example, [HEAD](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.2) must send no body. See [file behavior](#file-checks-across-http11-http2-and-http3) for conditional and range requests.

## Run your image

Run these commands in a POSIX shell from the repository root. Replace `my-server:1.0` with your image. If you do not have an image yet, [build a sample server](#try-a-sample-server).

```sh
export SERVER_IMAGE=my-server:1.0
export VALIDATOR_IMAGE=rfc-tests:local
docker build --platform linux/amd64 -t "$VALIDATOR_IMAGE" .
docker compose -f check.yaml run --rm -T validator
docker compose -f check.yaml down
```

Compose starts your image on a private network, allows 15 seconds for startup and prints a text report. **By default, even a run with violations exits 0.** [Set an exit policy](#selection-and-outcomes) for CI.

The commands above use this checkout. To skip the build, replace the `VALIDATOR_IMAGE` and `docker build` lines with `export VALIDATOR_IMAGE=ghcr.io/suppierk/rfc-tests:0.2.3`. See the [checks](https://github.com/SuppieRK/rfc-tests/blob/0.2.3/RULES.md) and [report revision 4](https://github.com/SuppieRK/rfc-tests/blob/0.2.3/contracts/report.schema.json) in that release. Compose defaults to `:latest` if you omit `VALIDATOR_IMAGE`. ARM hosts need [amd64 emulation](https://docs.docker.com/build/building/multi-platform/).

## Try a sample server

All three examples use **one listener** at `origin:8080`. An endpoint ID such as `clear` identifies that listener. A route is a path on it. WebSocket and SSE share the port with HTTP/1.1.

| Example | Distinct paths | What the target checks |
|---|---:|---|
| [nginx](#nginx) | 1 | HTTP/1.1 on `/static/file` |
| [Spring Boot](#spring-boot) | 13 | HTTP/1.1, WebSocket and SSE |
| [Python with FastAPI](#python-with-fastapi) | 13 | The same routes with Uvicorn |

Run these commands from the repository root. Build the validator once, then **choose one** of the three servers. Docker builds the applications. You need no local Java or Python installation.

```sh
export VALIDATOR_IMAGE=rfc-tests:local
docker build --platform linux/amd64 -t "$VALIDATOR_IMAGE" .
```

### nginx

The [nginx image](testdata/servers/Dockerfile) serves the ten-byte [file](testdata/static/file). It has no WebSocket or SSE handler.

```sh
export SERVER_IMAGE=rfc-tests-nginx:local
export TARGET_FILE=./testdata/http1-only.json
docker build --platform linux/amd64 --target nginx -f testdata/servers/Dockerfile -t "$SERVER_IMAGE" testdata
```

<details>
<summary>Copy the file into your own image</summary>

### Build the static file base image

The published `static-files` image contains only the read-only file. Replace the server image and document root below with yours.

```dockerfile
FROM ghcr.io/suppierk/rfc-tests:static-files-0.2.3 AS files
FROM your-server:tag
COPY --from=files /static/file /srv/www/static/file
```

To build the file image locally, run `docker build --platform linux/amd64 --target static-files -t rfc-tests-static:local .` and use that tag in the first `FROM`.

</details>

### Spring Boot

The complete [Java server](testdata/servers/spring-boot/src/main/java/example/Origin.java) uses Spring MVC and [Spring WebSocket](https://docs.spring.io/spring-framework/reference/web/websocket/server.html). Its [Dockerfile](testdata/servers/spring-boot/Dockerfile) builds the [Maven project](testdata/servers/spring-boot/pom.xml) and starts the JAR.

```sh
export SERVER_IMAGE=rfc-tests-spring:local
export TARGET_FILE=./testdata/application.json
docker build --platform linux/amd64 -t "$SERVER_IMAGE" testdata/servers/spring-boot
```

<details>
<summary>Spring Boot handlers for the file, WebSocket and SSE</summary>

The controller implements `WebSocketConfigurer` and uses `@EnableWebSocket`. Spring MVC [handles HEAD automatically](https://docs.spring.io/spring-framework/reference/web/webmvc/mvc-controller/ann-requestmapping.html#webmvc-ann-requestmapping-head-options).

```java
@GetMapping("/static/file")
String file() {
    return "0123456789";
}

@Override
public void registerWebSocketHandlers(WebSocketHandlerRegistry registry) {
    registry.addHandler(new TextWebSocketHandler() {
        @Override
        protected void handleTextMessage(WebSocketSession session, TextMessage message)
                throws IOException {
            session.sendMessage(message);
        }
    }, "/websocket");
}

@GetMapping(value = "/events", produces = "text/event-stream;charset=UTF-8")
String events() {
    return "data: ready\n\n";
}
```

</details>

### Python with FastAPI

The complete [Python server](testdata/servers/fastapi/server.py) uses FastAPI and Uvicorn. Its [Dockerfile](testdata/servers/fastapi/Dockerfile) installs the [dependencies](testdata/servers/fastapi/requirements.txt) and starts the application.

```sh
export SERVER_IMAGE=rfc-tests-fastapi:local
export TARGET_FILE=./testdata/application.json
docker build --platform linux/amd64 -t "$SERVER_IMAGE" testdata/servers/fastapi
```

<details>
<summary>FastAPI handlers for the file, WebSocket and SSE</summary>

```python
from fastapi import FastAPI, File, Request, Response, WebSocket

app = FastAPI(openapi_url=None)


@app.api_route("/static/file", methods=["GET", "HEAD"])
async def static_file():
    return Response(b"0123456789", media_type="application/octet-stream")


@app.websocket("/websocket")
async def echo_text(socket: WebSocket):
    await socket.accept()
    async for text in socket.iter_text():
        await socket.send_text(text)


@app.get("/events")
async def events():
    return Response("data: ready\n\n", media_type="text/event-stream")
```

</details>

### Run the selected sample

Use the same shell so Compose sees `SERVER_IMAGE`, `VALIDATOR_IMAGE` and `TARGET_FILE`.

```sh
docker compose -f check.yaml run --rm -T validator
docker compose -f check.yaml down
```

To run only WebSocket and SSE on Spring Boot or FastAPI, keep the same variables and use this command.

```sh
docker compose -f check.yaml run --rm -T validator verify \
  --target /input/target.json --only websocket,sse --wait 15s --format text
docker compose -f check.yaml down
```

A working echo handler can still have a handshake violation. For example, our Spring Boot run passed the text echo checks, but its [426 response](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.22) to an unsupported version lacked the required `Upgrade` header.

### What the applications serve

[application.json](testdata/application.json) selects **13 paths**. To test only one route, use a [single-suite target](#choose-endpoints).

| Paths | Method and behavior |
|---|---|
| `/static/file` | GET returns `0123456789`. HEAD returns the headers without a body. |
| `/websocket` | Accept a WebSocket Upgrade. Echo each text message unchanged. Sending `hello` returns one `hello` text message. |
| `/events` | GET returns `200 text/event-stream`. Write `data: ready\n\n` as UTF-8 with two actual line feeds, then end the response. |
| `/echo`, `/upload`, `/message` | POST returns the request body, the uploaded file contents or the embedded `X-Example` value, respectively. |
| `/field`, `/self`, `/busy` | GET returns the first `X-Example` value, the absolute request URI or a simulated 503, respectively. |
| `/login`, `/moved`, `/down`, `/headers` | GET returns 401 with a challenge, 302 with a location, 503 with `Retry-After` or 200 with example headers. |

See the [exact request and response contracts](#public-routes-for-the-extended-checks) for the optional routes. For HTTP/2 and HTTP/3, use the [TLS targets](#tls-setup) with a server that offers those protocols.

**Why 14 readiness results?** `/self` has two scopes. One checks the URI and the other compares `app.example.test:8080` with `other.example.test:8080`. Both applications passed readiness in our runs. They still reported violations, and the [absolute-form authority check](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.2) could not compare the responses. This leaves `Plan complete` false.

## Read the report

This report comes from the [nginx example](#nginx). Counts depend on the server and validator versions.

In the [default target](testdata/http1-only.json), `clear` is the **endpoint ID** for the HTTP/1.1 listener at `origin:8080`. The **route** is `/static/file`. Both nginx and Spring Boot use that same route. You do not need a `/clear` route.

```text
HTTP conformance · origin · server-1

Protocol                 Passed  Pass only  Violations  Warnings  Not checked
HTTP/1.1                    109         16          10         4          175

Plan complete true · Inventory complete false · Fail on none · Exit 0
```

**The run finished and found ten violations.** Read the report in this order.

1. **Selection.** Check that each requested protocol has a row. `No work selected.` means no checks ran.
2. **Completion.** If `Plan complete` is false, read **Blocked work**. Check the port, authority, TLS trust and exact response bytes. For example, a 404 proves the server replied but blocks file comparisons. Other checks can still run.
3. **Violations.** Compare expected and observed behavior, then follow the source link. Review warnings next.
4. **Coverage.** `Inventory complete false` means the validator covers a subset of the standards. Review missing settings and unchecked rules even when the plan completed.

Read `clear HTTP/1.1 /static/file` in the first violation as the endpoint ID, protocol and request path, in that order.

```text
R9110-14.2-02.02 · MUST · clear HTTP/1.1 /static/file
  HEAD on the file — Ignore Range because range handling is defined only for GET.
  - head-range · Expected Ignore Range on HEAD. Observed Status 206, Content-Range present true, same Content-Length false.
  https://www.rfc-editor.org/rfc/rfc9110.html#section-14.2
```

In this run, nginx returned `200 OK` for `HEAD /static/file`. When the validator repeated the request with `Range: bytes=0-0`, nginx returned `206 Partial Content`. [RFC 9110 §14.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.2) requires the server to ignore `Range` for this method. Check the range handling on `/static/file`.

### Coverage and evidence

A **scope** is one category, endpoint, path and mode. The summary counts a rule once per scope, even when several scenarios fail. A failure takes priority over a warning, then a pass, then an unchecked rule.

| Summary | Meaning |
|---|---|
| Passed | The observed behavior met the rule in the checked scenarios. |
| Pass only | The client can confirm this behavior but cannot prove a violation. |
| Violations | A `fail` contradicts a mandatory requirement or grammar rule. |
| Warnings | A `warning` flags a recommendation or evidence too weak for a violation. |
| Not checked | No verdict was possible. Read the gap reason before changing the server. |

The totals exclude `info` findings (observations without a verdict) and `inapplicable` gaps (the rule does not apply). Use the gap state to decide what to do next.

- **`blocked` or `pending`** — The selected run is incomplete. Read the reason and resolve the missing prerequisite or timeout.
- **`not-exercised`** — Check the named setting. For example, add `echoPath` only if you serve the [echo route](#http11-checks).
- **`unobservable`** — The exchange gave insufficient evidence for a verdict.
- **`unimplemented`** — The validator has no check for this rule.

For a clean result in JSON, check that `selection` is `selected`, the expected scopes ran, `complete` is true and both `violations.RFC` and `violations["WHATWG-HTML"]` are zero. SSE uses the [WHATWG HTML standard](https://html.spec.whatwg.org/multipage/server-sent-events.html). [RULES.md](RULES.md) lists each rule’s source and coverage.

## Report formats

Compose defaults to `text`. Set `RFC_TESTS_FORMAT` to `markdown`, `json` or `csv` to change it. The CLI defaults to `json` on stdout. Use `--format` to choose a format and `--report` to write a file. The file extension has no effect.

```sh
RFC_TESTS_FORMAT=json docker compose -f check.yaml run --rm -T validator > report.json
docker compose -f check.yaml down
```

Text and Markdown group scenarios by rule. Add `--verbose` to include readiness, passes, evidence and all gaps.

```sh
docker compose -f check.yaml run --rm -T validator verify \
  --target /input/target.json --ca-dir /trust --wait 15s --format text --verbose
docker compose -f check.yaml down
```

<details>
<summary>Find a failure in JSON or CSV</summary>

In [JSON revision 4](contracts/report.schema.json), a finding’s `scope` is a zero-based index into `scopes`. Compare `expected` with `observed` and follow `source` and `relatedSources`. For blocked work, inspect `scopes[].gate` and `gaps[].reason`.

This [jq](https://jqlang.org/) command lists the path, rule, scenario, result and source for each failed check.

```sh
jq -r '. as $r | .findings[] | select(.outcome == "fail") |
  [$r.scopes[.scope].path, .rule, .scenario, .observed, .source] | @tsv' report.json
```

CSV has one row per readiness result, finding or gap. Filter by `kind` and `outcome`. JSON and CSV keep individual scenarios and include the rule’s `coverage`.

</details>

## Selection and outcomes

Use `RFC_TESTS_FAIL_ON` in Compose or `--fail-on` on the CLI. This setting changes the exit code only. A CLI flag overrides its environment variable. In a script, capture the result of `docker compose run` before `down` replaces the exit code.

| Policy | Exit 1 | Exit 2 |
|---|---|---|
| `none` (default) | Never | Never |
| `violation` | Any violation | Never |
| `warning` | Any violation or warning | Never |
| `incomplete` | Any violation | Selected work incomplete and no violation |

Otherwise the validator exits **0** for a usable report, including an empty selection. **3** means invalid input or a report error. If CI must enforce a particular suite, also check the selected scopes.

## Choose endpoints

Set `TARGET_FILE` to the JSON file for the checks you want. Each target describes one server container. Only the listed suites run. The validator checks readiness for every selected route before evaluating any rules. An omitted protocol is skipped. A configured listener that cannot be reached blocks the checks that need it.

| Target file | Listener in the server container | Route |
|---|---|---|
| [http1-only.json](testdata/http1-only.json) | TCP 8080, HTTP/1.1 | `GET /static/file` |
| [http2-only.json](testdata/http2-only.json) | TLS on TCP 8443, ALPN `h2` | Same file |
| [http3-only.json](testdata/http3-only.json) | QUIC v1 on UDP 8443, ALPN `h3` | Same file |
| [websocket-only.json](testdata/websocket-only.json) | HTTP/1.1 on TCP 8080 | `GET /websocket` with Upgrade |
| [sse-only.json](testdata/sse-only.json) | HTTP/1.1 on TCP 8080 | `GET /events` |

Each starter above needs **one listener and one path**. WebSocket and SSE work without a file or a separate HTTP suite. Keep both image variables from [Run your image](#run-your-image). Run the line for each suite you want, then clean up with `down`.

```sh
TARGET_FILE=./testdata/websocket-only.json docker compose -f check.yaml run --rm -T validator
TARGET_FILE=./testdata/sse-only.json docker compose -f check.yaml run --rm -T validator
docker compose -f check.yaml down
```

### TLS setup

For the HTTP/2 and HTTP/3 starters, configure the server to accept `app.example.test:8443`. Use a certificate valid for `app.example.test`. Keep the private key on the server. Place the issuing CA’s public certificate in `./trust/origin-ca.pem` and give UID 65532 read access.

```sh
CA_DIR=./trust TARGET_FILE=./testdata/http2-only.json \
  docker compose -f check.yaml run --rm -T validator
docker compose -f check.yaml down
```

For HTTP/3, change the filename to `http3-only.json`. The validator uses the selected protocol without falling back to another version.

### Other protocols

**WebSocket** — Accept the [version 13 opening](https://www.rfc-editor.org/rfc/rfc6455.html#section-4.2.2) with `101 Switching Protocols`. Require no subprotocol or compression. Echo valid text unchanged, including [fragmented messages](https://www.rfc-editor.org/rfc/rfc6455.html#section-5.4). Handle [Ping and Close](https://www.rfc-editor.org/rfc/rfc6455.html#section-5.5) and reject [invalid UTF-8](https://www.rfc-editor.org/rfc/rfc6455.html#section-8.1). The full image includes [three Autobahn cases](internal/verify/autobahn.go).

For [HTTP/2](https://www.rfc-editor.org/rfc/rfc8441.html#section-3) or [HTTP/3](https://www.rfc-editor.org/rfc/rfc9220.html#section-3), set `mode` to `extended-connect`. Advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL=1` and accept the extended CONNECT with a 2xx response.

**SSE** — For the starter, return `200` with one `Content-Type: text/event-stream` field. Send a UTF-8 [event stream](https://html.spec.whatwg.org/multipage/server-sent-events.html) and end the response. A minimal event body is `data: ready\n\n`. Each `\n` represents one line feed. The event text is your choice.

| SSE `sample` | What the server sends |
|---|---|
| `finite` | End the response within 256 KiB. |
| `prefix` | Flush data promptly and keep streaming. The client reads once, up to 16 KiB, and cannot judge the ending. |
| `capacity` | Simulate exhaustion with `X-Example-Capacity: exhausted` and a 5xx status. The validator generates no load. |

## Custom targets

The [target schema](contracts/target.schema.json) lets you combine suites on one server. Choose a starting point by counting the listeners and distinct paths your image serves.

| Target | Listeners | Paths | Use it for |
|---|---:|---:|---|
| Any [single-suite starter](#choose-endpoints) | 1 | 1 | One file, WebSocket or SSE route |
| [http1.json](testdata/http1.json) | 1 | 6 | The file, field, echo, message, self and busy routes |
| [application.json](testdata/application.json) | 1 | 13 | The complete [Spring Boot](#spring-boot) and [FastAPI](#python-with-fastapi) examples |
| [target.json](testdata/target.json) | 3 | 8 | All five suites, with WebSocket and SSE on each HTTP version |
| [headers.json](testdata/headers.json) | 3 | 8 | Field, file, upload and sample responses on all three versions, plus cookies on HTTP/2 and HTTP/3 |

A path served on several listeners counts once. The validator checks each configured listener separately.

| Setting | What to enter |
|---|---|
| `container` and `destination` | Use the Docker alias `origin` and the address to connect to, such as `origin:8080`. The destination host must match `container` or be loopback. |
| `authority` | The virtual host for the request, such as `app.example.test:8080`. Only the destination needs DNS resolution. |
| `endpoints[].id` | Give each listener an ID, such as `clear`. Use that ID as `endpoint` and the request path as `path` in each suite entry. |
| `path` and `identityHex` | Each HTTP suite entry needs a file path and its exact bytes in hex. For `0123456789` use `30313233343536373839`. |
| `serverName`, `alpn`, `trust` | Match the TLS listener. Use `system` or the PEM filename without its extension in `CA_DIR`. The combined and header targets use `fixture-ca`. |
| `targetRevision` | Label the server build and configuration for this report. |

To add only `/echo`, copy [http1-only.json](testdata/http1-only.json) to `target.json` and replace `suites.http1[0]` with this entry.

```json
{
  "endpoint": "clear",
  "path": "/static/file",
  "identityHex": "30313233343536373839",
  "echoPath": "/echo"
}
```

```sh
TARGET_FILE=./target.json docker compose -f check.yaml run --rm -T validator
docker compose -f check.yaml down
```

To narrow a target from the CLI, use `--only http1,sse`. An empty `--only=` selects nothing.

### File checks across HTTP/1.1, HTTP/2 and HTTP/3

Keep the file stable across repeated requests and unrelated query parameters. The validator uses the same path for [conditional requests](https://www.rfc-editor.org/rfc/rfc9110.html#section-13) and [ranges](https://www.rfc-editor.org/rfc/rfc9110.html#section-14). There are no separate `/conditional`, `/range`, `/health` or `/metrics` routes.

| Request for the starter file | Expected behavior |
|---|---|
| `GET /static/file?part=one` | Return the same ten bytes as the original GET. |
| `HEAD /static/file` | Return 200 with no body. If you send [Content-Length](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6), use `10`. Ignore `Range` on HEAD. |
| GET with [If-None-Match](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.2) matching the current ETag | Return `304` with no body. Keep any ETag and Last-Modified values stable for unchanged content. |
| GET with `Range: bytes=0-2` | If you honor the range, return [206](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.7), `Content-Range: bytes 0-2/10` and body `012`. You may ignore the range and return the full file. |

### Public routes for the extended checks

**Only configure routes you implement.** Add each key to the HTTP suite entry beside `path`. Omitting a key leaves dependent rules unchecked. Configuring a route with the wrong response can block work. Use synthetic data. When the table specifies an exact body, return those bytes without a wrapper or trailing newline.

[headers.json](testdata/headers.json) shows these routes across HTTP versions.

| Key | Request | Server logic and response |
|---|---|---|
| `fieldPath` | `GET /field` with `X-Example: normal` | Return 200 with the first `X-Example` header value, here `normal`. Preserve the bytes. Return an empty body if the field appears only in trailers. |
| `uploadPath` | `POST /upload` with `multipart/form-data` | Parse the form. Return 200 with only the bytes of the part named `file`. The first upload sends `file.txt` containing `0123456789`. Echo an empty file as an empty body. Reject unreadable forms with 4xx. |
| `samplePaths` | GET on up to 16 distinct paths, such as `/login` or `/moved` | Send the normal final response, including redirects, challenges or errors. The validator checks the response without following redirects. |
| `cookiePath` | `GET /cookie` on HTTP/2 or HTTP/3 only | Return 200 with the Cookie value. Both a single field and separate `a=1` and `b=2` fields should produce the exact body `a=1; b=2`. |

### HTTP/1.1 checks

[http1.json](testdata/http1.json) adds `/field` and these HTTP/1.1 routes to the file check.

| Key | Request | Server logic and response |
|---|---|---|
| `echoPath` | `POST /echo` with body `test` | Read the entire request. Return 200 with the decoded body only, here `test`. Handle fixed-length, chunked and empty bodies. OPTIONS is optional. |
| `messagePath` | `POST /message` with `Content-Type: message/http; msgtype=response` | Parse the embedded HTTP response as data. Return 200 with its first `X-Example` value. Never forward it. The control body is `HTTP/1.1 204 No Content\r\nX-Example: normal\r\n\r\n` with real CRLFs. Return `normal`. |
| `uriPath` | `GET /self?part=one&part=two` | Return 200 with `http://app.example.test:8080/self?part=one&part=two`. Use the requested scheme, host, port and query order. |
| `busyPath` | `GET /busy` | Always return 503 on this route alone. Keep the other routes available. |

The HTTP/1.1 checks cover request smuggling, where the server and a peer in front of it disagree on where a request ends. The client sends unusual spellings of `Content-Length`, `Transfer-Encoding` and chunks, and requests whose content looks like another request. It also places a request directly after the content, or before unfinished content ends. Each probe uses its own connection to the configured endpoint and requests only the configured routes. Without `echoPath`, the client can check rejection and [connection closure](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.1) but not how the server decoded the content.

<details>
<summary>Optional server settings and timeout behavior</summary>

### Virtual hosts, clock and request limits

- `alternateAuthority` needs `uriPath`. Serve `/self` on both virtual hosts, including `other.example.test:8080` in the example. Each response must use the requested authority.
- Set `hasClock` only if known. With `true`, the client expects [Date](https://www.rfc-editor.org/rfc/rfc9110.html#section-6.6.1) on audited 2xx, 3xx and 4xx responses. With `false`, the server must omit Date. Omit the key if unsure.
- For HTTP/1.1, declare `longestMethodBytes` (4–63) or `targetLimitBytes` (8–32768) only for known limits. The target length excludes the method, separators and version. Set `nonPersistent` only if the listener disables persistence.

### Connection outcomes

The startup window applies to all scopes together. The CLI defaults to `--wait 0s` and `--timeout 5s` per exchange. Only readiness is retried during startup. A timeout alone cannot prove a [connection closure violation](https://www.rfc-editor.org/rfc/rfc9112.html#section-9.6). HTTP/2 frame checks report a missing [GOAWAY](https://www.rfc-editor.org/rfc/rfc9113.html#section-5.4.1) only if the connection then stays open for another 5% of `--timeout`, and at least 50 ms. With too little time left, the result is `unobservable`.

</details>

## GitHub Actions example

After checkout, build your server as `my-server:ci`. This step uses the HTTP/1.1 starter and fails on violations or blocked work.

```yaml
- name: Check HTTP/1.1 conformance
  env:
    SERVER_IMAGE: my-server:ci
    VALIDATOR_IMAGE: ghcr.io/suppierk/rfc-tests:0.2.3
    RFC_TESTS_FAIL_ON: incomplete
  run: |
    trap 'docker compose -f check.yaml down -v' EXIT
    docker compose -f check.yaml run --rm -T validator
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) to [run the CLI locally](CONTRIBUTING.md#run-the-go-cli), [test the sample server](CONTRIBUTING.md#test-the-packaged-validator) or [review CI results](CONTRIBUTING.md#continuous-integration).

[Report a security issue privately](SECURITY.md) or read the [code of conduct](CODE_OF_CONDUCT.md).

## License

The project's original code and documentation use the [MIT license](LICENSE). The [Autobahn case definitions](internal/verify/autobahn.go) retain their [Apache 2.0 license](third_party/autobahn/LICENSE). Third-party software retains its own terms.
