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
| Validator | `ghcr.io/suppierk/rfc-tests:0.1.3` |
| [Server base](#build-the-static-file-base-image) with `/static/file` | `ghcr.io/suppierk/rfc-tests:static-files-0.1.3` |

[check.yaml](check.yaml) starts your server on a private network and checks HTTP/1.1. From the repository root, replace `my-server:1.0` with your image. To pin the release, run `export VALIDATOR_IMAGE=ghcr.io/suppierk/rfc-tests:0.1.3` first.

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
FROM ghcr.io/suppierk/rfc-tests:static-files-0.1.3 AS files
FROM your-server:tag
COPY --from=files /static/file /srv/www/static/file
```

For a standalone Linux amd64 executable that runs on scratch, use the base directly.

```dockerfile
FROM ghcr.io/suppierk/rfc-tests:static-files-0.1.3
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

Each finding links to its source. Use `outcome` to judge the result. A `fail` breaks a mandatory rule, including grammar. A `warning` flags a missed recommendation. `info` records behavior the RFC leaves open, such as recovery from an invalid form. Neither `pass` nor `info` fails the run.

**Pass only** means the client can confirm behavior but cannot prove a violation. Summaries count these passes separately. In JSON and CSV, `coverage` is `live`, `partial`, `pass-only`, `info-only`, `gap` or `tool`. See [rule coverage](RULES.md) for the limits of each check. A tool gap means an external client was unavailable or failed.

<details>
<summary>Report fields, counts and file output</summary>

[Report revision 4](contracts/report.schema.json) adds `coverage` to findings and gaps in JSON and CSV. The published 0.1.3 images still write [revision 3](https://github.com/SuppieRK/rfc-tests/blob/0.1.3/contracts/report.schema.json). Each finding includes `level`, `requirement` and any applicable `condition`. The report includes `failOn` and `exitCode`.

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
    VALIDATOR_IMAGE: ghcr.io/suppierk/rfc-tests:0.1.3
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
- For TLS, match `serverName` and ALPN. An HTTP/1.1 server can omit ALPN. Use `"trust": "system"` or set `trust` to the name of a `<name>.pem` bundle under `--ca-dir`.

Use `--wait 15s` to retry readiness checks during startup. The CLI defaults to zero and `check.yaml` to 15 seconds. All selected checks share this window. HTTP/2 and HTTP/3 retry until the file matches. If time runs out, the report keeps the last response and blocks file comparisons. Each exchange has its own `--timeout` of five seconds by default. The validator never retries verdicts.

<details>
<summary>WebSocket, SSE and optional HTTP/1.1 routes</summary>

### Choose endpoints

For WebSocket over [HTTP/2](https://www.rfc-editor.org/rfc/rfc8441.html#section-3) or [HTTP/3](https://www.rfc-editor.org/rfc/rfc9220.html#section-3), select `extended-connect` and advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL=1`.

SSE `finite` and `prefix` require 200 and one `text/event-stream` media type. A mismatch blocks the check. Use `finite` for a closed response up to 256 KiB. For an open stream, `prefix` reads up to 16 KiB once. It cannot judge the stream ending. Use `capacity` only to simulate exhaustion with `X-Example-Capacity: exhausted`. A capacity sample covers that endpoint, even if it also has finite or prefix streams. Without that marker, the recommendation is unobservable. No load is generated.

### Public routes for the extended checks

Only the file is required. Omit keys for routes you do not serve. See the [HTTP/1.1 target](testdata/http1.json) and the [header checks for all three HTTP versions](testdata/headers.json). Build the validator from this branch to use the new keys.

| Route | Key | Expected response |
|---|---|---|
| `GET /static/file` | `path` and `identityHex` | 200 with the same bytes even with an unrelated query parameter. |
| `POST /upload` | `uploadPath` | Parse `multipart/form-data`. Return 200 with only the bytes of the part named `file`. The control sends `0123456789`. Return 4xx for an unreadable form. |
| Up to 16 distinct GET paths | `samplePaths` | Return any final response. The client checks fields and bodyless responses without following redirects. Use these paths for challenges, redirects and error pages. |
| `GET /cookie` | `cookiePath` | HTTP/2 and HTTP/3 only. Return 200 with only the received Cookie value. The control sends `a=1; b=2`. |
| `POST /echo` | `echoPath` | Read the entire request. Return 200 with the decoded body only, including an empty body. The first request sends `test`. OPTIONS is optional. |
| `GET /field` | `fieldPath` | Return 200 with the first `X-Example` header value, initially `normal`. Preserve its bytes. Return an empty body if only a trailer supplies the field. |
| `POST /message` | `messagePath` | Read one `message/http` response as data. Return 200 with its first `X-Example` value, initially `normal`. Never forward the message. |
| `GET /self` | `uriPath` | 200 with the absolute URI, including the non-default port and original query order. Return plain text without a trailing newline. |
| `GET /busy` | `busyPath` | Always return 503 on this route only. Keep it out of health checks. |

The file, upload, sample and field routes work on all three HTTP versions. The echo, message, self-link and busy routes use HTTP/1.1. Use isolated test routes with synthetic data only.

### Virtual hosts, clock and request limits

For `alternateAuthority`, serve `/self` on both `app.example.test:8080` and `other.example.test:8080`. Each must return its own URI, such as `http://app.example.test:8080/self?part=one&part=two`. This adds a seventh readiness check. `OPTIONS *` needs no `/*` route. Conditional and range checks use the file. No `/conditional`, `/range`, `/health` or `/metrics` route is required.

Set `hasClock` only when known. With `true`, checks require Date on audited 2xx, 3xx and 4xx responses. With `false`, the server must omit Date. Without the setting, the Date requirement stays unchecked. The validator checks [HTTP date syntax](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.7) for `Date` and `Last-Modified`. It accepts `23:59:60 GMT` at month end and orders it before midnight without consulting a historical leap-second table. See [RFC 9110 section 6.6.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-6.6.1).

Declare `longestMethodBytes` (4–63) or `targetLimitBytes` (8–32768) only for known limits. The target length excludes method, separators and version. Allow query padding. Set `nonPersistent` only if the listener disables persistence.

</details>

## Coverage and evidence

**A zero exit code does not prove full conformance.** See the [rule reference](RULES.md) and [implemented plan](internal/verify/plan.go) (`origin-wire-30`). It uses only network exchanges, never follows redirects and performs no benchmarks. The published `0.1.3` images use the [previous plan](https://github.com/SuppieRK/rfc-tests/blob/0.1.3/RULES.md). [Build locally](CONTRIBUTING.md#test-a-local-build-with-your-server) to use the current checks and report format.

- `complete` is true when all selected checks finish. A failed readiness check blocks only the checks that depend on it. Check the bind address, port, authority, status and exact file bytes first.
- `inventoryComplete` remains false. A `not-exercised` rule lacked an applicable observation. An `unimplemented` gap has no check.
- Some rules need an optional setting, such as `echoPath` or `hasClock`. Without it, the report lists each rule as `not-exercised` and names the setting. The text and Markdown reports count these rules by setting below the result. Counts include each rule once per scope. Missing optional routes appear on the file scope. If an endpoint lacks an echo route, the default report also lists the two unchecked framing rules with their source links.

<details>
<summary>Protocol checks and limits</summary>

### File checks across HTTP/1.1, HTTP/2 and HTTP/3

The [rule table](RULES.md) lists the field checks. These cover media types, content codings, languages, dates, links, cache directives, ranges, authentication challenges, cookies, digests and trailers. Unknown fields get name and octet checks only. The field table reports the first pass per rule and scope and the first example of each distinct failing value. A syntax error includes a byte offset. A readable response can expose an error even when the file does not match.

The client checks a subset of [non-list fields](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3) for duplicates, including `Date`, `Content-Type`, `ETag` and `Content-Length`. The client compares HEAD and [conditional requests](https://www.rfc-editor.org/rfc/rfc9110.html#section-13) with a fresh GET. With `hasClock: true`, [Last-Modified](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.8.2.1) must be no later than Date. With an ETag, a [nonmatching If-Match](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.2.1) must return 412 before the client can judge weak tag comparison.

The client checks [HEAD responses](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.2) for content even when the request includes Range. For each [304 response](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.4.5) from a conditional GET or HEAD, it checks for content, trailers and required headers. For a conditional GET, it also compares any [Content-Length](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6) with the control GET.

If a valid HPACK or QPACK variant changes the response, the client repeats the [If-None-Match](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.2) control. For individual coding features, it compares against a plain literal field block. For dynamic HPACK, it checks both responses and compares the second stream with a repeated literal. If the control also returns the unchanged file, the client reports a conditional request violation and leaves the encoding result unobservable. An [identity response](https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.3) alone cannot confirm support for GZIP or x-gzip.

The file checks cover [If-None-Match precedence and invalid If-Modified-Since dates](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.3). The server must ignore [If-Range without Range](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.5), Range on HEAD and unknown range units. A server can ignore [Range](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.2). After a single-range 206, the client tries an unsatisfiable range, [stale and weak If-Range tags](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.5) and [multiple ranges](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.7.2) on files of at least three bytes.

With a known ETag, the client checks [empty list elements](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1) against a matching two-tag control. It checks [If-Unmodified-Since](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.4) with an invalid date and with If-Match. When the file supplies a usable modification time, the client compares [all three HTTP date formats](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.7) at that time and one second earlier. If the origin ignores If-Unmodified-Since, the client uses [If-Modified-Since](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.3) only if an earlier date returns the file and a date one second after Last-Modified returns 304. This excludes servers that only compare strings.

### HTTP/1.1 checks

The client checks [status-line syntax](https://www.rfc-editor.org/rfc/rfc9112.html#section-4) independently of a later timeout. After a successful file GET, the client tries [HTTP/1.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-6.2) and warns on 400 or 505. If a HEAD status is unreadable, the client still checks the syntax of received fields.

For [invalid targets](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2), the client tests an unfinished escape, a fragment and a control octet in the query. A response other than 400 or a suitable 301 triggers a warning. A matching file cannot show whether the server repaired an invalid query or simply ignored it. The file checks cover [invalid Host values](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2), an empty host in [HTTP](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.1) and [HTTPS](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.2) URIs, HTTP/1.0 compatibility, response syntax and connection handling. Accepting an [HTTPS target over cleartext](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.4) warns because the client cannot determine whether the origin trusts a gateway. The field route checks [NUL handling](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.5) and [trailer separation](https://www.rfc-editor.org/rfc/rfc9112.html#section-7.1.2). The echo route covers fixed and chunked bodies, incomplete TCP uploads, transfer coding, extensions and 100 Continue. After a successful chunk extension, the client adds [whitespace around the delimiters](https://www.rfc-editor.org/rfc/rfc9112.html#section-7.1.1). A refusal attributable to that whitespace violates [RFC 9110 section 5.6.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.3). It also checks for [prohibited 1xx replies](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.2) to an HTTP/1.0 POST with Expect. The client treats 400 or 415 for a compressed transfer coding as unsupported when the origin also refused an unknown coding. Returning compressed bytes unchanged counts as a [transfer coding violation](https://www.rfc-editor.org/rfc/rfc9112.html#section-7.2) only when the server rejects an [unknown coding](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.1) in a separate control.

Request framing checks cover `Transfer-Encoding` with `Content-Length`, `Transfer-Encoding` in HTTP/1.0, a final coding other than chunked and invalid or differing lengths, including `+5`, `-5` and `0_5`. They send no bytes intended as a hidden request. With an echo route, the client also checks which framing field wins and sends chunk sizes outside the grammar or beyond 64 bits. Any complete 2xx to a size outside the grammar gives a warning, even without the expected echo. The server may have read the size as zero.

The client uses a fresh connection for each malformed request. Only valid requests share a pipeline. After a complete response to a framing check, the client sends one ordinary GET on the same connection. The validator checks MIME line limits where applicable and reads `message/http` and `application/http` bodies in memory without replay. It limits each header section to 64 KiB, interim replies to 32 and captured data to the expected size plus 256 KiB.

### Connection outcomes

A reset or a TCP close without a [TLS closure alert](https://www.rfc-editor.org/rfc/rfc9112.html#section-9.8) counts as closure only when HTTP framing establishes the response boundary. A missing alert leaves the TLS shutdown attempt unobservable. For [request framing](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3), a 400 followed by TCP closure can establish rejection and closure even when the response has no length or transfer coding. The body remains unverified. The client reports a missing space after the three-digit code as a [status line](https://www.rfc-editor.org/rfc/rfc9112.html#section-4) violation. If the rest of the line is valid, it still uses the code. An ambiguous line cannot prove rejection, reuse or HEAD support. A silent EOF is valid after a truncated upload. A complete but inconclusive response or a silent peer close during the half-close and absolute-form checks is `unobservable`. Timeouts without a complete response and connection failures block these checks.

[RFC 9112 section 9.6](https://www.rfc-editor.org/rfc/rfc9112.html#section-9.6) sets no deadline for closure. A timeout blocks a mandatory closure check. To avoid relying on time, the client sends one later GET on the same connection after a framing check, after `Connection: close` and after an HTTP/1.0 request without keep-alive. An answer proves that the server kept the connection open. The client attributes a failure to [case or list handling](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.6.1) only if plain `close` worked. A second final response that starts before the GET and completes within the read budget also fails the closure check, but cannot prove the server processed the later GET. A client must not reuse such a connection, so this GET is a deliberate test. For the [section 2.2 recommendation](https://www.rfc-editor.org/rfc/rfc9112.html#section-2.2), a complete reply without observed closure gives a warning.

### Other protocols

- [HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2) and [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2) are experimental. The client reads raw GET and HEAD frames and checks field names, connection fields, pseudo-field order and status. The current source also checks the [HTTP/2 PING acknowledgement](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.7) and the [first HTTP/3 control frame](https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1) for SETTINGS and [duplicate IDs](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.4) on the HEAD connection. A timeout blocks the check.
- The client checks response order in [HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1) and [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1). It checks extended CONNECT settings in [HTTP/2](https://www.rfc-editor.org/rfc/rfc8441.html#section-3) and [HTTP/3](https://www.rfc-editor.org/rfc/rfc9220.html#section-3). Servers must not send PRIORITY_UPDATE in [HTTP/2](https://www.rfc-editor.org/rfc/rfc9218.html#section-7.1) or [HTTP/3](https://www.rfc-editor.org/rfc/rfc9218.html#section-7.2).
- The HTTP/2 client [disables push](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.6). It reports a server PUSH_PROMISE, invalid [SETTINGS](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.5.2), [stream IDs](https://www.rfc-editor.org/rfc/rfc9113.html#section-5.1), [frame lengths](https://www.rfc-editor.org/rfc/rfc9113.html#section-4.2), [field block order](https://www.rfc-editor.org/rfc/rfc9113.html#section-4.3) and zero [window increments](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.9). A frame violation can block the file check and still trigger `--fail-on violation`. A timeout or incomplete read alone cannot establish a violation.
- HTTP/2 runs 50 [frame cases](internal/verify/frame_errors.go) on separate connections. The validator checks [error codes and scope](https://www.rfc-editor.org/rfc/rfc9113.html#section-5.4.1). A connection error can replace a stream error. With the right scope, [PROTOCOL_ERROR and INTERNAL_ERROR](https://www.rfc-editor.org/rfc/rfc9113.html#section-5.4) pass. A different specific code warns. A reset where a connection error is required fails. A second PING allows a [prioritized acknowledgement](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.7) to arrive before GOAWAY or a stream reset. A control PING timeout blocks the case. Closure alone passes the [invalid preface check](https://www.rfc-editor.org/rfc/rfc9113.html#section-3.4). Otherwise it leaves the code unobservable. For [stream errors](https://www.rfc-editor.org/rfc/rfc9113.html#section-5.4.2), the client restores [stream and connection credit](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.9.1) after two PING replies. After a 2xx response ends, the acknowledgement of a new PING lets the client stop waiting. An error response keeps the check open for a reset. A response can precede a [reset for a malformed request](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1.1). For malformed fields the client waits up to 50 ms after the matching PING acknowledgement for a delayed reset, within the original timeout. Later resets can go undetected. If the read deadline or frame limit interrupts an error response, continued delivery is `unobservable`.
- The [concurrent stream check](https://www.rfc-editor.org/rfc/rfc9113.html#section-5.1.2) exceeds an advertised limit by one only for limits up to eight. Each HPACK check uses the [required request pseudo-fields](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.3.1). The validator checks [table indices](https://www.rfc-editor.org/rfc/rfc7541.html#section-2.3.3), [oversized integers](https://www.rfc-editor.org/rfc/rfc7541.html#section-5.1), [Huffman strings](https://www.rfc-editor.org/rfc/rfc7541.html#section-5.2) and [table updates](https://www.rfc-editor.org/rfc/rfc7541.html#section-6.3). The client declares a [zero HPACK table size](https://www.rfc-editor.org/rfc/rfc9113.html#section-4.3.1) for independent field blocks. The [size check](https://www.rfc-editor.org/rfc/rfc9113.html#section-4.2) sends one byte above the advertised limit only if the payload fits in 64 KiB.
- HTTP/2 checks [stream state](https://www.rfc-editor.org/rfc/rfc9113.html#section-5.1) after END_STREAM, even and decreasing stream IDs, and [unknown extensions](https://www.rfc-editor.org/rfc/rfc9113.html#section-5.5) inside and outside field blocks. A [one-octet window](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.9) limits response DATA including padding. The client sends a PING when credit runs out. A separate [SETTINGS overflow](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.9.2) needs an active stream. END_STREAM before the confirming PING reply leaves the result unobservable unless the server reports a connection error.
- HTTP/3 runs 36 [frame cases](internal/verify/frame_errors3.go) on fresh connections. These run even if HEAD returned invalid SETTINGS. A probe that cannot submit its input is blocked. Each submitted case waits up to 150 ms for a connection error. [H3_GENERAL_PROTOCOL_ERROR](https://www.rfc-editor.org/rfc/rfc9114.html#section-8.1) can replace a specific error. Silence leaves the code unobservable. A 2xx after an [invalid request prefix](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1) on the same stream fails. For invalid frames, a 2xx on a separate stream or after request trailers only warns because the response can arrive before the error. The [trailer checks](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1) send a [literal field](https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5.6) `x-t: 1` before the extra DATA or HEADERS frame. A GET on another stream cannot confirm how the peer handled an [unknown setting or stream type](https://www.rfc-editor.org/rfc/rfc9114.html#section-9).
- The HTTP/3 client sends no [MAX_PUSH_ID](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.7), so any server [PUSH_PROMISE](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.5) fails, including push ID zero.
- HTTP/3 also checks [unknown extensions](https://www.rfc-editor.org/rfc/rfc9114.html#section-9), [increasing client GOAWAY IDs](https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2) and [duplicate or closed QPACK streams](https://www.rfc-editor.org/rfc/rfc9204.html#section-4.2).
- QPACK checks cover invalid [static](https://www.rfc-editor.org/rfc/rfc9204.html#section-3.1) and [dynamic](https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.3) references, [capacity limits](https://www.rfc-editor.org/rfc/rfc9204.html#section-4.3.1), [oversized entries](https://www.rfc-editor.org/rfc/rfc9204.html#section-3.2.2), [unexpected acknowledgments](https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.1) and [invalid increments](https://www.rfc-editor.org/rfc/rfc9204.html#section-4.4.3). When a [connection error](https://www.rfc-editor.org/rfc/rfc9114.html#section-8) is required, a matching request reset alone fails after a 150 ms observation window. A successful GET on an independent stream only warns because processing order is unknown.
- During the HEAD exchange the client checks for a [closed control stream](https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1), [DATA](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.1) or [HEADERS](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.2) on that stream and malformed [GOAWAY](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.6) payloads. It checks control and response streams for server [MAX_PUSH_ID](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.7) and [HTTP/2-only frame types](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.8). GOAWAY and [CANCEL_PUSH](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.3) on a response stream fail. [PUSH_PROMISE](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.5) on the control stream also fails. The client looks for a [second server control stream](https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1) for up to 50 ms after reading the first. Later streams can go undetected.
- The client checks [reserved identifiers](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.4.1), [repeated or misplaced SETTINGS](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.4), [frames after trailers](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1) and the [stream type of each GOAWAY ID](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.6). Each observed control-stream SETTINGS frame is checked separately for duplicate IDs and invalid parameter pairs. It compares [GOAWAY IDs](https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2) only if it sees at least two within 50 ms of SETTINGS. It checks [QPACK](https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2) with zero blocked streams. A [QUIC FIN](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.5) confirms the observed end of the stream. The QUIC library can hide later bytes, so this check is pass only.
- HTTP/2 and HTTP/3 compare `Content-Length` with DATA for complete responses that permit content. They also verify [Content-Digest](https://www.rfc-editor.org/rfc/rfc9530.html#section-2) on complete error responses. They reject [HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.6) and [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.5) status 101 and check response field syntax.
- With `uploadPath`, [HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1.1) and [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2) also send four multipart uploads with invalid, conflicting or short lengths. A successful response can precede the last byte. An echo that includes file bytes beyond the declared length proves a violation.
- For the configured file, HTTP/2 sends 43 malformed requests and HTTP/3 sends 45, each on a fresh connection. The `:path` checks remove the leading slash or add a raw space or control byte to the query. Both test a response-only `:status` in a request. Accepting conflicting `Host` and `:authority` values produces a warning on [HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.3.1) and a violation on [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1). HTTP/3 also checks an empty `Host` and an empty `:authority` separately. Both suites check connection fields, invalid names and values, pseudo-fields, plain CONNECT, trailers and content length ([HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1.1), [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2)). The [CONNECT check](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6) uses the endpoint port when the authority omits it. Any successful CONNECT response must omit [Content-Length](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6), even when its value is zero.
- For rejection replies, the validator also checks [Content-Length syntax](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6) and compares the declared length with the complete body when content is allowed. [Unknown or out-of-context HTTP/3 error codes](https://www.rfc-editor.org/rfc/rfc9114.html#section-8) alone cannot establish rejection. An idle-stream [HTTP/2 reset](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.4) fails its own rule and cannot prove rejection. A 2xx normally counts as a violation. Under [HTTP/3 field validity](https://www.rfc-editor.org/rfc/rfc9114.html#section-10.3), the position of SP and HTAB is ambiguous. Leading or trailing whitespace alone warns for requests and responses. [HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.1) explicitly forbids it. A 2xx also warns for a length mismatch or a pseudo-field in trailers because the server may reply early. After a response to a malformed HTTP/2 request, the client watches for a [late stream error](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1.1) until a matching PING acknowledgement or the deadline. A [NO_ERROR reset](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1) after success leaves trailer handling unobservable. Accepting an empty field name gives a warning on [HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.1) and a violation on [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html#section-10.3). A 400, a stream error or a connection error passes, except for codes that can describe load or shutdown. The rule for the error type needs an error code, so it stays `not-exercised` if the server only answers 400. Other statuses are inconclusive.
- WebSocket uses [Autobahn Testsuite](https://github.com/crossbario/autobahn-testsuite) cases `6.2.3`, `6.3.1` and `6.3.2` for fragmented text and invalid UTF-8. Go handles [Upgrade](https://www.rfc-editor.org/rfc/rfc6455.html#section-4), [HTTP/2 CONNECT](https://www.rfc-editor.org/rfc/rfc8441.html#section-5) and [HTTP/3 CONNECT](https://www.rfc-editor.org/rfc/rfc9220.html#section-3). It checks for [unoffered protocols and extensions](https://www.rfc-editor.org/rfc/rfc6455.html#section-4.2.2) even if the accept value is wrong. It reads the original HTTP/2 and HTTP/3 CONNECT response fields and checks the handshake, Ping/Pong, flags, [fragment order](https://www.rfc-editor.org/rfc/rfc6455.html#section-5.4), [opcodes and length encoding](https://www.rfc-editor.org/rfc/rfc6455.html#section-5.2), control frames, [Close codes](https://www.rfc-editor.org/rfc/rfc6455.html#section-7.4.2) and closure. A server Close with [reserved code 1004](https://www.rfc-editor.org/rfc/rfc6455.html#section-7.4.1) produces a warning. Reports keep valid case results even when a local observation is blocked or Autobahn later exits with an error. Unknown case flags remain null. Invalid or missing reports and unexpected client fragments block the tool check. The client records greetings and [unsolicited Pongs](https://www.rfc-editor.org/rfc/rfc6455.html#section-5.5.3) and forwards only the matching reply to Autobahn. If forwarding fails, the report keeps the origin verdict and records an Autobahn gap. If Autobahn times out first, its result stays with the local verdict or unobservable gap. Frame numbers continue across messages on the same connection. For [invalid UTF-8](https://www.rfc-editor.org/rfc/rfc6455.html#section-8.1), only an exact echo proves the server accepted the invalid input. Each [server text message](https://www.rfc-editor.org/rfc/rfc6455.html#section-5.6) must itself be valid UTF-8, including greetings and messages in flight. A Pong can arrive before Close. Silence leaves the outcome unobservable. During the [closing handshake](https://www.rfc-editor.org/rfc/rfc6455.html#section-5.5.1), the client skips messages already in flight. For [fragmentation](https://www.rfc-editor.org/rfc/rfc6455.html#section-5.4), the client first checks the same text in a single frame. A [Close code](https://www.rfc-editor.org/rfc/rfc6455.html#section-7.4.1) of 1002 or 1007 after that control succeeds indicates rejection of valid fragmented text. A normal close is inconclusive. The client also sends a [Ping](https://www.rfc-editor.org/rfc/rfc6455.html#section-5.5.2) between fragments and checks the Pong and complete echo. A Pong can interrupt the echoed message. Separate connections send an [unmasked frame](https://www.rfc-editor.org/rfc/rfc6455.html#section-5.1), [each of RSV1, RSV2 and RSV3 and reserved opcodes](https://www.rfc-editor.org/rfc/rfc6455.html#section-5.2), each followed by a Ping. A matching Pong proves that the server continued. The client also sends Close with [code 1005](https://www.rfc-editor.org/rfc/rfc6455.html#section-7.4.1) and with an [invalid UTF-8 reason](https://www.rfc-editor.org/rfc/rfc6455.html#section-8.1) on separate connections. A reply with [code 1007](https://www.rfc-editor.org/rfc/rfc6455.html#section-7.4.1) confirms rejection of the invalid reason.
- HTTP/1.1 [opening checks](https://www.rfc-editor.org/rfc/rfc6455.html#section-4.2.1) omit Host or the key, use HTTP/1.0 or POST, or request version 99. A 101 fails and a 4xx passes. The version refusal must list version 13. A [426 response](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.22) must also list valid protocols in Upgrade. A sender of Upgrade must include it in the [Connection options](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.8). For malformed key values, a 101 is inconclusive because [key decoding is optional](https://www.rfc-editor.org/rfc/rfc6455.html#section-4.2.2). The client still checks Upgrade, Connection, Sec-WebSocket-Accept and [unsolicited subprotocols or extensions](https://www.rfc-editor.org/rfc/rfc6455.html#section-4.2.2). It reports [obsolete folding](https://www.rfc-editor.org/rfc/rfc9112.html#section-5.2) before interpreting the unfolded fields. The client offers no extensions.
- SSE checks opening status, media type, charset, UTF-8, lines and blocks. Browser dispatch, retry and replay are outside the sender checks.

</details>

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) to [run the CLI locally](CONTRIBUTING.md#run-the-go-cli), [test the sample server](CONTRIBUTING.md#test-the-packaged-validator) or [review CI results](CONTRIBUTING.md#continuous-integration).

[Report a security issue privately](SECURITY.md) or read the [code of conduct](CODE_OF_CONDUCT.md).

## License

The project's original code and documentation use the [MIT license](LICENSE). The [Autobahn case definitions](internal/verify/autobahn.go) retain their [Apache 2.0 license](third_party/autobahn/LICENSE). Third-party software retains its own terms.
