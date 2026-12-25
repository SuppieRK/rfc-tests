# Contributing to rfc-tests

Follow the [code of conduct](CODE_OF_CONDUCT.md). [Report security issues privately](SECURITY.md). For other changes, [open an issue](https://github.com/SuppieRK/rfc-tests/issues/new/choose) or submit a pull request.

Start with the [server requirements](README.md#server-image-checklist). Keep the server a black box. Use only evidence available to a client over the configured connection.

## Change a conformance check

1. Link the requirement to its specification section in [RULES.md](RULES.md). Keep the rule ID stable, list each applicable suite and number the rows in order. The validator reads this file to build reports.
2. Add a test that reproduces the expected verdict through the public verifier. Check the rule ID, scenario and outcome. Every Live or Partial rule needs a response that produces a failure or warning. Use Pass only when the evidence can only confirm behavior.
3. Label the check with the RFC and section. Update the [plan](internal/verify/plan.go) when you add a rule. Report missing evidence as a gap.

## Validate changes

Run the following command from the repository root with Bash, Git, Go 1.27.5 or later and a C compiler for the race detector.

```sh
bash scripts/validate.sh
```

The [script](scripts/validate.sh) checks formatting, modules, Go vet and [lint rules](.golangci.yml). It runs race tests, requires at least 80% statement coverage per internal package and checks that every Live or Partial rule produced a failure or warning in the verifier tests. The complexity limit is 15. The coverage profile is `coverage.out`. The verifier tests are shared between up to four processes, one per CPU core. Set `RFC_TESTS_SHARDS` to use fewer.

## Run the Go CLI

Native WebSocket runs need `wstest` on PATH from Autobahn Testsuite 25.10.1. Missing or invalid upstream reports leave the run incomplete. Copy `testdata/http1-only.json` to `target.json`. For a published host port, set `destination` to `127.0.0.1:8080` and keep the virtual host in `authority`.

```powershell
$env:GODEBUG = "http2xconnect=1"  # Enable extended CONNECT on the Go test server
go test ./...
go vet ./...
go build -o rfc-tests.exe ./cmd/rfc-tests
./rfc-tests.exe verify --target ./target.json --timeout 5s --report ./report.json
```

[Target schema](contracts/target.schema.json) · [Report schema](contracts/report.schema.json)

## Test the packaged validator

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
docker compose run --rm --no-deps -T -v "$PWD/testdata/headers.json:/input/headers.json:ro" validator verify --target /input/headers.json --ca-dir /trust > headers.json
docker compose run --rm --no-deps -T -e RFC_TESTS_FORMAT=csv validator > report.csv
docker compose run --rm --no-deps -T -e RFC_TESTS_FORMAT=markdown validator > report.md
docker compose run --rm --no-deps -T -e RFC_TESTS_FORMAT=text validator > report.txt
docker compose down -v
```

To select one suite after startup, use `docker compose run --rm --no-deps -T validator verify --target /input/target.json --ca-dir /trust --only http3`.

## Test a local build with your server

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

## Continuous integration

The [Build workflow](.github/workflows/build.yml) repeats these checks and tests the packaged validator and both TLS starters. SonarQube Cloud imports coverage on pushes to `main` and pull requests from this repository. Fork pull requests still run the Go, Docker and compatibility checks.

The [compatibility matrix](testdata/servers/Dockerfile) checks readiness, protocol, HEAD behavior and report fields. CI fails if the observed failures differ from the [reviewed list](testdata/servers/violations.json). These results apply only to the pinned samples. The [sample check](scripts/check-samples.sh) compares Spring Boot and FastAPI on all 13 paths with the same list. For a missing Date it compares only the rule, because a reset can hide some of the rejections.

CI runs four HTTP/1.1 file samples and one Python `websockets` echo sample. The WebSocket job requires the fragmented echo, a Ping between fragments, rejection of all three reserved bits, the closing handshake and both UTF-8 rejection cases to pass with the bundled Autobahn client. Two additional jobs use the [nginx TLS configuration](testdata/servers/nginx.conf) with a temporary certificate. HTTP/2 must return a matching PING ACK. nginx accepts `Connection`, `Transfer-Encoding` and `TE: gzip` over HTTP/2 before 1.31.0, so keep the pinned image at or above that version. HTTP/3 must start its control stream with SETTINGS, send each setting ID at most once and report how it handles malformed requests. Over HTTP/3, nginx ignores the length of content that it does not read, which gives a warning. Both jobs require date, If-Range and multipart checks to pass. The table covers the expected differences. A success with a pseudo-field in trailers normally warns because the response can precede trailer processing. On HTTP/2 an early [NO_ERROR reset](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1) leaves the result unobservable.

| Sample | Observed behavior | Requirement |
|---|---|---|
| FastAPI on HTTP/1.1 | Uvicorn kept the connection open after eight requests with both Transfer-Encoding and Content-Length. | [RFC 9112 section 6.1](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.1) requires closure after the response. |
| FastAPI on HTTP/1.1 | Seven invalid Host values returned 200 or 404. Many 400 responses omitted Date. | [RFC 9112 section 3.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2) requires 400. [RFC 9110 section 6.6.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-6.6.1) requires Date when the origin has a clock. |
| Spring Boot and FastAPI | `If-None-Match: *` returned the file. Whitespace around a chunk extension and a quoted pair in the multipart boundary returned 400. | [RFC 9110 section 13.1.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.2) requires 304. Sections [5.6.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.3) and [5.6.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.4) require recipients to parse the other two. |
| Python websockets | An opening without Host returned 101. | [RFC 6455 section 4.2.1](https://www.rfc-editor.org/rfc/rfc6455.html#section-4.2.1) requires a valid Host field. |
| Bundled Go origin on HTTP/1.1 | Thirty-five 400 responses omitted Date, including fifteen responses to invalid, conflicting or oversized Content-Length fields. | [RFC 9110 section 6.6.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-6.6.1) requires Date on 4xx responses when the origin has a clock. |
| Bundled Go origin on HTTP/1.1 | The plain chunk extension succeeds. Adding whitespace around its delimiters returns 400. | [RFC 9110 section 5.6.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.3) requires recipients to parse this [chunk extension syntax](https://www.rfc-editor.org/rfc/rfc9112.html#section-7.1.1). |
| Bundled Go origin on HTTP/1.1 | A leading or trailing comma beside `chunked` in Transfer-Encoding returned 501. | [RFC 9110 section 5.6.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1) requires recipients to ignore empty list members. |
| Bundled Go origin on HTTP/2 | Invalid HEADERS padding produced RST_STREAM PROTOCOL_ERROR. CI requires this single failure and exit 1 with `--fail-on incomplete`. | [RFC 9113 section 6.2](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.2) requires a connection error. |
| nginx on HTTP/2 and HTTP/3 | nginx served the file for a path containing a raw fragment delimiter. | [RFC 9113 section 8.3.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.3.1) and [RFC 9114 section 4.3.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1) limit `:path` to the path and optional query for this GET. |
| nginx on HTTP/2 and HTTP/3 | Plain CONNECT with `:scheme` and `:path` returned 405 without Allow. | The refusal is inconclusive for CONNECT. [RFC 9110 section 15.5.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.5.6) requires Allow on every 405. |
| nginx on HTTP/2 | nginx acknowledged a later PING after DATA or RST_STREAM on an idle stream. | [RFC 9113 section 5.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-5.1) and [section 6.4](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.4) require a connection error. |
| nginx on HTTP/2 | nginx finished the file and reset the stream with NO_ERROR before acknowledging SETTINGS. | The [window overflow check](https://www.rfc-editor.org/rfc/rfc9113.html#section-6.9.2) needs an active stream. An [early reset](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.1) can leave this unobservable. |
| nginx on all three versions | Invalid If-Unmodified-Since and a stale date alongside If-Match * both returned 412. | [RFC 9110 section 13.1.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.4) requires ignoring the date in both cases. |
| Bundled Go origin on HTTP/2 and HTTP/3 | A raw space in the query returned the file. | The [HTTP/2](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.3.1) and [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1) request paths must use valid query syntax. |
| Bundled Go origin and nginx on HTTP/3 | Both reset only the request stream with QPACK_DECOMPRESSION_FAILED. | An [invalid static index](https://www.rfc-editor.org/rfc/rfc9204.html#section-3.1) or [dynamic index at the Required Insert Count](https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2.3) requires a connection error. These small indices do not exercise [decoder limits](https://www.rfc-editor.org/rfc/rfc9204.html#section-7.4). |
| nginx on HTTP/3 | nginx reset only the request stream for DATA before HEADERS, four forbidden frames and a truncated frame. | A [sequence error](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1), misplaced [CANCEL_PUSH](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.3), [SETTINGS](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.4), [PUSH_PROMISE](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.5), [MAX_PUSH_ID](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.7) and a [truncated frame at FIN](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1) each require a connection error. |
| Bundled Go origin on HTTP/3 | A GET succeeded on the same stream after each of three invalid frames. | The server must reject a client [PUSH_PROMISE](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.5) and reject [MAX_PUSH_ID](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.7) and [CANCEL_PUSH](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.3) outside the control stream. |
| nginx on HTTP/2 | nginx acknowledged a PING before SETTINGS and two PINGs after a string containing eight padding bits. | Reject an [invalid preface](https://www.rfc-editor.org/rfc/rfc9113.html#section-3.4) and treat [Huffman padding longer than seven bits](https://www.rfc-editor.org/rfc/rfc7541.html#section-5.2) as a decoding error. |
| nginx on HTTP/3 | An unknown stream type caused a connection-wide H3_STREAM_CREATION_ERROR. | The receiver can [stop reading that stream](https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.3) but must keep the connection open. |
| nginx on HTTP/2 and HTTP/3 | Field values with leading or trailing SP or HTAB returned 200. | [HTTP/2 field validity](https://www.rfc-editor.org/rfc/rfc9113.html#section-8.2.1) requires rejection. The same responses warn on [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html#section-10.3) because the position of SP and HTAB is ambiguous under the [field value grammar](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.5). |
| nginx on HTTP/3 | An empty field name caused H3_INTERNAL_ERROR. | [RFC 9114 section 4.1.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2) specifies H3_MESSAGE_ERROR. [Section 8.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-8.1) also allows H3_GENERAL_PROTOCOL_ERROR. |
| Apache | An absolute URI with an empty host returned 200. | [RFC 9110 section 4.2.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.1) requires rejection. |
| Node sample app | Host with a nonnumeric port, incomplete IP literal, userinfo, a slash or two authorities returned 200. | [RFC 9112 section 3.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2) requires 400. |
| Python websockets | The unsupported-version response returned 400 without Sec-WebSocket-Version. | [RFC 6455 section 4.2.2](https://www.rfc-editor.org/rfc/rfc6455.html#section-4.2.2) requires a list of supported versions. |
| Python websockets | Two refused openings sent Upgrade without naming it in Connection. | [RFC 9110 section 7.8](https://www.rfc-editor.org/rfc/rfc9110.html#section-7.8) applies to refusals too. |
| Apache and Jetty | Repeated If-Modified-Since and If-Unmodified-Since fields produced 304 and 412. Jetty also sent Content-Length 0 on the 304. | Ignore lists of dates under [section 13.1.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.3) and [section 13.1.4](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.4). The [304 length](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6) must match the representation. |
| Jetty | The Server field failed at byte 5. A later If-Range date produced 206 and a mixed-case byte unit produced 416. | [Product syntax](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.4), [exact date comparison](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.5) and [case-insensitive units](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.1) |
| nginx and Jetty | A leading empty list member and a large final byte position each produced 416. nginx also rejected whitespace around a comma. | [List parsing](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.6.1), [range sets](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.1.1) and [byte positions](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.1.2) |
| nginx | Repeating list-valued If-Match or If-None-Match produced 400. On HTTP/1.1, tabs around a matching tag produced 200. | [Combined fields](https://www.rfc-editor.org/rfc/rfc9110.html#section-5.3) and [field line parsing](https://www.rfc-editor.org/rfc/rfc9112.html#section-5.1) |
| nginx, Apache and Jetty | HEAD with a byte range returned 206. | [RFC 9110 section 14.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.2) limits range handling to GET. |
| Jetty | An unknown range unit returned 416. | [RFC 9110 section 14.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.2) requires the origin to ignore an unknown unit. |
| nginx | A wildcard If-None-Match GET returned 304. Adding an older If-Modified-Since changed it to 200. | [RFC 9110 section 13.1.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.3) requires the origin to ignore the date in this case. |
| nginx on all three versions | OPTIONS on the file returned 405 without Allow. On HTTP/1.1, POST did the same. | [RFC 9110 section 10.2.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-10.2.1) |
| Node sample app and Jetty | A wildcard If-None-Match GET returned 200 for an existing file. The [Node sample app](testdata/servers/origin.mjs) omits conditional request handling. | [RFC 9110 section 13.1.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.2) requires 304. |
| Jetty | GET returned 10 bytes. A GET with If-Modified-Since equal to Last-Modified returned 304 with Content-Length 0. Both lowercase and uppercase field names gave the same result. | [RFC 9110 section 8.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6) permits omission of Content-Length on 304. If present, it must equal the corresponding 200 length. |
| Apache and Node | Duplicate or invalid Host fields received 200 with absolute-form targets. Node also returned 200 for origin-form. | [RFC 9112 section 3.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2) requires 400. [Section 3.2.2](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.2) selects the authority from the absolute URI. We interpret that routing rule as independent of Host validation. |
| Apache, Node and Jetty | An HTTP/1.0 request with Transfer-Encoding and keep-alive left the connection open. | [RFC 9112 section 6.1](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.1) requires closure. |
| Node sample app | A GET with Transfer-Encoding `gzip`, `identity` or an unknown coding returned 200. | [RFC 9112 section 6.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3) requires 400. |

## Publish a release

To release, run **Build** on `main`, enable `publish` and enter an unused `major.minor.patch` version. CI requires passing tests, a passing Sonar quality gate and zero open issues for that commit. It publishes the tested images, creates the Git tag and generates a GitHub Release. Validator tags are `latest`, the full commit SHA and the version. The base uses `static-files`, `static-files-<SHA>` and `static-files-<version>`.

If a release fails after either versioned image reaches GHCR, use a new patch version. CI protects existing version tags from replacement. If neither image nor the Git tag exists, you can retry the same version.
