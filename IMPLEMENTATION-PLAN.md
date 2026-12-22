# Go implementation plan

[Five categories](ENDPOINTS.md) · [Target schema](contracts/target.schema.json) · [Report schema](contracts/report.schema.json) · [Source review](CONFORMANCE-RESEARCH.md)

**Start with one command in the validator image, one supplied origin container and one selectable report.** The surrounding test harness starts both containers and mounts a target description and output directory. The validator needs network access to declared destinations and client trust material. It needs no Docker socket, shell on the target, server libraries or knowledge of how many artifacts serve the endpoints.

**Current status.** The [CLI and two-container example](README.md) exercise all five categories. The [coverage summary](README.md#coverage-and-evidence) distinguishes implemented checks from remaining work. Each milestone below describes a bounded set of checks.

## Implementation milestones

| Order | Deliverable | Acceptance condition |
|---|---|---|
| 1 | Production planner and report writer | Validate [the example target](testdata/target.json), resolve references and reproduce [all 32 selections](contracts/contract_test.go). With no selection, open no sockets and start no suite. |
| 2 | HTTP/1.1 fixture and HEAD check | With [one declared endpoint](testdata/http1-only.json), verify a known GET and then judge the two independent HEAD rules below. Preserve original bytes and record partial evidence. |
| 2b | Remaining HTTP/1.1 cases | Require decisive public evidence per branch, separate warnings from violations and keep the coverage ledger current. |
| 3 | SSE on the same transport | A standalone SSE scope requires only its own stream. Reproduce the [18 byte fixtures](testdata/sse-vectors.json), including valid split input and the same truncated bytes with different completion evidence. |
| 4 | Classic WebSocket via Autobahn | Run the three cases below, parse the original report and correlate it with the selected endpoint. A missing tool blocks the dependent work while SSE and HTTP remain independent. |
| 5 | HTTP/2 and HTTP/3 bindings | Start each version independently. Match the actual transport before attributing results. Repeat the shared GET and HEAD cases and SSE separately on each version. Admit external frame cases one at a time. |
| 6 | Extended CONNECT | Demonstrate a reviewed Autobahn integration on each selected mode. Verify stream termination and frame visibility. Keep an unsupported mode explicitly incomplete. |

A selected scope whose client is unavailable stays blocked. A missing rule implementation remains a coverage gap. No milestone authorizes a claim about a whole RFC. The ordering is a development sequence. It never makes HTTP/1.1 a prerequisite for other categories.

## Go runtime

Use **Go** for the CLI and transport adapters. The [contract tests](contracts/contract_test.go) exercise the production selector. The CLI embeds the schemas and validates them using the pinned JSON Schema dependency in [go.mod](go.mod). Docker pins the builder image by digest. No integration library is required in the target.

Run `go test ./...` from the repository root. Tests use local fixtures. The [Compose workflow](README.md#run-the-two-container-example) exercises the actual packaged CLI.

| Need | First choice | Qualification gate |
|---|---|---|
| Strict h1 and raw HEAD evidence | [net.Dialer.DialContext](https://pkg.go.dev/net#Dialer.DialContext) and [crypto/tls](https://pkg.go.dev/crypto/tls#Client) on an isolated connection | Preserve raw headers, message boundary and any following octets. [Go treats HEAD as bodyless](https://go.dev/src/net/http/transfer.go). A high-level empty body cannot prove an empty wire response. |
| SSE representation bytes | Stream response.Body through a bounded reader and [unicode/utf8](https://pkg.go.dev/unicode/utf8#FullRune) | Disable transparent compression and [redirects](https://pkg.go.dev/net/http#ErrUseLastResponse). Preserve partial scalars, CRLF and HTTP completion. Retain the original bytes. |
| h2-only | [x/net/http2](https://pkg.go.dev/golang.org/x/net/http2) with a dedicated dialer and a frame reader for HEAD | Require negotiated h2 on TLS. Observe END_STREAM or DATA directly and prevent HTTP/1.1 fallback. See [RFC 9113 section 3](https://www.rfc-editor.org/rfc/rfc9113.html#section-3). |
| h3-only | Direct [quic-go](https://quic-go.net/docs/http3/client/) request streams for HTTP and http3.Transport for SSE and WebSocket | Keep the dial destination distinct from the original authority and verified TLS name. No TCP, Alt-Svc bootstrap or fallback client. Capture the negotiated version. |
| WS | Required Autobahn client as a separate process inside the validator image | Preserve per-case evidence. Verify fixture path, negotiated mode, runtime and redistribution terms before packaging. |
| Additional h2 and h3 cases | Reviewed h2spec and h3spec cases | Require current RFC mapping, pinned source, observable expected outcome and exact mode. A process exit code cannot substitute for case evidence. |

The [Autobahn adapter](internal/verify/autobahn_client.go) uses the pinned upstream image and a local connection inside the validator. The Go client owns the origin handshake. Only the expected case fragments are admitted to that connection. Server frames are also delivered to the upstream client. Its case reports describe the frame exchange through the adapter. The transport and server closing evidence comes from Go. A missing upstream client leaves the WebSocket work incomplete even when local observations are available. The installed client uses a legacy Python runtime, so the Docker image is larger than a Go-only build.


## CLI contract

The schemas check shapes, version and mode pairings in reports, and whether an empty selection can carry findings. Check target references, scope indices, evidence attribution and recomputed counts in the consuming code.

The CLI accepts a target, an optional set of suite names and an output path and `--format json|csv|markdown|text`. For example, the following selects the configured HTTP/1.1 and SSE scopes.

    rfc-tests verify --target /input/target.json --only http1,sse --report /output/report.json

1. Validate [target.schema.json](contracts/target.schema.json). Check unique endpoint IDs, resolvable local references and consistency between category, protocol and opening mode. Only the supplied container is eligible. Reject duplicate scopes, foreign destinations and unknown category names as configuration errors before network access. The destination is a host and port on the supplied container. Authority, trust reference and TLS server name are independent client inputs. A path is a public origin-relative path. Never resolve a redirect automatically.
2. With no filter, use all nonempty suite arrays. With a filter, intersect it with those arrays. An omitted or empty array contributes zero work. An explicitly empty filter selects nothing. A dangling reference inside an actual entry is invalid configuration. An unused endpoint schedules no work. Preserve one scope per category, endpoint, path and mode or sample.
3. Build the candidate set from the [Go plan](internal/verify/plan.go). Filter by carrier, actor, feature and condition before planning cases. Resolve aliases and imported rules once. Plan only the named checks for an incremental run. Report the plan revision and gaps. Never label that report full coverage.
4. Finish all basic sanity checks before assigning verdicts. Share connection evidence only where endpoint and negotiated protocol are identical. A shared connection failure blocks all dependent scopes. A missing echo route or missing Autobahn affects only its WebSocket scope. Finite and prefix SSE scopes require a 200 text/event-stream opening. A capacity sample only needs an HTTP response. Stream bytes are assessed after readiness.
5. Produce [report.schema.json](contracts/report.schema.json) with scope indices referring to the ordered scopes array. Validate source ID, category, actual carrier, target revision, scenario and client evidence before admitting any finding. Preserve upstream case ID and revision. Only a ready scope can contribute findings. Keep unimplemented, blocked, unobservable, pending and inapplicable states separate. A missing branch cannot be counted as a pass. Aggregate RFC and WHATWG HTML violations independently. An observation can have several sources. Count each contradicted rule once per distinct scope, retaining every scenario.
6. CLI outcomes are 0 for an empty selection or complete requested work without failures, 1 for a conformance failure, 2 for incomplete work without a failure and 3 for invalid configuration or an unusable report. A failure takes precedence over incomplete work in a usable report. Keep both facts in JSON. Strict mode may affect the exit code while preserving warning severity.

Report fixtures in local documentation are synthetic.

## First checks and controls

**HTTP.** Establish the ten identity bytes in [the h1 example](testdata/http1-only.json) with GET. Use a fresh GET and HEAD with identical authority, selection fields and unchanged public resource. Keep redirects off. For h1, use a dedicated connection requesting closure. Establish the header boundary independently of Content-Length. For h2 and h3 require evidence for the selected stream.

| Rule | Accepted | Counterexample or limit |
|---|---|---|
| [R9110-9.3.2-01.01](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.2) | No response content | An attributable response content octet contradicts this duty. Missing boundary evidence blocks it. |
| [R9110-8.6-03.02](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6) | If sent, Content-Length equals 10 for this GET | A value of 9 fails independently. Omission does not activate the comparison. A changed representation prevents attribution. |

**WebSocket.** On the classic echo fixture, use Autobahn 6.2.3, 6.3.1 and 6.3.2. Verify intact split text and the connection outcome for invalid single-frame and fragmented text. Apply R6455-5.6-01.01, R6455-8.1-01.01 and R6455-7.1.7-01.01 separately. No forced close code, operator trace or performance cases.

**SSE.** Use [the stream procedure](https://html.spec.whatwg.org/multipage/server-sent-events.html). Judge the received representation independently of HTTP framing boundaries. A client-side stop cannot establish a malformed ending. An application’s event content and replay policy never become server RFC requirements.
