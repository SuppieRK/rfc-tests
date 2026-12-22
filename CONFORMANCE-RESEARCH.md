# Origin-server conformance across HTTP versions

[First implementation proposal](IMPLEMENTATION-PLAN.md) · [Target contract](contracts/target.schema.json) · [Report contract](contracts/report.schema.json)

Agreed scope and research · 22 December 2026

## Agreed scope

**Only conformance with applicable specifications is assessed.** HTTP and WebSocket findings use RFCs. Server-Sent Events uses WHATWG HTML and has a separate count. The provider supplies one working origin container. General server quality, intermediaries, independent component certification and benchmarking are outside scope.

- **Purpose.** Specification conformance only. Benchmarking, throughput, latency comparisons and performance rankings are outside scope. A protocol’s own timing rules remain applicable when specified.
- **Test application.** Use a versioned contract with common paths, inputs and expected resource behavior. The agreed route examples are `/echo`, `/static/file`, `/conditional`, `/range`, `/compressed` and `/websocket`. The requirement inventory determines the detailed scenarios.
- **Black box.** Evaluate only public exchanges on the supplied container. Implementation ownership and artifact boundaries are immaterial. Declarations guide setup. Logs, source, instrumentation, server-side traces and operator statements cannot establish a verdict.
- **Selection.** [HTTP/1.1, HTTP/2, HTTP/3, WebSocket and SSE](ENDPOINTS.md) are independent optional categories. A declared binding supplies transport. Only the selected suites schedule conformance checks.
- **Reference applications.** Maintain Shoostr and at least two independent implementations. Agreement between them cannot override a specification.
- **Decision order.** Review the requirements inventory, individual procedures, worked examples and suite coverage before choosing an implementation.
- **Protocol coverage.** Keep 5,116 RFC records and [eight SSE records](https://html.spec.whatwg.org/multipage/server-sent-events.html) in distinct source namespaces. Use the combined selector.
- **Requirement catalog.** Aim to inventory every applicable normative requirement, including those that cannot be automated. Preserve both the RFC section and the conditions under which it applies. Report coverage independently from the pass rate.
- **External suites.** Evaluate individual checks against the relevant specification and reuse them when justified. The project owns its catalog and verdict criteria. Autobahn Testsuite is required for WebSocket conformance, including malformed inputs. Exclude its performance cases. Other integrations remain subject to case-level review.
- **Verdicts.** The agreed [reporting policy](#agreed-reporting-policy) distinguishes violations, warnings, optional behavior and blocked checks.

The [Go CLI](README.md) ships as a standalone command and Docker image. The live adapter checks selected HTTP/1.1 cases with Go and offers JSON, CSV, Markdown and text output. See the [implementation plan](IMPLEMENTATION-PLAN.md) for additional transports and Autobahn.

## Why a test application contract matters

A URL alone cannot establish what an application is supposed to serve. Docker can start a process, but only server-specific configuration can register a route, supply a file, enable a protocol or install an echo handler. Share the behavior of those resources across implementations. Leave each framework in control of how it supplies them.

[QUIC Interop Runner](https://github.com/quic-interop/quic-interop-runner#building-an-endpoint) provides a precedent. Separate implementation images receive a common set of inputs. For this project a smaller contract could be sufficient.

| Responsibility | Proposed owner | What it provides |
| --- | --- | --- |
| Test expectations | Versioned verifier | Checks, section references, permitted outcomes and diagnostics shared across execution modes |
| Server configuration | Each server’s test application | Framework-specific routes, representations, protocol listeners and declared capabilities |
| Launch and cleanup | Existing test harness or environment | Lifecycle, hostnames, test trust material, readiness and report collection |
| Reference example | Project-maintained target | A working implementation of the fixture contract. Expected results still come from the RFCs. |

### Example resource behavior for later review

1. **A stable file** serves the ASCII bytes `0123456789` with a fixed ETag and identity encoding. Support for single-range requests is an explicit capability. The expected bytes come from the fixture, independent of the server’s first response.
2. **An echo endpoint** accepts a bounded body and echoes its bytes. It supports ordinary upload checks when the application declares the corresponding method. It can also satisfy [h2spec’s documented endpoint assumption](https://github.com/summerwind/h2spec#your-server) if configured for its path and response.
3. **A WebSocket echo endpoint** returns text and binary messages. List its supported handshakes separately from the available HTTP versions.
4. **An SSE route** supplies a finite or open fixture only if selected. No browser, heartbeat or replay contract is required.
5. **A target description** lists the bindings and independent suite entries. See the [five-category example](testdata/target.json).

Complete basic prerequisites for the selected bindings before verification. A missing fixture or failed negotiation blocks only dependent work. Never require correct conditional or range behavior to begin the RFC checks that assess it.

## What should count as conformance?

A useful report answers four questions for the tested configuration.

1. Which RFC profiles were requested and which protocol versions and features were actually used?
2. Which RFC requirements apply, with what strength and exceptions?
3. Which were actually checked, with what evidence?
4. Which applicable provisions were violated, remain untested or require judgment?

An undeclared version is outside the assessment. A binding serving only SSE or WebSocket never activates an HTTP suite. A declared HTTP/3 binding that negotiates another protocol is blocked. An HTTP/2 observation cannot establish HTTP/3 coverage. Keep each binding’s results independent even when two versions share a port.

### Ways to collect evidence

| Approach | What it establishes | What it misses or requires |
| --- | --- | --- |
| Observe ordinary exchanges from existing application tests | Fast feedback on status and field obligations the application actually exercises | No control over unvisited conditions. Parsed responses can hide framing. |
| Exercise an existing server at supplied URLs | Low setup for ordinary requests and checks conditional on the observed response | Resource state, allowed methods and feature expectations can be unknown. A route returning 404 may leave the intended check blocked. |
| Exercise a documented set of resources on the supplied endpoint | Repeatable comparisons of known bytes, ETags, response variants and WebSocket messages | Attribute outcomes only to the public endpoint. A fixture cannot establish which artifact provides a capability. |
| Use independent protocol suites | Protocol-specific observations with less new client code | Different specification baselines, fixtures and verdict policies. Import only the evidence each case actually supplies. |
| Reconstruct public protocol events on the client | Stream boundaries, frame ordering and visible errors | Require distinguishing client evidence. Leave hidden recovery state unobservable. |

**Recommendation for discussion.** Combine existing-server checks and a documented fixture for deterministic cases. Add specialized observations only where a named requirement needs them. Use independent control cases to demonstrate both that a check detects a genuine mismatch and that it accepts a permitted alternative. Neither a reference server nor a majority of servers determines what the standard requires.

## Delivery and tooling options

These choices are independent of the RFC inventory and verdict policy. A standalone command can run locally or in an image, a test framework can invoke it, and a library can also expose the same checks directly.

| Option | Useful when | Constraint |
| --- | --- | --- |
| Standalone command with a structured report and CI exit status | The server language and build are unknown | Needs a way to receive the endpoint and fixture expectations |
| In-process test library | The host test already owns lifecycle and fixture state | Consumers share a language or require bindings |
| Containerized verifier and target | Different projects need identical tools, network names and repeatable fixtures | Requires container support and target packaging. [Compose](https://docs.docker.com/reference/cli/docker/compose/up/) can propagate the verifier’s exit code. |
| Existing suite orchestration | The suite already supplies the precise observation needed | Requires per-case mapping, pinned versions and separate handling of unavailable checks |

### Candidate implementations

| Candidate | Evidence from primary sources | Main trade-off to verify |
| --- | --- | --- |
| Python | [pytest](https://docs.pytest.org/en/stable/how-to/output.html#creating-junitxml-format-files) has JUnit XML results. [h11](https://h11.readthedocs.io/en/latest/), [h2](https://python-hyper.org/projects/h2/en/stable/), [aioquic](https://aioquic.readthedocs.io/en/latest/) and [wsproto](https://python-hyper.org/projects/wsproto/en/stable/) cover the relevant protocol families. | Good candidate for quickly expressing cases. Separate stacks need consistent time limits, event capture and reporting. |
| Go | [net/http](https://pkg.go.dev/net/http#Protocols) provides version controls, [quic-go](https://quic-go.net/docs/http3/client/) supplies an HTTP/3 transport and [coder/websocket](https://pkg.go.dev/github.com/coder/websocket) supports WebSocket. | Good candidate for a standalone executable. [Go’s response handling](https://go.dev/src/net/http/transfer.go#L702) also special-cases HEAD. Ordinary clients lose some evidence. |

| Rust | [reqwest](https://docs.rs/reqwest/latest/reqwest/#unstable-features), [h3](https://docs.rs/h3/latest/h3/) and [Tokio Tungstenite](https://docs.rs/tokio-tungstenite/latest/tokio_tungstenite/) offer HTTP and WebSocket options. | The reviewed reqwest documentation marks its HTTP/3 feature unstable. A lower-level approach needs separate evaluation. |
| Declarative HTTP tests | [Hurl](https://hurl.dev/docs/manual.html) supports HTTP version options and JUnit output. | Its HTTP/3 option permits fallback. Check the actual version. Separate evidence is needed for WebSocket and wire behavior. |

**Case review.** The per-RFC inventory lists mapped assertions and gaps. No comparative execution has taken place.

## Go and Docker feasibility notes

Use the standard library for the CLI, contract and ordinary HTTP exchanges. Keep the public target description independent of the client. The [Go test file](contracts/contract_test.go) checks the selected fixtures offline.

| Need | Evidence and implementation consequence |
|---|---|
| Independent h1 and h2 | [Go Protocols](https://pkg.go.dev/net/http#Protocols) exposes separate controls for HTTP/1, TLS HTTP/2 and prior-knowledge HTTP/2. Restrict each transport to its intended protocol. For TLS, confirm [the ALPN result](https://pkg.go.dev/crypto/tls#ConnectionState) before transmitting any request. |
| Direct h3 | Use a separate [quic-go HTTP/3 client](https://quic-go.net/docs/http3/client/) with its own destination, authority and trust configuration. No automatic alternate endpoint selection. |
| SSE | [Disable automatic compression](https://pkg.go.dev/net/http#Transport) and [automatic redirects](https://pkg.go.dev/net/http#ErrUseLastResponse). Preserve bytes and detect truncated scalars with [unicode/utf8](https://pkg.go.dev/unicode/utf8). |
| WebSocket | Require Autobahn client reports. Keep any unverified opening mode blocked. A matching RFC section cannot establish client support. |

**Compose setup.** On a [shared Compose network](https://docs.docker.com/compose/how-tos/networking/), use the service name and container port, for example `https://server:8443`, with a matching certificate trusted by the runner. No host publication is needed between services. For a host runner, [publish TCP and UDP separately](https://docs.docker.com/engine/network/port-publishing/) and ensure any [advertised UDP port](https://www.rfc-editor.org/rfc/rfc9114.html#section-3.1) is reachable from that runner. Gate startup with a [healthcheck and service_healthy](https://docs.docker.com/compose/how-tos/startup-order/). Confirm each requested protocol from the runner with a bounded readiness check. A healthy TCP endpoint leaves QUIC reachability unknown.

### Where a second client earns its place

- **HTTP/1.1 wire evidence.** [Go’s response handling](https://go.dev/src/net/http/transfer.go) treats a HEAD response as having no body. A client reading the high-level response alone cannot establish that no body bytes were transmitted. Use an isolated [connection](https://pkg.go.dev/net#Conn) and inspect the message boundary.
- **External suite reports.** [Autobahn](https://github.com/crossbario/autobahn-testsuite) covers WebSocket. [h2spec](https://github.com/summerwind/h2spec) targets RFC 7540 and HPACK, so review individual cases against [RFC 9113 Appendix B](https://www.rfc-editor.org/rfc/rfc9113.html#appendix-B). [h3spec](https://github.com/kazu-yamamoto/h3spec) describes a QUIC and HTTP/3 error-case scope. None of those claims establishes an origin’s ETag or range semantics. Treat [Http11Probe](https://www.http-probe.com/) as a source of examples. Independently validate the verdicts.

For instance, [Http11Probe’s published ETAG-304 description](https://www.http-probe.com/docs/caching/etag-304.html) calls for strong comparison. [RFC 9110 §13.1.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.2) requires weak comparison. Replay a different strength with the same opaque tag on the stable fixture. Repeating an identical strong tag alone would pass under both interpretations. The separate [CAP-ETAG-WEAK case](https://github.com/http-arena/Http11Probe/blob/d91311da62c48bf8985818545abc29069a882eb4/src/Http11Probe/TestCases/Suites/CapabilitiesSuite.cs#L560-L617) does exercise a weak tag. Its warning policy still requires review against mandatory behavior.

## Reconciled RFC inventory

The three supplied lists describe a useful catalog. [RFC 9110 §2](https://www.rfc-editor.org/rfc/rfc9110.html#section-2) assigns obligations by role. The [HTTP Working Group index](https://httpwg.org/specs/) separates shared semantics from version-specific messaging and points to extension registries. The origin’s functions, protocol versions and features determine which individual requirements apply. The following is a scope inventory, with no assertion of implemented coverage.

### Core, versions and WebSocket

| Area | References | Applicability and evidence |
| --- | --- | --- |
| HTTP semantics | RFCs [9110](https://www.rfc-editor.org/rfc/rfc9110.html), [3986](https://www.rfc-editor.org/rfc/rfc3986.html), [6454](https://www.rfc-editor.org/rfc/rfc6454.html) | Apply the origin-server rules across each declared version. Include applicable URI and origin rules. General-purpose servers support GET and HEAD under [§9.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.1). A given route may restrict methods. |
| Caching | RFC [9111](https://www.rfc-editor.org/rfc/rfc9111.html) | Check applicable fields emitted by an origin. Cache storage, reuse and invalidation as a cache are outside scope. Conditional GET is also an origin responsibility under RFC 9110. |
| HTTP/1.1 | RFCs [9112](https://www.rfc-editor.org/rfc/rfc9112.html), [9931](https://www.rfc-editor.org/rfc/rfc9931.html) | Message syntax, coding and connection behavior. Review RFC 9931’s updates to 9112 and 9298 for the relevant transition and participant. |
| HTTP/2 | RFCs [9113](https://www.rfc-editor.org/rfc/rfc9113.html), [7541](https://www.rfc-editor.org/rfc/rfc7541.html), [7301](https://www.rfc-editor.org/rfc/rfc7301.html) | HTTP/2, HPACK and TLS ALPN when used. Separate negotiated HTTP/2 from cleartext prior knowledge. [§3.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-3.1) deprecates the h2c upgrade token. |
| HTTP/3 | RFCs [9114](https://www.rfc-editor.org/rfc/rfc9114.html), [9204](https://www.rfc-editor.org/rfc/rfc9204.html), [8999](https://www.rfc-editor.org/rfc/rfc8999.html), [9000](https://www.rfc-editor.org/rfc/rfc9000.html), [9001](https://www.rfc-editor.org/rfc/rfc9001.html), [9002](https://www.rfc-editor.org/rfc/rfc9002.html) | Distinguish HTTP/3, QPACK and underlying QUIC behavior. Application responses cannot establish loss recovery or congestion control. Test advertisement via [7838](https://www.rfc-editor.org/rfc/rfc7838.html) only when offered. |
| WebSocket | RFCs [6455](https://www.rfc-editor.org/rfc/rfc6455.html), [7692](https://www.rfc-editor.org/rfc/rfc7692.html), [8441](https://www.rfc-editor.org/rfc/rfc8441.html), [9220](https://www.rfc-editor.org/rfc/rfc9220.html) | Base WebSocket, negotiated compression, HTTP/2 extended CONNECT and HTTP/3 extended CONNECT are separate capabilities. HTTP/3 plus HTTP/1.1 WebSocket support implies no RFC 9220 claim. |
| TLS endpoint | RFCs [9846](https://www.rfc-editor.org/rfc/rfc9846.html), [6066](https://www.rfc-editor.org/rfc/rfc6066.html), [7301](https://www.rfc-editor.org/rfc/rfc7301.html), [5280](https://www.rfc-editor.org/rfc/rfc5280.html), [8996](https://www.rfc-editor.org/rfc/rfc8996.html), [9325](https://www.rfc-editor.org/rfc/rfc9325.html), [10015](https://www.rfc-editor.org/rfc/rfc10015.html) | Applies to the endpoint terminating TLS. Account for TLS version and extension support. Separate certificate and deployment policy from HTTP behavior. |

### Feature inventory

These are candidates for review when a feature is selected. References here do not imply that each document defines an independent server test.

| Group | Candidate references |
| --- | --- |
| Grammar and structured fields | [5234](https://www.rfc-editor.org/rfc/rfc5234.html) and [7405](https://www.rfc-editor.org/rfc/rfc7405.html) as grammar references. [9651](https://www.rfc-editor.org/rfc/rfc9651.html) for fields defined with structured syntax. [HTTPWG vectors](https://github.com/httpwg/structured-field-tests) can inform parser checks. |
| Representations | [2045](https://www.rfc-editor.org/rfc/rfc2045.html), [2046](https://www.rfc-editor.org/rfc/rfc2046.html), [7578](https://www.rfc-editor.org/rfc/rfc7578.html), [6266](https://www.rfc-editor.org/rfc/rfc6266.html), [8187](https://www.rfc-editor.org/rfc/rfc8187.html), [9457](https://www.rfc-editor.org/rfc/rfc9457.html) |
| Content coding | [1950](https://www.rfc-editor.org/rfc/rfc1950.html), [1951](https://www.rfc-editor.org/rfc/rfc1951.html), [1952](https://www.rfc-editor.org/rfc/rfc1952.html), [7932](https://www.rfc-editor.org/rfc/rfc7932.html), [8878](https://www.rfc-editor.org/rfc/rfc8878.html) as updated by [9659](https://www.rfc-editor.org/rfc/rfc9659.html), [9842](https://www.rfc-editor.org/rfc/rfc9842.html) |
| Cookies, authentication and message metadata | [6265](https://www.rfc-editor.org/rfc/rfc6265.html), [7617](https://www.rfc-editor.org/rfc/rfc7617.html), [7616](https://www.rfc-editor.org/rfc/rfc7616.html), [6750](https://www.rfc-editor.org/rfc/rfc6750.html), [9729](https://www.rfc-editor.org/rfc/rfc9729.html), [9530](https://www.rfc-editor.org/rfc/rfc9530.html), [9421](https://www.rfc-editor.org/rfc/rfc9421.html) |
| Methods and statuses | [5789](https://www.rfc-editor.org/rfc/rfc5789.html), [10008](https://www.rfc-editor.org/rfc/rfc10008.html), [6585](https://www.rfc-editor.org/rfc/rfc6585.html), [7725](https://www.rfc-editor.org/rfc/rfc7725.html), [8297](https://www.rfc-editor.org/rfc/rfc8297.html) |
| Other fields and discovery | [8288](https://www.rfc-editor.org/rfc/rfc8288.html), [7240](https://www.rfc-editor.org/rfc/rfc7240.html), [8942](https://www.rfc-editor.org/rfc/rfc8942.html), [8615](https://www.rfc-editor.org/rfc/rfc8615.html), [9218](https://www.rfc-editor.org/rfc/rfc9218.html), [8336](https://www.rfc-editor.org/rfc/rfc8336.html), [9412](https://www.rfc-editor.org/rfc/rfc9412.html) |
| Cache extensions | [5861](https://www.rfc-editor.org/rfc/rfc5861.html), [8246](https://www.rfc-editor.org/rfc/rfc8246.html), [9211](https://www.rfc-editor.org/rfc/rfc9211.html), [9213](https://www.rfc-editor.org/rfc/rfc9213.html), [9875](https://www.rfc-editor.org/rfc/rfc9875.html) |
| Other HTTPS features | [6797](https://www.rfc-editor.org/rfc/rfc6797.html), [8470](https://www.rfc-editor.org/rfc/rfc8470.html), [9849](https://www.rfc-editor.org/rfc/rfc9849.html) |
| Intermediaries and tunneling | Exclude duties specific to proxies, gateways and other intermediaries. Retain any independently applicable origin obligations. |
| Specialized protocols and operations | [4918](https://www.rfc-editor.org/rfc/rfc4918.html) WebDAV, [3875](https://www.rfc-editor.org/rfc/rfc3875.html) CGI, [8555](https://www.rfc-editor.org/rfc/rfc8555.html) ACME. Each needs its own environment. |

### Conflicts resolved

- [RFC 9846](https://www.rfc-editor.org/info/rfc9846/) supersedes RFCs 8446 and 5246 and also specifies requirements for TLS 1.2 implementations. Retain 5246 as historical context for TLS 1.2 and review applicable updates such as [RFC 10015](https://www.rfc-editor.org/rfc/rfc10015.html).
- [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html) explicitly obsoletes RFC 7694. Use [§12.5.3](https://www.rfc-editor.org/rfc/rfc9110.html#section-12.5.3) for Accept-Encoding. Use [RFC 6266](https://www.rfc-editor.org/rfc/rfc6266.html) for HTTP Content-Disposition, with 2183 as historical MIME context.
- The [HTTPWG index](https://httpwg.org/specs/) lists RFC 6265. The [successor’s tracker](https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/) showed the RFC Editor queue at review time. Recheck publication status before fixing a release baseline. Keep draft-only checks separately identified.
- Keep RFCs 1945, 2068, 2616, 2617, 7230–7235, 7540 and 8740 for historical mappings. The [current HTTP specifications](https://httpwg.org/specs/) and [9113](https://www.rfc-editor.org/rfc/rfc9113.html) determine new checks.

## Agreed reporting policy

For contradictory or ambiguous provisions, apply the lowest common reasonable interpretation only to the disputed behavior. Mark the result, cite every conflicting section and record the actual alternative observed. Retain all unambiguous requirements. See the interpretation decisions.

Apply [BCP 14](https://www.rfc-editor.org/rfc/rfc2119.html) as clarified by [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174.html), after evaluating role, scope, exceptions and any updated text.

| Evidence | Default result |
| --- | --- |
| An applicable MUST or MUST NOT was violated | Fail and cite the requirement |
| A SHOULD or SHOULD NOT was missed | Warn, with an option to fail under stricter policy |
| A MAY behavior was observed or absent | Informational. Evaluate any mandatory rules triggered by its use. |
| Selected, observable case lacks a prerequisite or decisive evidence | Mark blocked and the dependent scope incomplete. No RFC violation is established. |
| Private duty with no public test | Retain as unobservable. No verdict. |
| Category absent or empty | Exclude before selection. No work or counts. |
| A requirement does not apply to the configured origin | Record as inapplicable with the reason |
| An applicable requirement was omitted from the run | Record the gap in coverage. Omission does not establish inapplicability. |

Keep implementation status, applicability, observability and run outcome separate. For every check record an identifier, RFC and section link, participant, obligation, applicability conditions, permitted alternatives, fixture, evidence source and observed version. Track [errata](https://www.rfc-editor.org/errata.php) and RFC updates alongside the suite version. Application promises have no independent verdict.

### Examples from the initial research

These examples illustrate the reporting policy. The inventory tracks the broader review. No checks have been implemented.

| Requirement | Force | Applies when | Evidence required |
| --- | --- | --- | --- |
| [9110 §8.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-8.6) HEAD length | MUST NOT misstate | HEAD includes Content-Length | Compare to corresponding GET content octets for the stable representation. Absence is allowed. |
| [9110 §9.3.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.2) HEAD content | MUST NOT send | Any HEAD response | Independent wire observation. A parsed empty body is insufficient. |
| [9110 §13.1.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-13.1.2) entity-tag comparison | MUST use weak comparison | Stable, otherwise successful conditional GET | Match a weak and strong form of the same tag and expect 304. Use a distinct tag as a control. |
| [9110 §15.4.5](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.4.5) ETag on 304 | MUST include | Corresponding 200 would include ETag | Compare headers of equivalent requests. |
| [9110 §14.2](https://www.rfc-editor.org/rfc/rfc9110.html#section-14.2) range handling | MAY ignore | Range on GET | A 200 can be permitted when the range is ignored. |
| [9110 §15.3.7.1](https://www.rfc-editor.org/rfc/rfc9110.html#section-15.3.7.1) single-part 206 | MUST describe and return the range | Server elects to return a single range | Verify Content-Range and compare the selected bytes against fixture data. |
| [9112 §7.1](https://www.rfc-editor.org/rfc/rfc9112.html#section-7.1) chunked decoding | MUST decode | HTTP/1.1 recipient | Confirm the actual transfer coding and compare the received application bytes via the echo fixture. |

**Evidence limits.** The Go tests exercise selection, SSE byte examples and HTTP/1.1 fixture responses. The packaged CLI ran against one separate demonstration origin in Docker. The upstream suite review remains source-based. No claim is made about any other server or protocol.
