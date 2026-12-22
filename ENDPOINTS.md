# Selecting five optional suites on one origin container

[Implementation proposal](IMPLEMENTATION-PLAN.md) · [Target example](testdata/target.json)

[Container contract](CONTAINER-CONTRACT.md)

**HTTP/1.1, HTTP/2, HTTP/3, WebSocket and SSE are independently optional.** A binding describes how to connect. Only an entry under suites schedules a category. Absent and empty categories produce no probes, prerequisite checks, tool startup, skipped cases, warnings, failures or coverage counts. A filter may narrow the selection. It cannot create a missing suite. An empty selection has no verdict.

One container can package multiple artifacts, processes or listeners. Each binding has its own ID, version, destination and public fixtures. The report identifies the target once and qualifies observations by category and binding. There is no Docker inspection. A versioned declaration guides selection and never proves conformance.

## Independent categories

| Suite key | Selected work | Prerequisite |
|---|---|---|
| http1 | HTTP/1.1 and applicable shared semantics | Declared h1 binding and selected HTTP fixtures |
| http2 | HTTP/2 and applicable shared semantics | Declared h2 binding with TLS ALPN or prior knowledge |
| http3 | HTTP/3 and applicable shared semantics | Declared h3 binding over QUIC |
| websocket | WebSocket opening, selected text messages and closure | Route, compatible opening mode and Autobahn client |
| sse | Event stream opening observations and sender format | 200 text/event-stream opening on the chosen binding, except for capacity samples |

An SSE-only run can use QUIC directly. It runs no HTTP/3 conformance suite. A WebSocket-only run can use HTTP/1.1 Upgrade without testing a static file or running ordinary HTTP checks. A binding can serve both routes independently. A missing route blocks only its dependent scope. A declared connection that fails negotiation blocks its dependent scopes. Never switch protocols to obtain a result.

See [all 32 combinations](contracts/contract_test.go). The tests cover all subsets of the [target configuration](testdata/target.json), including an explicitly empty filter. The three HTTP suites below are the HTTP projection of those combinations.

## Example bindings

| ID | Version | Dial inside the network | Authority | Opening evidence |
|---|---|---|---|---|
| clear | HTTP/1.1 | origin port 8080 TCP | app.example.test:8080 | HTTP/1.1 response on a direct connection |
| secure | HTTP/2 | origin port 8443 TCP | app.example.test:8443 | TLS with ALPN h2 and an HTTP/2 exchange |
| quic | HTTP/3 | origin port 8443 UDP | app.example.test:8443 | QUIC with ALPN h3 and an HTTP/3 exchange |

These are separate entries even when host, port or underlying listener coincide. A TLS listener may serve both h1 and h2. Select each explicitly and isolate client connections, negotiation, redirects, caches and discovery. HTTP/1.1 can use TLS. Cleartext h2 uses declared prior knowledge. HTTP/3 needs no bootstrap request over TCP. See [RFC 9112 §2.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-2.3), [RFC 9113 §3](https://www.rfc-editor.org/rfc/rfc9113.html#section-3) and [RFC 9114 §3](https://www.rfc-editor.org/rfc/rfc9114.html#section-3).

Do not scan ports, inspect a container, or follow a redirect, Alt-Svc advertisement or DNS hint into another binding. A returned advertisement has its own field rules. Exercise cross-endpoint transitions only when the scenario explicitly names both selected bindings. An absent destination adds no work. A tool that requires an extra version cannot silently introduce that version.

## HTTP suite selection

| Selected HTTP suites | Eligible HTTP checks before fixture filters |
|---|---|
| None | No HTTP suite. WebSocket and SSE remain independently selectable. |
| h1 | HTTP/1.1 only |
| h2 | HTTP/2 only |
| h3 | HTTP/3 only |
| h1, h2 | HTTP/1.1 and HTTP/2 |
| h1, h3 | HTTP/1.1 and HTTP/3 |
| h2, h3 | HTTP/2 and HTTP/3 |
| h1, h2, h3 | All three independently |

1. Resolve the effective suites, then only their referenced bindings. Repeated entries for one version can use distinct bindings. Reject ambiguous endpoint IDs, dangling references and incompatible opening modes before any network access. An unreferenced endpoint adds no work.
2. Filter the category matrix first and apply carrier and condition filters second. A shared exchange supplies evidence only for independently selected checks. An HTTP/3-only example runs shared HEAD semantics and checks QUIC v1 and ALPN selection. No other category is implied.
3. Complete basic sanity checks for all selected bindings before any conformance verdict. Verify each binding with an ordinary client exchange. Record actual protocol and TLS identity where relevant. A connection failure or unexpected fallback blocks the declared binding. Do not reassign the observation to another version. Isolate blocked bindings and prerequisites. Independent ready bindings can proceed. A missing shared prerequisite blocks all and only the dependent work.
4. Evaluate independent ready scopes. Key results by target revision, category, endpoint ID, path, mode or sample, observed protocol, standard, canonical rule and scenario. Correlate duplicate evidence. Count a contradicted duty once per scope while retaining the individual scenarios.
5. Empty selection is neutral. All selected bindings blocked means zero evaluations. A mix of ready and blocked scopes yields an incomplete report with available results preserved. Separate the RFC and WHATWG HTML totals. Only an applicable violated requirement produces a failure.

## WebSocket and dependencies

Select WebSocket separately on each endpoint. Use classic Upgrade only on h1, [extended CONNECT](https://www.rfc-editor.org/rfc/rfc8441.html#section-4) on h2 and [its HTTP/3 mapping](https://www.rfc-editor.org/rfc/rfc9220.html#section-3) on h3. An h3-only deployment inherits the applicable setting and pseudo-field semantics without starting an h2 connection. Evaluate opening, framing, extensions and termination on the selected transport. An unavailable classic opening never justifies adding an h1 endpoint.

Autobahn Testsuite is required for the selected WebSocket checks. Verify that its client or a reviewed integration can actually exercise the selected mode and preserve the original assertions. No support for extended CONNECT is presumed. If required observations cannot be obtained, identify the affected WebSocket work as blocked. Preserve ordinary HTTP results. Never substitute a classic WebSocket pass or an unrelated tool’s exit status.

## Server-Sent Events

Independently declare an events route with a finite, prefix or capacity sample. No WebSocket upgrade, browser automation, Autobahn or extra HTTP suite is involved. Keep the [eight SSE records](https://html.spec.whatwg.org/multipage/server-sent-events.html) separate from the RFC inventory. Stream findings use WHATWG HTML. Transport requirements receive RFC verdicts only within their selected suites.
