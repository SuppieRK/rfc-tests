# Validator and origin container contract

**Inventory contract · 22 December 2026** · [Endpoint selection](ENDPOINTS.md)

**One validator, one black-box origin container.** The provider supplies the configured target and public fixtures. The target may contain distinct artifacts for different protocols. Use only client-observed exchanges and public resource behavior as evidence. Never inspect the target, require logs, instrument the application or infer which artifact produced an outcome. Use applicable RFCs for HTTP and WebSocket. Use the HTML Standard for SSE sender checks and keep its results separate.

The two containers communicate over their shared network. Keep the network address, HTTP authority, TLS server name and trust configuration distinct. A container service name alone might not identify the virtual host or certificate under test. [Compose networking](https://docs.docker.com/compose/how-tos/networking/) is one possible way to supply that network. The packaged CLI runs the selected parts of [origin-wire-9](internal/verify/plan.go). Select JSON, CSV, Markdown or text with `RFC_TESTS_FORMAT` or the overriding `--format` flag. See the [working example](README.md).

## What the caller supplies

- **Target identity.** Supply an opaque target revision and fixture contract revision. Identify each endpoint within that one container. The validator needs no Docker access.
- **Endpoint list and suites.** The [target contract](contracts/target.schema.json) describes one container. Each binding has an ID, version, destination, transport, authority and TLS identity where needed. Independently select http1, http2, http3, websocket and sse. Each suite references only its own bindings and public routes. An omitted or empty suite causes no work. A binding used as transport does not activate the matching HTTP suite.
- **Expected fixture state.** Provide independent baseline bytes, media type and public resource revision per endpoint. State shared between endpoints must be explicitly part of a selected scenario. Otherwise isolate fixtures.
- **Validator inputs.** Identify the inventory snapshot and the selected case mappings. For each third-party case, record the upstream release or revision, case ID, supported profile, expected evidence, permitted outcomes and current RFC sections. Track any missing prerequisites.

## Phase 1 · Basic sanity checks

Determine the [selected endpoints](ENDPOINTS.md) before scheduling any work. No selected entries means an empty assessment with zero verdicts and no failure. For each selected scope, check only the prerequisites the applicable cases need. Readiness is ready or blocked and contributes zero specification outcomes. Never require the behavior being evaluated to be correct.

| Check | Evidence needed to proceed | Keep for phase 2 |
|---|---|---|
| Contract and identity | Supported contract version, intended configuration, known fixture revision and unambiguous authority | HTTP routing and field semantics |
| Selected binding | Ordinary exchange on that exact binding, matching the expected protocol and TLS identity where used. No fallback or implicit discovery. | Version-specific message, stream and transport requirements |
| `uriPath` | One public absolute self link | Direct scheme, authority, path, query and empty authority |
| `alternateAuthority` | Two distinct public links on the same origin | Authority selection in absolute form |
| `messagePath` | Ordinary embedded X-Example value returned | Embedded field unfolding |
| `busyPath` | Deterministic simulated 503 | Reuse after temporary unavailability, without generating load |
| `fieldPath` where requested | GET returns just the first X-Example value | Field syntax and normalization |
| `echoPath` where requested | A bounded ordinary request to the configured method returns the known bytes | Framing and method rules |
| `/static/file` | Require the known GET bytes for comparisons. On HTTP/2 and HTTP/3 preserve observable frame evidence even if the file is unavailable. | HEAD, status-specific fields and message boundaries |
| `/conditional` | Unconditional GET yields the expected stable content and the fixture’s declared validator if needed | Preconditions, comparison mode and responses such as 304 |
| `/range` | Ordinary full representation matches the independent fixture | Range selection, partial response and unsatisfied-range behavior |
| `/compressed` | Known unencoded source representation is available | Negotiation, coding correctness and metadata |
| `/websocket` if selected | Receive 101 for Upgrade or 2xx for extended CONNECT on the declared route. Leave the acceptance key, framing and echo to verification. | Handshake details, framing, control messages and negotiated extensions |
| `/events` if SSE selected | Require a 200 text/event-stream response for finite and prefix samples. A capacity sample needs a reachable route. No prior event is required. | [Opening observations and stream format](https://html.spec.whatwg.org/multipage/server-sent-events.html) |
| Client and fixture readiness | Selected reporters, public baseline or fresh resource and required client observations are available | Actual RFC outcomes |

**Readiness gate.** Complete all selected sanity checks before phase 2. A blocked binding produces zero verdicts. A missing fixture or client dependency blocks only the cases that need it. Preserve all reasons and continue on independent ready scopes. If all selected work is blocked, stop with zero evaluations. An absent protocol can never block another endpoint.

If a setup exchange exposes a possible protocol problem, keep its evidence for diagnosis. A failed gate supplies no automatic RFC verdict. For example, a missing baseline file blocks dependent checks. A correct baseline followed by the wrong conditional status belongs in phase 2. Do not require the anticipated conditional status to pass readiness. Recheck the fixture revision after a reset or target replacement and invalidate dependent evidence if the target changes.

## Phase 2 · Specification conformance

Select individual rules using the requested scope, role, observed protocol, applicable updates and exceptions. Each verdict requires an applicable specification clause and client evidence. A fixture promise, a capability declaration, an external tool expectation or a difference from another implementation cannot create a requirement. A referenced format matters only where the selected specification incorporates it. General server quality, application correctness and standalone component certification are outside this assessment.

| Candidate source | Evidence it could supply | Admission condition |
|---|---|---|
| Project-owned checks | HTTP semantics, framing, known resources and uncovered behavior across versions | Supply a source-linked expectation for each independent outcome. Use the same evidence policy as for imported cases. |
| Required [Autobahn Testsuite](https://github.com/crossbario/autobahn-testsuite#readme) | WebSocket server behavior including framing, fragmentation and UTF-8 | Require Autobahn in client mode for the WebSocket profile. Unavailability blocks the dependent WebSocket checks. Use only applicable protocol cases against the echo server. Exclude performance and load cases. Verify handshake mode and retain per-case reports. |
| [h2spec](https://github.com/summerwind/h2spec#readme) | HTTP/2 and HPACK case results, including JUnit output | Audit each RFC 7540 expectation against [RFC 9113 Appendix B](https://www.rfc-editor.org/rfc/rfc9113.html#appendix-B) and current errata. Check endpoint assumptions. |
| [h3spec](https://github.com/kazu-yamamoto/h3spec#readme) | Selected QUIC and HTTP/3 error outcomes | Verify version, observability and per-case attribution. Its stated scope cannot establish whole-protocol coverage. |
| [Http11Probe](https://www.http-probe.com/) | HTTP/1.1 case ideas | Use only reviewed per-case expectations against the local fixture. See the [conditional example](CONFORMANCE-RESEARCH.md#where-a-second-client-earns-its-place). |

The case map ties assertions to pinned sources and identifies missing tests. The scenario index includes malformed messages, valid boundaries, negotiated extensions and closure. An invalid peer message does not by itself establish a server violation. Assess the specified recipient behavior and the scope of any error.

Before including external code in the image, check its distribution terms, runtime dependencies and ability to run locally against the supplied target. A suite with only an aggregate exit status cannot certify individual rules. Unmapped results remain supplemental evidence. A crash, missing output or unrecognized case format blocks the affected checks. Never convert a tool failure into a server violation.

When the normative texts conflict, use the common minimum. Include the ambiguity flag, decision ID, both section URLs and the observed branch alongside the outcome. Missing decisive client observations block the affected case. Inherently private duties remain unobservable.

Correlate evidence by target revision, category, endpoint ID, path, negotiated protocol, mode or sample, standard, rule and scenario. Preserve duplicate sources without double counting. Conflicting observations for the same facts require review. Accept each permitted alternative.

## Structured result

Use the [report schema](contracts/report.schema.json).

| Record | Minimum information |
|---|---|
| Run | Report and inventory revisions, one target identity, validator, public contract revision, endpoint entries, effective selection and completeness |
| Preflight | Endpoint ID, requested and observed version, check ID, expected and observed baseline, client evidence, prerequisite and gate state |
| Finding | Category, endpoint ID, mode, observed version, standard, rule ID, clause, level, condition, requirement, triggering scenario, expected and actual outcome, evidence, producer and original case, verdict and reason. Findings and rule gaps carry the relevant section URL in every output format. |
| Coverage | Applicable, evaluated, unimplemented, unobservable, blocked, inapplicable and unresolved cases within each selected scope. Preserve variants and distinguish RFC from HTML counts. |

The [rule reference](RULES.md) includes named gaps for the experimental HTTP/2 and HTTP/3 suites and the WebSocket profile. The HTTP/1.1 plan lists six unimplemented framing requirements and two unimplemented scenarios for partially covered rules as coverage gaps for each selected echo scope. With no echo route, the first file scope on that HTTP/1.1 endpoint lists these gaps. Coverage gaps marked `unimplemented` leave `inventoryComplete` false and do not change the execution status of the implemented plan. A blocked scope still makes the run incomplete. A selected implemented rule with neither a finding nor another gap receives one `not-exercised` gap in that scope. That state leaves the exit code unchanged.

Apply the [reporting policy](CONFORMANCE-RESEARCH.md#agreed-reporting-policy). The [exit policy](USAGE.md#selection-and-outcomes) defaults to informational reporting. Preserve warning severity under all policies. A selected scope blocked before verification is incomplete. An absent protocol is outside the selection. A completed check fails only under the applicable specification and verdict policy. See [suite selection](ENDPOINTS.md).
