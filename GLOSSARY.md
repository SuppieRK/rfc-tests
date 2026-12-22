# Web server conformance

**Category and binding**  
A category selects a suite. A binding identifies one way to reach the origin container. The five categories are HTTP/1.1, HTTP/2, HTTP/3, WebSocket and SSE. Only declared suite entries schedule work.

**Server-Sent Events (SSE)**  
The optional HTML event stream profile. Its findings are counted separately from RFC findings. [Source and scope](https://html.spec.whatwg.org/multipage/server-sent-events.html).

RFC conformance concerns only the requirements governing the selected protocol exchange and the evidence for each verdict.

## Language

**Origin server**  
The server responsible for producing the authoritative response for a target resource. The assessment covers the functions it performs in that role.

**Test application contract**  
The versioned definition of common paths, inputs, resource behavior and preconditions supplied by each implementation for comparable **checks**.

**Capability declaration**  
A machine-readable description of protocols and features supplied by the implementation provider. It guides setup and selection. The RFC determines the obligations.

**Reference application**  
A configured example of the **test application contract**. Only its client-visible behavior can supply evidence.

**Requirement catalog**  
The inventory of **requirements** relevant to **origin servers**, including those that lack an automated **check**.

**Requirement**  
A rule from an identified RFC section, with a specific participant, condition and normative strength.

**Check**  
An observation or scenario that provides evidence about one or more **requirements**. Several checks may be necessary to establish one requirement.

**Suite**  
A named collection of related **checks** for a protocol or feature.

**Applicability**  
Whether a **requirement** governs the **origin server** and the circumstances of the exchange. A feature can be optional while its use carries mandatory obligations.

**Coverage**  
The relationship between **requirements**, their **checks** and what those checks can observe. Coverage is distinct from the outcomes of a particular run.

**Violation**  
Evidence that the server contradicted an applicable mandatory **requirement**.

**Warning**  
A departure from a recommendation that warrants review. It can become a failure under a stricter verification policy.

**Blocked check**  
A requested **check** that could not establish a verdict because evidence or a prerequisite was missing. It leaves the dependent scope incomplete without establishing a **violation**.

## Validation workflow

**Basic sanity checks**  
The minimum observations needed to establish that the provider’s implementation is ready for the requested RFC verification. They produce a readiness state, with no conformance score or verdict.

**RFC conformance**  
The assessment of each applicable RFC provision against observed evidence after the readiness gate passes.

**Case mapping**  
The link from an external assertion to a particular requirement, including its scope, producer revision and any missing evidence.

**Black-box origin**  
One supplied target container. Only public client exchanges can support conformance findings. The number of packaged artifacts is irrelevant.

**Endpoint**  
A declared binding of one HTTP version to a destination, transport, authority, features and fixtures. Versions with no binding contribute no work or counts. See [endpoint selection](ENDPOINTS.md).

**Unobservable duty**  
An applicable fact for which the client has no distinguishing public observation. Retain its RFC basis without a verdict.
