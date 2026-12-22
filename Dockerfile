# Reusable document root for the HTTP/1.1, HTTP/2 and HTTP/3 file checks.
FROM scratch AS static-files
LABEL org.opencontainers.image.source="https://github.com/SuppieRK/rfc-tests"
LABEL org.opencontainers.image.description="Static file for HTTP conformance checks. Copy /static/file into your server image."
# Create a traversable directory before applying the file-only mode.
WORKDIR /static
COPY --chmod=0444 testdata/static/file ./file
WORKDIR /

FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download
COPY rules.go RULES.md ./
COPY contracts/ contracts/
COPY cmd/ cmd/
COPY internal/ internal/
RUN go build -trimpath -o /bin/rfc-tests ./cmd/rfc-tests

FROM build AS fixture-build
COPY testdata/origin/ testdata/origin/
RUN mkdir -p /trust && go build -trimpath -o /bin/origin ./testdata/origin

FROM static-files AS fixture
COPY --from=fixture-build --chown=65532:65532 /trust/ /trust/
COPY --from=fixture-build /bin/origin /origin
USER 65532:65532
ENTRYPOINT ["/origin"]

# HTTP and EventSource runs do not need the upstream WebSocket runtime.
FROM scratch AS http-only
COPY testdata/*-only.json /targets/
COPY LICENSE /licenses/rfc-tests/LICENSE
COPY third_party/autobahn/LICENSE /licenses/autobahn/LICENSE
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /bin/rfc-tests /rfc-tests
USER 65532:65532
ENTRYPOINT ["/rfc-tests"]
CMD ["--help"]

# Pinned Autobahn Testsuite 25.10.1 for the three WebSocket cases.
FROM crossbario/autobahn-testsuite@sha256:519915fb568b04c9383f70a1c405ae3ff44ab9e35835b085239c258b6fac3074 AS validator
LABEL org.opencontainers.image.source="https://github.com/SuppieRK/rfc-tests"
LABEL org.opencontainers.image.description="Check an origin server against HTTP/1.1, HTTP/2, HTTP/3, WebSocket and Server-Sent Events standards."
COPY --from=http-only /targets/ /targets/
COPY --from=http-only /licenses/ /licenses/
COPY --from=http-only /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=http-only /rfc-tests /rfc-tests
USER 65532:65532
ENTRYPOINT ["/rfc-tests"]
CMD ["--help"]
