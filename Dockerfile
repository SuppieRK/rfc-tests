# Reusable document root for the public HTTP/1.1 file checks.
FROM scratch AS static-files
# Create a traversable directory before applying the file-only mode.
WORKDIR /static
COPY --chmod=0444 testdata/static/file ./file
WORKDIR /

FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download
COPY contracts/ contracts/
COPY cmd/ cmd/
COPY internal/ internal/
RUN go build -trimpath -o /bin/rfc-tests ./cmd/rfc-tests

FROM build AS fixture-build
COPY testdata/origin/ testdata/origin/
RUN go build -trimpath -o /bin/origin ./testdata/origin

FROM static-files AS fixture
COPY --from=fixture-build /bin/origin /origin
USER 65532:65532
ENTRYPOINT ["/origin"]

FROM scratch AS validator
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /bin/rfc-tests /rfc-tests
USER 65532:65532
ENTRYPOINT ["/rfc-tests"]
CMD ["--help"]
