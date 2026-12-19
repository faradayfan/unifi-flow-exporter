# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183

# Two ways to build the same image:
#
#   docker build .                     compiles from source (local builds, CI).
#   docker build --target release .    copies a binary GoReleaser already built
#                                      into <os>/<arch>/ in the build context.
#
# The default target is the last stage, "source".

FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
ARG VERSION=dev
ARG TARGETOS
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS="${TARGETOS}" GOARCH="${TARGETARCH}" \
    go build -trimpath \
      -ldflags "-s -w -X github.com/faradayfan/unifi-flow-exporter/internal/version.version=${VERSION}" \
      -o /out/unifi-flow-exporter ./cmd/unifi-flow-exporter

# The state file lives in /data. The directory is created here because the
# final image has no shell; a named volume copies its owner from the image.
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS data
RUN mkdir /data && chown 65532:65532 /data

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS release
ARG TARGETPLATFORM
COPY ${TARGETPLATFORM}/unifi-flow-exporter /unifi-flow-exporter
COPY --from=data --chown=65532:65532 /data /data
ENV UFE_STATE_FILE=/data/state.json
USER 65532:65532
EXPOSE 9108
ENTRYPOINT ["/unifi-flow-exporter"]

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab AS source
COPY --from=build /out/unifi-flow-exporter /unifi-flow-exporter
COPY --from=data --chown=65532:65532 /data /data
ENV UFE_STATE_FILE=/data/state.json
USER 65532:65532
EXPOSE 9108
ENTRYPOINT ["/unifi-flow-exporter"]
