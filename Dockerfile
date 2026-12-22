FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY third_party third_party
RUN go mod download
COPY cmd cmd
ARG TARGETARCH
RUN go test ./... && mkdir /out && CGO_ENABLED=0 GOARCH=$TARGETARCH go build -trimpath -o /out/agent ./cmd/agent && CGO_ENABLED=0 GOARCH=$TARGETARCH go build -trimpath -o /out/helper ./cmd/helper
COPY deploy/ /out/
RUN cd /out && sha256sum agent helper Dockerfile docker-compose.yml nodemonitor-helper.service > SHA256SUMS
FROM scratch AS bundle
COPY --from=build /out/ /
FROM scratch
COPY --from=build /out/agent /agent
USER 65532:65532
WORKDIR /config
ENTRYPOINT ["/agent"]
