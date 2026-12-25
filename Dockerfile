ARG BUILDPLATFORM
FROM --platform=$BUILDPLATFORM golang:1.27.4-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY third_party third_party
RUN go mod download
COPY cmd cmd
COPY applications applications
ARG TARGETARCH
ARG VERSION=0.5.2
RUN go test ./... && mkdir /out && for name in agent helper; do CGO_ENABLED=0 GOARCH=$TARGETARCH go build -trimpath -ldflags "-X github.com/NodesMonitor/agent/cmd/internal/host.Version=$VERSION" -o /out/$name ./cmd/$name || exit 1; done
COPY deploy/ /out/
RUN cd /out && sed -i "s/0\.5\.2/$VERSION/g" docker-compose.yml install.sh && sha256sum agent helper Dockerfile docker-compose.yml nodemonitor-helper.service nodemonitor-update.service nodemonitor-application.service > SHA256SUMS
FROM scratch AS bundle
COPY --from=build /out/ /
FROM scratch
COPY --from=build /out/agent /agent
USER 65532:65532
WORKDIR /config
ENTRYPOINT ["/agent"]
