# Builds flytrap from source. Static binary on distroless: no shell, runs as nonroot.
#   docker build -f deploy/docker/Dockerfile -t flytrap .
#   docker run -p 127.0.0.1:7070:7070 -p 7071:7071 -p 5433:5433 -v flytrap:/data flytrap
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/NishantChandla/flytrap/internal/version.Version=${VERSION}" \
      -o /out/flytrap ./cmd/flytrap && mkdir -p /out/data

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/flytrap /usr/local/bin/flytrap
COPY --from=build --chown=65532:65532 /out/data /data
ENV FLYTRAP_HOME=/data \
    FLYTRAP_DASHBOARD_ADDR=0.0.0.0:7070 \
    FLYTRAP_TRAP_ADDR=0.0.0.0:7071 \
    FLYTRAP_PG_ADDR=0.0.0.0:5433
VOLUME /data
EXPOSE 7070 7071 5433
USER nonroot
ENTRYPOINT ["/usr/local/bin/flytrap"]
CMD ["up"]
