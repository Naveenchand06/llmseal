# syntax=docker/dockerfile:1
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X github.com/naveenchand06/llmseal/internal/cli.Version=${VERSION}" -o /out/llmseal ./cmd/llmseal \
 && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/mock-upstream ./examples/mock-upstream

# Only for examples/docker-compose.yml: docker build --target mock-upstream .
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS mock-upstream
COPY --from=build /out/mock-upstream /mock-upstream
ENTRYPOINT ["/mock-upstream"]

# No shell, no package manager, runs as uid 65532.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/llmseal /llmseal
EXPOSE 8787
ENTRYPOINT ["/llmseal"]
CMD ["serve", "--config", "/etc/llmseal/llmseal.yaml"]
