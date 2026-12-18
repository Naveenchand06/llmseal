GO      ?= go
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/naveenchand06/llmseal/internal/cli.Version=$(VERSION)
FUZZTIME ?= 15s

GOLANGCI_VERSION    := v2.16.0
GOVULNCHECK_VERSION := v1.11.0

# Run tools with the Go toolchain of this module, first on PATH. Otherwise they are
# built with, or load packages with, an older installed Go and cannot analyse us.
GOROOT_BIN = $(shell $(GO) env GOROOT)/bin
TOOL = PATH="$(GOROOT_BIN):$$PATH" GOTOOLCHAIN=$(shell $(GO) env GOVERSION) go run

# An installed golangci-lint is used when there is one: compiling it takes long.
GOLANGCI = $(or $(shell command -v golangci-lint 2>/dev/null),$(TOOL) github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_VERSION))

# package:target pairs
FUZZ := scan:FuzzSecrets scan:FuzzPII scan:FuzzInjection scan:FuzzCanaryAndDeny \
        textview:FuzzViews sse:FuzzReader jsontree:FuzzParse proxy:FuzzStreamGuard

.PHONY: help build test race cover fuzz bench lint vuln redteam check mock docker snapshot

help: ## list the targets
	@awk -F ':.*## ' '/^[a-z]+:.*## /{printf "  %-10s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

build: ## build bin/llmseal
	CGO_ENABLED=0 $(GO) build -trimpath -ldflags "$(LDFLAGS)" -o bin/llmseal ./cmd/llmseal

test: ## unit and integration tests
	$(GO) test ./...

race: ## tests with the race detector
	$(GO) test -race ./...

cover: ## fail when coverage of internal/ is below 80%
	$(GO) test -coverpkg=./internal/... -coverprofile=coverage.out ./...
	@$(GO) tool cover -func=coverage.out | awk '/^total:/{print "coverage of internal/: " $$3; if ($$3+0 < 80) exit 1}'

# Without the minimize limit, Go spends most of a short run on shrinking inputs.
fuzz: ## every fuzz target for FUZZTIME (default 15s)
	@set -e; for t in $(FUZZ); do echo "== $$t"; \
	  $(GO) test -run '^$$' -fuzz "^$${t#*:}$$" -fuzztime $(FUZZTIME) -fuzzminimizetime 10x ./internal/$${t%%:*}; done

bench: ## scanner throughput and gateway overhead
	$(GO) test -run '^$$' -bench . ./internal/scan ./internal/proxy

lint: ## go vet and golangci-lint
	$(GO) vet ./...
	$(GOLANGCI) run ./...

vuln: ## known vulnerabilities in dependencies and the standard library
	$(TOOL) golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) ./...

redteam: build ## red-team corpus against the default policy
	cd testdata && ../bin/llmseal test

check: lint vuln race cover redteam ## everything CI runs except fuzzing

mock: ## run the mock upstream on 127.0.0.1:9000
	$(GO) run ./examples/mock-upstream

docker: ## build the container image
	docker build --build-arg VERSION=$(VERSION) -t llmseal:$(VERSION) .

snapshot: ## local goreleaser build, publishes nothing
	goreleaser build --snapshot
