BINARY ?= rtam
VERSION_RAW := $(shell git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//')
VERSION ?= $(if $(strip $(VERSION_RAW)),$(VERSION_RAW),dev)
LDFLAGS := -s -w -X github.com/rtam-dev/rtam/internal/engine.RTAMVersion=$(VERSION) -X main.version=$(VERSION)

.PHONY: all build test test-race vet clean

all: build

build:
	go build -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/rtam

test:
	go test ./...

test-race:
	go test -race -count=1 ./...

vet:
	go vet ./...

clean:
	rm -rf bin/
