BINARY ?= rtam
VERSION ?= 1.3.2
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all build test test-race lint clean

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
