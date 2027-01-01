.PHONY: build build-server build-all test vet fmt fuzz clean

BINARY := bin/ci-access-diff
SERVER_BINARY := bin/ci-access-diff-server

build:
	go build -o $(BINARY) ./cmd/cli

build-server:
	go build -o $(SERVER_BINARY) ./cmd/server

build-all: build build-server

test:
	go test -race -v ./...

vet:
	go vet ./...

fmt:
	gofmt -w cmd internal

fuzz:
	go test -fuzz=FuzzParseWorkflow -fuzztime=10s ./internal/parser

clean:
	rm -rf bin/
