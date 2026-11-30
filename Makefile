BINARY := netpulse.exe
VERSION ?= 0.1.0-dev
COMMIT := $(shell git rev-parse --short HEAD 2>/dev/null || echo local)
DATE := $(shell date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
LDFLAGS := -s -w -X main.version=$(VERSION) -X main.commit=$(COMMIT) -X main.date=$(DATE)

.PHONY: fmt vet test build build-windows validate-config clean

fmt:
	gofmt -w .

vet:
	go vet ./...

test:
	go test -count=1 ./...

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/$(BINARY) ./cmd/netpulse

build-windows:
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/netpulse-windows-amd64.exe ./cmd/netpulse
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o dist/netpulse-windows-arm64.exe ./cmd/netpulse

validate-config: build
	./bin/$(BINARY) validate-config -config configs/netpulse.example.yaml -service

clean:
	rm -rf bin dist
