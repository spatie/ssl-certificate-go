---
title: Testing
weight: 90
---

Run `go test -race ./...` to execute the tests and examples. Run `go vet ./...` for static checks and `go mod tidy -diff` to check dependency metadata. Format code with `gofmt -w .`.

Run `staticcheck ./...` for additional Go diagnostics. Install it with `go install honnef.co/go/tools/cmd/staticcheck@latest`.

Tests use local TLS servers. No public TLS endpoint is required.
