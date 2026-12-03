---
title: Testing
weight: 90
---

Run `go test -race ./...` to execute the tests and examples. Run `go vet ./...` for static checks and `go mod tidy -diff` to check dependency metadata. Format code with `gofmt -w .`.

Run `staticcheck ./...` for additional Go diagnostics. Install it with `go install honnef.co/go/tools/cmd/staticcheck@latest`.

Tests use local TLS servers and generated certificate chains for trust, peer names, custom roots, timeouts, SNI and cancellation. No public TLS endpoint is required. Legacy DSA key inspection remains supported, but the package does not generate DSA keys.
