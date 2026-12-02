---
title: Installation and setup
weight: 2
---

Requires Go 1.27 or newer. You can install the package with Go:

```sh
go get github.com/spatie/ssl-certificate-go@v0.1.0
```

Import the package using its module path:

```go
import sslcertificate "github.com/spatie/ssl-certificate-go"
```

No Laravel application, OpenSSL executable or CGO is required. Downloads use Go's
TLS implementation and the system roots unless you configure another trust store.
International domain names use `golang.org/x/net/idna`.
