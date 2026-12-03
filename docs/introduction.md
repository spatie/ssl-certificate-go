---
title: Introduction
weight: 1
---

This package makes it easy to query the properties on an SSL certificate. Fetch a
certificate from a TLS server, a PEM string or a PEM/DER file.

```go
func inspect(ctx context.Context) error {
    certificate, err := sslcertificate.ForHost(ctx, "spatie.be")
    if err != nil {
        return err
    }
    fmt.Println(certificate.ExpirationDate())
    return nil
}
```

Start with [installation and setup](installation-and-setup), then read
[usage](usage) and [downloading certificates](downloading-certificates).

## Important notice

`IsValid` checks dates and optional domain coverage, not whether a trusted
authority signed the certificate. Downloads verify the chain and peer name by
default. Files and strings are parsed without trust verification.

This is a framework-independent port of [spatie/ssl-certificate](https://github.com/spatie/ssl-certificate).
The PHP package keeps its documentation in its README, so the Usage headings are
preserved here in a dedicated page. The Rust port informed the storage format,
wildcard/IP boundary and download behavior.
