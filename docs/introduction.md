---
title: Introduction
weight: 1
---

This package makes it easy to query the properties on an SSL certificate. You can fetch a certificate from a host name, a certificate file or a PEM string.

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

This is a Go port of [spatie/ssl-certificate](https://github.com/spatie/ssl-certificate).
