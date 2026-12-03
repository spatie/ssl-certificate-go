# Query and validate SSL certificates in Go

[![Latest version](https://img.shields.io/github/v/release/spatie/ssl-certificate-go?style=flat-square)](https://github.com/spatie/ssl-certificate-go/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/spatie/ssl-certificate-go/ci.yml?branch=main&style=flat-square)](https://github.com/spatie/ssl-certificate-go/actions/workflows/ci.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/spatie/ssl-certificate-go.svg)](https://pkg.go.dev/github.com/spatie/ssl-certificate-go)

Query and validate SSL certificates in Go

Read X.509 certificate properties from a TLS server, a PEM string or a PEM/DER file.

```go
func inspect(ctx context.Context) error {
    certificate, err := sslcertificate.ForHost(ctx, "spatie.be")
    if err != nil {
        return err
    }
    fmt.Println(certificate.IsValid(""))
    fmt.Println(certificate.ExpirationDate())
    fmt.Println(certificate.Issuer())
    return nil
}
```

## Support us

[<img src="https://spatie.be/github-ad-image/ssl-certificate-go.jpg" alt="Support Spatie's open source work" width="419px" />](https://spatie.be/github-ad-click/ssl-certificate-go)

We invest a lot of resources into creating [best in class open source packages](https://spatie.be/open-source). You can support us by [buying one of our paid products](https://spatie.be/open-source/support-us).

We highly appreciate you sending us a postcard from your hometown, mentioning which of our package(s) you are using. You'll find our address on [our contact page](https://spatie.be/about-us). We publish all received postcards on [our virtual postcard wall](https://spatie.be/open-source/postcards).

## Installation

Requires Go 1.27 or newer.

```sh
go get github.com/spatie/ssl-certificate-go@v0.1.0
```

## Usage

```go
import sslcertificate "github.com/spatie/ssl-certificate-go"

func inspectFile() error {
    certificate, err := sslcertificate.FromFile("certificate.pem")
    if err != nil {
        return err
    }
    fmt.Println(certificate.Domain())
    fmt.Println(certificate.ExpirationDate())
    fmt.Println(certificate.AppliesToURL("https://www.spatie.be"))
    return nil
}
```

`FromPEM` and `FromDER` accept byte slices. `ForHost` accepts a context and verifies
the chain and peer name by default. To customize downloads, use `NewDownloader`
and configure its port, connection IP, timeout, SNI, trust store, TLS configuration
or `DialContext` function. No OpenSSL binary or CGO is needed.

## Important notice

`IsValid` only checks dates and optional domain coverage. It does not establish
trust. Downloads verify trust separately. `IsSelfSigned` retains PHP's common-name
comparison heuristic, not cryptographic signature verification.

See the [documentation](https://spatie.be/docs/ssl-certificate-go/v1/introduction)
for certificate queries, custom trust stores, chain downloads and differences
from PHP.

## Testing

```sh
go test -race ./...
go vet ./...
staticcheck ./...
```

Install Staticcheck with `go install honnef.co/go/tools/cmd/staticcheck@latest`. Tests use local TLS servers and generated certificate chains, without external network access.

## Changelog

Please see [CHANGELOG](CHANGELOG.md) for more information on what has changed recently.

## Contributing

Please see [CONTRIBUTING](CONTRIBUTING.md) for details. Coding agents should read [AGENTS.md](AGENTS.md) and load the relevant skills in `.agents/skills/`.

## Security Vulnerabilities

Please review [our security policy](SECURITY.md) on how to report security vulnerabilities.

## Credits

- [Freek Van der Herten](https://github.com/freekmurze)
- [All Contributors](https://github.com/spatie/ssl-certificate-go/graphs/contributors)

## License

The MIT License (MIT). Please see [License File](LICENSE.md) for more information.
