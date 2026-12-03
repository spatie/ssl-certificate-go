---
title: Usage
weight: 4
---

You can create a certificate with this constructor:

```go
func fetch(ctx context.Context) (*sslcertificate.Certificate, error) {
	return sslcertificate.ForHost(ctx, "spatie.be")
}
```

You can pass the port with the same constructor:

```go
func fetchOnPort(ctx context.Context) (*sslcertificate.Certificate, error) {
	return sslcertificate.ForHost(ctx, "spatie.be:8443")
}
```

You can use a downloader to specify a port to connect to.

```go
func fetchOnCustomPort(ctx context.Context, port int) (*sslcertificate.Certificate, error) {
	downloader := sslcertificate.NewDownloader()
	downloader.Port = port
	return downloader.ForHost(ctx, "spatie.be")
}
```

You can check the certificate on a different IP address using the same style. This also works with IPv6 addresses.

```go
func fetchFromIP(ctx context.Context) (*sslcertificate.Certificate, error) {
	downloader := sslcertificate.NewDownloader()
	downloader.IPAddress = "2a00:1450:4001:80e::200e"
	return downloader.ForHost(ctx, "google.com")
}
```

You can specify [socket options and your own trusted certificates](downloading-certificates.md) on the downloader.

If the IP address or host name is invalid, the download returns `ErrInvalidIPAddress` or `ErrInvalidURL`. Other download errors wrap the underlying network or TLS error. Use `errors.Is` or `errors.As` to inspect them.

For a certificate file or string, use `FromFile(path)` or `FromPEM(data)`. `FromDER(data)` accepts a DER-encoded certificate. Each constructor returns `(*Certificate, error)`.

The examples below take an existing certificate. Import `sslcertificate "github.com/spatie/ssl-certificate-go"` and the standard library packages used in each example.

### Getting the issuer name

```go
func issuer(certificate *sslcertificate.Certificate) string {
	return certificate.Issuer()
}
```

### Getting the domain name

Returns the primary domain name for the certificate.

```go
func domain(certificate *sslcertificate.Certificate) string {
	return certificate.Domain()
}
```

### Getting the certificate's signing algorithm

Returns the algorithm used for signing the certificate. Names follow Go's `crypto/x509`, such as `SHA256-RSA`.

```go
func signatureAlgorithm(certificate *sslcertificate.Certificate) string {
	return certificate.SignatureAlgorithm()
}
```

### Getting the certificate's organization

Returns the organization belonging to the certificate's issuer.

```go
func organization(certificate *sslcertificate.Certificate) string {
	return certificate.Organization()
}
```

### Getting the subject's organization

Returns the organization of the certificate's subject.

```go
func subjectOrganization(certificate *sslcertificate.Certificate) string {
	return certificate.SubjectOrganization()
}
```

### Getting the additional domain names

A certificate can cover multiple (sub)domains. Here's how to get them.

```go
func additionalDomains(certificate *sslcertificate.Certificate) []string {
	return certificate.AdditionalDomains()
}
```

A domain name can start with `*.`, meaning it covers one subdomain level, but not the root domain or deeper subdomains.

### Getting the fingerprint

```go
func fingerprint(certificate *sslcertificate.Certificate) string {
	return certificate.Fingerprint()
}
```

### Getting the SHA256 fingerprint

```go
func fingerprintSHA256(certificate *sslcertificate.Certificate) string {
	return certificate.FingerprintSHA256()
}
```

### Getting the date when the certificate becomes valid

```go
func validFrom(certificate *sslcertificate.Certificate) time.Time {
	return certificate.ValidFromDate()
}
```

### Getting the expiration date

```go
func expiration(certificate *sslcertificate.Certificate) time.Time {
	return certificate.ExpirationDate()
}
```

### Determining if the certificate is still valid

Returns true if the current date and time is between `ValidFromDate` and `ExpirationDate`.

```go
func valid(certificate *sslcertificate.Certificate) bool {
	return certificate.IsValid("")
}
```

You can also use this method to determine if a given domain is covered by the certificate. It will keep checking the validity dates.

```go
func validForDomain(certificate *sslcertificate.Certificate, domain string) bool {
	return certificate.IsValid(domain)
}
```

This checks dates and domain coverage, not the chain of trust. Downloads verify trust separately.

### Determining if the certificate is still valid until a given date

Returns true if the certificate is valid and its expiration date is after the given date.

```go
func validForAnotherWeek(certificate *sslcertificate.Certificate) bool {
	return certificate.IsValidUntil(time.Now().Add(7*24*time.Hour), "")
}
```

### Determining if the certificate is expired

```go
func expired(certificate *sslcertificate.Certificate) bool {
	return certificate.IsExpired()
}
```

### Convert the certificate to an array

In Go, you can convert a certificate to a typed `Properties` value instead of a PHP array. These properties can be used to create a new certificate.

```go
func copyCertificate(certificate *sslcertificate.Certificate) (*sslcertificate.Certificate, error) {
	properties := certificate.Properties()
	return sslcertificate.FromProperties(properties)
}
```

The properties contain DER bytes and the remote address. They are not compatible with PHP's serialized certificate arrays.
