---
title: Downloading certificates
weight: 5
---

## Downloading invalid certificates

If you want to download certificates even if they are invalid, for example if they are expired, turn off verification on the downloader.

```go
func fetchInvalid(ctx context.Context) (*sslcertificate.Certificate, error) {
	downloader := sslcertificate.NewDownloader()
	downloader.VerifyPeer = false
	downloader.VerifyPeerName = false
	return downloader.ForHost(ctx, "expired.badssl.com")
}
```

Only do this to inspect invalid certificates, never to authenticate a server. Always start with `NewDownloader()`, which enables verification by default.

## Using your own CA bundle

By default the peer is verified against the CA bundle of your system. You can verify it against your own bundle of trusted root certificates instead.

```go
func fetchWithCAFile(ctx context.Context) (*sslcertificate.Certificate, error) {
	downloader := sslcertificate.NewDownloader()
	downloader.CAFile = "/path/to/cacert.pem"
	return downloader.ForHost(ctx, "spatie.be")
}
```

## Using a hashed CA directory

You can also verify the peer against a directory of trusted root certificates. The files must be named after their subject hash, which `openssl rehash /path/to/certs` or `c_rehash` does for you. This can be combined with `CAFile`.

```go
func fetchWithCAPath(ctx context.Context) (*sslcertificate.Certificate, error) {
	downloader := sslcertificate.NewDownloader()
	downloader.CAPath = "/path/to/certs"
	return downloader.ForHost(ctx, "spatie.be")
}
```

These settings replace the system roots. An unreadable or empty certificate bundle returns an error.

## Downloading the full chain

Set `FullChain` to download the certificates sent by the server, starting with the leaf certificate. `ForHost` always returns only the leaf certificate.

```go
func fetchChain(ctx context.Context) ([]*sslcertificate.Certificate, error) {
	downloader := sslcertificate.NewDownloader()
	downloader.FullChain = true
	return downloader.GetCertificates(ctx, "spatie.be")
}
```

## Timeouts and SNI

The default timeout is 30 seconds. Set `Timeout` to a positive `time.Duration` to change it. The supplied context can impose a shorter deadline.

SNI is enabled by default. Set `SNI = false` to disable it. When you set `IPAddress`, the original host name is still used for SNI and certificate verification.

The downloader connects directly to the TLS server. It does not send an HTTP request or follow redirects.

## Socket context options

You can specify socket options using a `net.Dialer`.

```go
func fetchWithDialer(ctx context.Context) (*sslcertificate.Certificate, error) {
	dialer := &net.Dialer{
		LocalAddr: &net.TCPAddr{IP: net.ParseIP("0.0.0.0")},
	}
	downloader := sslcertificate.NewDownloader()
	downloader.DialContext = dialer.DialContext
	return downloader.ForHost(ctx, "spatie.be")
}
```

Set `TLSConfig` to a `*tls.Config` for client certificates or protocol settings. Use the downloader's `VerifyPeer` and `VerifyPeerName` settings to control certificate verification, rather than `TLSConfig.InsecureSkipVerify`.
