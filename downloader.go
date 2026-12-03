package sslcertificate

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"
)

// ErrInvalidIPAddress means the connection override is not a literal IP address.
var ErrInvalidIPAddress = errors.New("invalid IP address")

// Downloader configures a TLS handshake without sending HTTP requests.
// Construct it with NewDownloader so verification is enabled. Configure before
// use and do not mutate it, its DialContext dependencies or TLSConfig during use.
// The configured downloader can then be reused concurrently.
type Downloader struct {
	Port           int
	IPAddress      string
	Timeout        time.Duration
	SNI            bool
	FullChain      bool
	VerifyPeer     bool
	VerifyPeerName bool
	CAFile         string
	CAPath         string
	// DialContext replaces TCP dialing, for socket options, binding or testing.
	// It must respect the context. nil uses net.Dialer.DialContext.
	DialContext func(context.Context, string, string) (net.Conn, error)
	// TLSConfig supplies protocol, cipher, client-certificate and verification
	// hooks. It is cloned per call. ServerName and InsecureSkipVerify are managed
	// by Downloader. RootCAs applies unless CAFile or CAPath is set.
	TLSConfig *tls.Config
}

// NewDownloader returns verified downloads with SNI, port 443 and a 30s timeout.
func NewDownloader() *Downloader {
	return &Downloader{Port: 443, Timeout: 30 * time.Second, SNI: true, VerifyPeer: true, VerifyPeerName: true}
}

// ForHost downloads a host's leaf certificate with default verification.
func ForHost(ctx context.Context, host string) (*Certificate, error) {
	return NewDownloader().ForHost(ctx, host)
}

// ForHost returns the leaf certificate. A URL port overrides Downloader.Port.
func (d *Downloader) ForHost(ctx context.Context, host string) (*Certificate, error) {
	certificates, err := d.GetCertificates(ctx, host)
	if err != nil {
		return nil, err
	}
	return certificates[0], nil
}

// GetCertificates returns the leaf, or the deduplicated server-sent chain when
// FullChain is true. Roots from the trust store are not added to the result.
func (d *Downloader) GetCertificates(ctx context.Context, host string) ([]*Certificate, error) {
	u, err := ParseURL(host)
	if err != nil {
		return nil, err
	}
	port := d.Port
	if u.ExplicitPort {
		port = u.Port
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("invalid TLS port: %d", port)
	}
	if d.Timeout <= 0 {
		return nil, errors.New("TLS timeout must be positive")
	}
	target := u.HostName
	if d.IPAddress != "" {
		if net.ParseIP(d.IPAddress) == nil {
			return nil, fmt.Errorf("%w: %q", ErrInvalidIPAddress, d.IPAddress)
		}
		target = d.IPAddress
	}
	config := &tls.Config{}
	if d.TLSConfig != nil {
		config = d.TLSConfig.Clone()
	}
	if d.CAFile != "" || d.CAPath != "" {
		config.RootCAs, err = loadRoots(d.CAFile, d.CAPath)
		if err != nil {
			return nil, err
		}
	}
	config.ServerName = ""
	if d.SNI {
		config.ServerName = u.HostName
	}
	config.InsecureSkipVerify = true // Independent chain and name checks below.
	verifyConnection := config.VerifyConnection
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return ErrNoCertificate
		}
		leaf := state.PeerCertificates[0]
		if d.VerifyPeer {
			intermediates := x509.NewCertPool()
			for _, cert := range state.PeerCertificates[1:] {
				intermediates.AddCert(cert)
			}
			opts := x509.VerifyOptions{Roots: config.RootCAs, Intermediates: intermediates}
			if config.Time != nil {
				opts.CurrentTime = config.Time()
			}
			if d.VerifyPeerName {
				opts.DNSName = u.HostName
			}
			chains, err := leaf.Verify(opts)
			if err != nil {
				return err
			}
			state.VerifiedChains = chains
		} else if d.VerifyPeerName {
			if err := leaf.VerifyHostname(u.HostName); err != nil {
				return err
			}
		}
		if verifyConnection != nil {
			return verifyConnection(state)
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, d.Timeout)
	defer cancel()
	dial := d.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	conn, err := dial(ctx, "tcp", net.JoinHostPort(target, strconv.Itoa(port)))
	if err != nil {
		return nil, fmt.Errorf("download certificate for %s: %w", u.HostName, err)
	}
	defer conn.Close()
	client := tls.Client(conn, config)
	if err := client.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("TLS handshake for %s: %w", u.HostName, err)
	}
	peers := client.ConnectionState().PeerCertificates
	if len(peers) == 0 {
		return nil, ErrNoCertificate
	}
	if !d.FullChain {
		peers = peers[:1]
	}
	result := make([]*Certificate, 0, len(peers))
	seen := make(map[string]bool)
	for _, peer := range peers {
		key := string(peer.Raw)
		if seen[key] {
			continue
		}
		seen[key] = true
		certificate, err := FromDER(peer.Raw)
		if err != nil {
			return nil, err
		}
		certificate.remoteAddress = conn.RemoteAddr().String()
		result = append(result, certificate)
	}
	return result, nil
}

var hashedCAName = regexp.MustCompile(`^[[:xdigit:]]{8}\.[0-9]+$`)

func loadRoots(file, directory string) (*x509.CertPool, error) {
	roots := x509.NewCertPool()
	load := func(path string) error {
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read CA certificate: %w", err)
		}
		if !roots.AppendCertsFromPEM(data) {
			return fmt.Errorf("no usable CA certificate in %s", path)
		}
		return nil
	}
	if file != "" {
		if err := load(file); err != nil {
			return nil, err
		}
	}
	if directory != "" {
		entries, err := os.ReadDir(directory)
		if err != nil {
			return nil, fmt.Errorf("read CA directory: %w", err)
		}
		for _, entry := range entries {
			if hashedCAName.MatchString(entry.Name()) {
				if err := load(filepath.Join(directory, entry.Name())); err != nil {
					return nil, err
				}
			}
		}
	}
	if roots.Equal(x509.NewCertPool()) {
		return nil, errors.New("empty CA trust store")
	}
	return roots, nil
}
