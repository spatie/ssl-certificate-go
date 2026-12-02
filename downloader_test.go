package sslcertificate_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	sslcertificate "github.com/spatie/ssl-certificate-go"
)

func tlsServer(t *testing.T, expired bool) (*httptest.Server, []byte) {
	t.Helper()
	now := time.Now()
	rootTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test Root"}, NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, rootKey := issue(t, rootTemplate, nil, nil)
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "service.test"}, DNSNames: []string{"service.test"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if expired {
		leaf.NotAfter = now.Add(-time.Minute)
	}
	der, key := issue(t, leaf, root, rootKey)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("downloader sent HTTP") }))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der, rootDER, rootDER}, PrivateKey: key}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server, sslcertificate.DERToPEM(rootDER)
}

func localDownloader(t *testing.T, server *httptest.Server) *sslcertificate.Downloader {
	t.Helper()
	_, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	d := sslcertificate.NewDownloader()
	d.IPAddress = "127.0.0.1"
	d.Port, _ = strconv.Atoi(port)
	return d
}

func TestDownloadTrustNamesAndChain(t *testing.T) {
	server, root := tlsServer(t, false)
	d := localDownloader(t, server)
	if _, err := d.ForHost(context.Background(), "service.test"); err == nil {
		t.Fatal("untrusted root accepted")
	}
	d.TLSConfig = &tls.Config{RootCAs: x509.NewCertPool()}
	d.TLSConfig.RootCAs.AppendCertsFromPEM(root)
	cert, err := d.ForHost(context.Background(), "service.test")
	if err != nil {
		t.Fatal(err)
	}
	if cert.Domain() != "service.test" || cert.RemoteAddress() != server.Listener.Addr().String() {
		t.Fatalf("incorrect peer %v", cert.Properties())
	}
	chain, err := d.GetCertificates(context.Background(), "service.test")
	if err != nil || len(chain) != 1 {
		t.Fatalf("leaf chain = %d, %v", len(chain), err)
	}
	d.FullChain = true
	chain, err = d.GetCertificates(context.Background(), "service.test")
	if err != nil || len(chain) != 2 || chain[1].Domain() != "Test Root" {
		t.Fatalf("full chain = %d, %v", len(chain), err)
	}
	if _, err := d.ForHost(context.Background(), "wrong.test"); err == nil {
		t.Fatal("wrong name accepted")
	}
	d.VerifyPeerName = false
	if _, err := d.ForHost(context.Background(), "wrong.test"); err != nil {
		t.Fatal(err)
	}
	d.TLSConfig.RootCAs = x509.NewCertPool()
	if _, err := d.ForHost(context.Background(), "wrong.test"); err == nil {
		t.Fatal("name toggle disabled chain verification")
	}
	d.VerifyPeer, d.VerifyPeerName = false, true
	if _, err := d.ForHost(context.Background(), "service.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ForHost(context.Background(), "wrong.test"); err == nil {
		t.Fatal("chain toggle disabled name verification")
	}
	d.VerifyPeerName = false
	if _, err := d.ForHost(context.Background(), "wrong.test"); err != nil {
		t.Fatal(err)
	}
}

func TestDownloadCustomTrustSources(t *testing.T) {
	server, root := tlsServer(t, false)
	_, unrelatedRoot := tlsServer(t, false)
	d := localDownloader(t, server)
	dir := t.TempDir()
	file := filepath.Join(dir, "roots.pem")
	hashed := filepath.Join(dir, "abcdef12.0")
	for _, path := range []string{file, hashed} {
		if err := os.WriteFile(path, root, 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, sources := range [][2]string{{file, ""}, {"", dir}, {file, dir}} {
		d.CAFile, d.CAPath = sources[0], sources[1]
		if _, err := d.ForHost(context.Background(), "service.test"); err != nil {
			t.Fatal(err)
		}
	}
	for _, roots := range [][2][]byte{{root, unrelatedRoot}, {unrelatedRoot, root}} {
		if err := os.WriteFile(file, roots[0], 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(hashed, roots[1], 0600); err != nil {
			t.Fatal(err)
		}
		d.CAFile, d.CAPath = file, dir
		if _, err := d.ForHost(context.Background(), "service.test"); err != nil {
			t.Fatalf("combined trust stores must accept either root: %v", err)
		}
	}
	d.CAFile, d.CAPath = file, ""
	if _, err := d.ForHost(context.Background(), "service.test"); err == nil {
		t.Fatal("unrelated custom root accepted")
	}
	d.CAFile, d.CAPath = "", t.TempDir()
	if _, err := d.ForHost(context.Background(), "service.test"); err == nil {
		t.Fatal("empty CA directory accepted")
	}
	d.CAPath = dir
	if err := os.WriteFile(hashed, []byte("not PEM"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ForHost(context.Background(), "service.test"); err == nil {
		t.Fatal("malformed CA file accepted")
	}
	d.CAPath, d.CAFile = "", file+".missing"
	if _, err := d.ForHost(context.Background(), "service.test"); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestExpiredDownload(t *testing.T) {
	server, root := tlsServer(t, true)
	d := localDownloader(t, server)
	d.TLSConfig = &tls.Config{RootCAs: x509.NewCertPool()}
	d.TLSConfig.RootCAs.AppendCertsFromPEM(root)
	if _, err := d.ForHost(context.Background(), "service.test"); err == nil {
		t.Fatal("expired peer accepted")
	}
	d.VerifyPeer = false
	cert, err := d.ForHost(context.Background(), "service.test")
	if err != nil || !cert.IsExpired() || cert.IsValid("") {
		t.Fatalf("expired inspection: %v", err)
	}
}

func TestDownloadSNIAndOverrides(t *testing.T) {
	server, root := tlsServer(t, false)
	d := localDownloader(t, server)
	d.TLSConfig = &tls.Config{RootCAs: x509.NewCertPool()}
	d.TLSConfig.RootCAs.AppendCertsFromPEM(root)
	var sni atomic.Value
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	serverConfig := server.TLS.Clone()
	serverConfig.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) { sni.Store(hello.ServerName); return nil, nil }
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for i := 0; i < 2; i++ {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			client := tls.Server(conn, serverConfig)
			_ = client.Handshake()
			_ = client.Close()
		}
	}()
	defer func() { listener.Close(); <-finished }()
	d.DialContext = (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1")}}).DialContext
	_, port, _ := net.SplitHostPort(listener.Addr().String())
	for _, enabled := range []bool{true, false} {
		d.SNI = enabled
		if _, err := d.ForHost(context.Background(), "service.test:"+port); err != nil {
			t.Fatal(err)
		}
		want := ""
		if enabled {
			want = "service.test"
		}
		if sni.Load() != want {
			t.Fatalf("SNI = %v, want %q", sni.Load(), want)
		}
	}
	if d.TLSConfig.ServerName != "" || d.TLSConfig.InsecureSkipVerify {
		t.Fatal("caller TLS config mutated")
	}
}

func TestVerificationHook(t *testing.T) {
	server, root := tlsServer(t, false)
	d := localDownloader(t, server)
	rejected := errors.New("application rejected certificate")
	d.TLSConfig = &tls.Config{
		RootCAs: x509.NewCertPool(),
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || state.PeerCertificates[0].Subject.CommonName != "service.test" {
				t.Error("custom verifier did not receive the verified peer")
			}
			return rejected
		},
	}
	d.TLSConfig.RootCAs.AppendCertsFromPEM(root)
	if _, err := d.ForHost(context.Background(), "service.test"); !errors.Is(err, rejected) {
		t.Fatalf("custom verifier ignored: %v", err)
	}
}

func TestIPv6ConnectionOverride(t *testing.T) {
	listener, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback unavailable: %v", err)
	}
	server, root := tlsServer(t, false)
	server6 := httptest.NewUnstartedServer(http.NotFoundHandler())
	server6.Listener.Close()
	server6.Listener = listener
	server6.Config.ErrorLog = log.New(io.Discard, "", 0)
	server6.TLS = server.TLS.Clone()
	server6.StartTLS()
	defer server6.Close()
	d := localDownloader(t, server6)
	d.IPAddress = "::1"
	d.TLSConfig = &tls.Config{RootCAs: x509.NewCertPool()}
	d.TLSConfig.RootCAs.AppendCertsFromPEM(root)
	certificate, err := d.ForHost(context.Background(), "service.test")
	if err != nil {
		t.Fatal(err)
	}
	if certificate.RemoteAddress() != listener.Addr().String() {
		t.Fatalf("wrong IPv6 peer: %s", certificate.RemoteAddress())
	}
}

func TestDownloadCancellationAndErrors(t *testing.T) {
	d := sslcertificate.NewDownloader()
	d.IPAddress = "invalid"
	if _, err := d.ForHost(context.Background(), "service.test"); !errors.Is(err, sslcertificate.ErrInvalidIPAddress) {
		t.Fatal(err)
	}
	d.IPAddress = ""
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := d.ForHost(ctx, "127.0.0.1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()
	d.Timeout = 50 * time.Millisecond
	_, err = d.ForHost(context.Background(), listener.Addr().String())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("handshake timeout: %v", err)
	}
	conn := <-accepted
	conn.Close()
	d.Timeout = 0
	if _, err := d.ForHost(context.Background(), "service.test"); err == nil {
		t.Fatal("zero timeout accepted")
	}
}
