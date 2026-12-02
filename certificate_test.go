package sslcertificate_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	sslcertificate "github.com/spatie/ssl-certificate-go"
)

func issue(t *testing.T, template, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) ([]byte, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if parent == nil {
		parent, parentKey = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	return der, key
}

func metadataCertificate(t *testing.T) *sslcertificate.Certificate {
	t.Helper()
	start := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(8675309), Subject: pkix.Name{CommonName: "spatie.be", Organization: []string{"Spatie BV"}},
		NotBefore: start, NotAfter: start.Add(90*24*time.Hour + 13*time.Hour),
		DNSNames:        []string{"spatie.be", "WWW.SPATIE.BE", "*.otherdomain.com", "*.0.0.1"},
		IPAddresses:     []net.IP{net.ParseIP("192.0.2.4"), net.ParseIP("2001:db8::1")},
		EmailAddresses:  []string{"hello@spatie.be"},
		ExtraExtensions: []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}, Critical: true, Value: []byte{5, 0}}},
	}
	der, _ := issue(t, template, nil, nil)
	c, err := sslcertificate.FromDER(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestMetadataAndCoverage(t *testing.T) {
	c := metadataCertificate(t)
	if c.Domain() != "spatie.be" || c.Issuer() != "spatie.be" || c.SerialNumber() != "8675309" || c.Organization() != "Spatie BV" || c.SubjectOrganization() != "Spatie BV" {
		t.Fatal("incorrect names or serial")
	}
	if c.PublicKeyAlgorithm() != "EC" || c.PublicKeySize() != 256 || c.SignatureAlgorithm() != "ECDSA-SHA256" {
		t.Fatal("incorrect algorithms")
	}
	if !c.IsSelfSigned() || c.UsesSHA1Hash() || !c.IsPreCertificate() || c.LifespanInDays() != 90 || c.RemoteAddress() != "" {
		t.Fatal("incorrect metadata")
	}
	for input, want := range map[string]bool{
		"spatie.be": true, "HTTPS://WWW.SPATIE.BE/path": true, "one.otherdomain.com": true,
		"otherdomain.com": false, "two.one.otherdomain.com": false, "spatie.be.evil.test": false,
		"127.0.0.1": false, "192.0.2.4": true, "192.0.2.5": false,
		"2001:0db8:0:0::1": true, "https://[2001:db8::1]:443/path": true,
		"hello@spatie.be": false, "https://": false,
	} {
		if got := c.AppliesToURL(input); got != want {
			t.Errorf("AppliesToURL(%q) = %v, want %v", input, got, want)
		}
	}
	if !c.ContainsDomain("deep.sub.spatie.be") || c.ContainsDomain("notspatie.be") || c.ContainsDomain("SPATIE.BE") || c.ContainsDomain("one.otherdomain.com") {
		t.Fatal("literal membership differs")
	}
	names := c.AdditionalDomains()
	if len(names) != 7 || names[0] != "spatie.be" || names[4] != "email:hello@spatie.be" || names[5] != "IP Address:192.0.2.4" {
		t.Fatalf("SANs = %v", names)
	}
	if len(c.Domains()) != 7 {
		t.Fatalf("domains = %v", c.Domains())
	}
}

func TestValidityBoundaries(t *testing.T) {
	c := metadataCertificate(t)
	start, end := c.ValidFromDate(), c.ExpirationDate()
	for _, now := range []time.Time{start, end, start.Add(time.Hour)} {
		if !c.IsValidAt(now, "spatie.be") {
			t.Errorf("invalid at inclusive boundary %v", now)
		}
	}
	for _, now := range []time.Time{start.Add(-time.Nanosecond), end.Add(time.Nanosecond)} {
		if c.IsValidAt(now, "") {
			t.Errorf("valid outside interval %v", now)
		}
	}
	if c.IsValidAt(start, "evil.test") || c.IsExpiredAt(end) || !c.IsExpiredAt(end.Add(time.Nanosecond)) {
		t.Fatal("invalid date/domain boundary")
	}
	if c.IsValidUntilAt(start, end, "") || !c.IsValidUntilAt(start, end.Add(-time.Nanosecond), "") || c.IsValidUntilAt(end.Add(time.Second), end.Add(-time.Hour), "") {
		t.Fatal("invalid until boundary")
	}
	if c.DaysUntilExpirationDateAt(end.Add(-49*time.Hour)) != 2 || c.DaysUntilExpirationDateAt(end.Add(49*time.Hour)) != -2 || c.DaysUntilExpirationDateAt(end.Add(23*time.Hour)) != 0 {
		t.Fatal("incorrect signed truncation")
	}
	if c.DaysUntilExpirationDateAt(end.Add(-24*time.Hour).Add(time.Nanosecond)) != 0 || c.DaysUntilExpirationDateAt(end.Add(24*time.Hour).Add(-time.Nanosecond)) != 0 {
		t.Fatal("fractional days must truncate toward zero")
	}
}

func TestLongValidityAndRepeatedCommonNames(t *testing.T) {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		NotBefore:    time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2400, 1, 1, 0, 0, 0, 0, time.UTC),
		Subject: pkix.Name{ExtraNames: []pkix.AttributeTypeAndValue{
			{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "first.example"},
			{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "second.example"},
		}},
	}
	der, _ := issue(t, template, nil, nil)
	c, err := sslcertificate.FromDER(der)
	if err != nil {
		t.Fatal(err)
	}
	if c.Domain() != "first.example" {
		t.Errorf("Domain = %s, want the first common name", c.Domain())
	}
	// A Gregorian 400-year cycle contains exactly 146097 days.
	if c.LifespanInDays() != 146097 || c.DaysUntilExpirationDateAt(template.NotBefore) != 146097 {
		t.Error("long validity must not saturate at time.Duration's limit")
	}
}

func TestStorageAndOwnership(t *testing.T) {
	c := metadataCertificate(t)
	properties := c.Properties()
	properties.RemoteAddress = "[::1]:8443"
	c, err := sslcertificate.FromProperties(properties)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var restored sslcertificate.Certificate
	if err := json.Unmarshal(data, &restored); err != nil {
		t.Fatal(err)
	}
	valueJSON, err := json.Marshal(restored)
	if err != nil || !bytes.Equal(valueJSON, data) {
		t.Fatalf("certificate values must serialize like pointers: %s, %v", valueJSON, err)
	}
	if !reflect.DeepEqual(restored.Properties(), c.Properties()) || restored.FingerprintSHA256() != c.FingerprintSHA256() {
		t.Fatal("lossy storage")
	}
	if len(c.Fingerprint()) != 40 || len(c.FingerprintSHA256()) != 64 || len(c.Hash()) != 32 || !json.Valid([]byte(c.String())) {
		t.Fatal("invalid digests or JSON")
	}
	properties.DER[0] = 0
	fields := c.RawCertificateFields()
	fields.Raw[0] = 0
	fields.Subject.CommonName = "evil.test"
	if c.Domain() != "spatie.be" || c.DER()[0] == 0 {
		t.Fatal("mutable alias leaked")
	}
	if err := json.Unmarshal([]byte(`{"der":"bm90IGEgY2VydA=="}`), &restored); err == nil {
		t.Fatal("invalid DER accepted")
	}
	if restored.Domain() != "spatie.be" {
		t.Fatal("failed unmarshal replaced receiver")
	}
	for _, extension := range []string{"pem", "der"} {
		path := filepath.Join(t.TempDir(), "certificate."+extension)
		content := c.DER()
		if extension == "pem" {
			content = c.PEM()
		}
		if err := os.WriteFile(path, content, 0600); err != nil {
			t.Fatal(err)
		}
		loaded, err := sslcertificate.FromFile(path)
		if err != nil || !bytes.Equal(loaded.DER(), c.DER()) {
			t.Fatalf("file roundtrip: %v", err)
		}
	}
	if _, err := sslcertificate.FromPEM([]byte("garbage")); !errors.Is(err, sslcertificate.ErrNoCertificate) {
		t.Fatal(err)
	}
	if _, err := sslcertificate.FromDER(append(c.DER(), 0)); err == nil {
		t.Fatal("trailing DER accepted")
	}
}

func TestPHPFixture(t *testing.T) {
	c, err := sslcertificate.FromFile("testdata/spatieCertificate.pem")
	if err != nil {
		t.Fatal(err)
	}
	if c.Domain() != "analytics.spatie.be" || c.Issuer() != "Let's Encrypt Authority X3" || c.Organization() != "Let's Encrypt" || c.PublicKeySize() != 4096 || c.PublicKeyAlgorithm() != "RSA" {
		t.Fatal("PHP fixture mismatch")
	}
	if c.Fingerprint() != "c02ca600c6e15026db5a5e3fe543f8e590e6c10a" || c.FingerprintSHA256() != "cc376a127fb9f9444e64b69038a6ca43503a43a1e085e508d939adbf1bfd17ce" {
		t.Fatal("fingerprints differ from OpenSSL")
	}
	knownOID, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1})
	unknownOID, _ := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 99})
	unknown, err := sslcertificate.FromDER(bytes.Replace(c.DER(), knownOID, unknownOID, 1))
	if err != nil {
		t.Fatal(err)
	}
	if unknown.PublicKeyAlgorithm() != "Unknown" || unknown.PublicKeySize() != 0 {
		t.Fatal("unknown key algorithm must remain queryable")
	}
}

func ExampleFromFile() {
	certificate, err := sslcertificate.FromFile("testdata/spatieCertificate.pem")
	if err != nil {
		panic(err)
	}
	fmt.Println(certificate.Domain())
	fmt.Println(certificate.AppliesToURL("https://analytics.spatie.be"))
	// Output:
	// analytics.spatie.be
	// true
}

func TestParseURL(t *testing.T) {
	for input, want := range map[string]sslcertificate.URL{
		"spatie.be":                         {HostName: "spatie.be", Port: 443},
		"http://SPATIE.be/path":             {HostName: "spatie.be", Port: 443},
		"ssl://spatie.be:8443/path":         {HostName: "spatie.be", Port: 8443, ExplicitPort: true},
		"https://www.hüpfburg.de/long/path": {HostName: "www.xn--hpfburg-n2a.de", Port: 443},
		"[::1]:8443":                        {HostName: "::1", Port: 8443, ExplicitPort: true},
		"::1":                               {HostName: "::1", Port: 443},
	} {
		got, err := sslcertificate.ParseURL(input)
		if err != nil || got != want {
			t.Errorf("ParseURL(%q) = %+v, %v, want %+v", input, got, err, want)
		}
	}
	for _, input := range []string{"", "https://", "a b", "ftp://spatie.be", "https://user:pass@spatie.be", "a:0", "a:65536", "a:", "a:bad", "a..b", "-a.test", "[not-an-ip]"} {
		if _, err := sslcertificate.ParseURL(input); !errors.Is(err, sslcertificate.ErrInvalidURL) {
			t.Errorf("ParseURL(%q) err = %v", input, err)
		}
	}
}
