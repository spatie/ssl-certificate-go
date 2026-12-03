// Package sslcertificate queries X.509 metadata and downloads TLS certificates.
// Metadata validity checks do not establish trust. Downloads verify trust and
// hostnames by default.
package sslcertificate

import (
	"bytes"
	//lint:ignore SA1019 DSA is needed to inspect legacy certificates, not generate keys.
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"
)

// ErrNoCertificate means the input contains no PEM certificate.
var ErrNoCertificate = errors.New("no certificate found")

// Certificate holds a parsed certificate and its optional peer socket address.
// Construct it with FromPEM, FromDER, FromFile, FromProperties or ForHost.
// Query methods may be called concurrently. Do not unmarshal into it concurrently.
type Certificate struct {
	parsed        *x509.Certificate
	remoteAddress string
}

// Properties is the lossless storage format. DER is base64-encoded in JSON.
// It is not compatible with PHP's OpenSSL array or serialized object format.
type Properties struct {
	DER           []byte `json:"der"`
	RemoteAddress string `json:"remote_address,omitempty"`
}

// FromFile loads the first PEM certificate or a single DER certificate.
func FromFile(path string) (*Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read certificate: %w", err)
	}
	if bytes.Contains(data, []byte("-----BEGIN CERTIFICATE-----")) {
		return FromPEM(data)
	}
	return FromDER(data)
}

// FromPEM loads the first CERTIFICATE block, ignoring other PEM block types.
func FromPEM(data []byte) (*Certificate, error) {
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			return nil, ErrNoCertificate
		}
		if block.Type == "CERTIFICATE" {
			return FromDER(block.Bytes)
		}
		data = rest
	}
}

// FromDER parses one certificate, rejecting trailing data and owning a copy.
func FromDER(der []byte) (*Certificate, error) {
	parsed, err := x509.ParseCertificate(bytes.Clone(der))
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	return &Certificate{parsed: parsed}, nil
}

// FromProperties reconstructs a certificate by parsing the original DER again.
func FromProperties(properties Properties) (*Certificate, error) {
	c, err := FromDER(properties.DER)
	if err != nil {
		return nil, err
	}
	c.remoteAddress = properties.RemoteAddress
	return c, nil
}

// Properties returns an independent copy suitable for storage.
func (c *Certificate) Properties() Properties { return Properties{c.DER(), c.remoteAddress} }

// DER returns a copy of the original certificate.
func (c *Certificate) DER() []byte { return bytes.Clone(c.parsed.Raw) }

// DERToPEM wraps bytes in a PEM certificate envelope without validating them.
func DERToPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// PEM returns the original certificate in PEM format.
func (c *Certificate) PEM() []byte { return DERToPEM(c.parsed.Raw) }

// RawCertificateFields returns independent Go-native metadata including extensions.
func (c *Certificate) RawCertificateFields() *x509.Certificate {
	parsed, _ := x509.ParseCertificate(c.DER())
	return parsed
}

// RawCertificateFieldsJSON encodes Go-native metadata, not PHP OpenSSL fields.
func (c *Certificate) RawCertificateFieldsJSON() ([]byte, error) { return json.Marshal(c.parsed) }

// String returns the metadata as JSON.
func (c *Certificate) String() string { data, _ := c.RawCertificateFieldsJSON(); return string(data) }

// Hash is an MD5 identifier of the metadata JSON, not a security digest.
func (c *Certificate) Hash() string {
	sum := md5.Sum([]byte(c.String()))
	return hex.EncodeToString(sum[:])
}

// MarshalJSON stores lossless DER and the peer address rather than cached fields.
func (c Certificate) MarshalJSON() ([]byte, error) { return json.Marshal(c.Properties()) }

// UnmarshalJSON parses DER and only replaces the receiver on success.
func (c *Certificate) UnmarshalJSON(data []byte) error {
	var properties Properties
	if err := json.Unmarshal(data, &properties); err != nil {
		return err
	}
	parsed, err := FromProperties(properties)
	if err != nil {
		return err
	}
	*c = *parsed
	return nil
}

// Issuer returns the issuer common name.
func (c *Certificate) Issuer() string { return c.parsed.Issuer.CommonName }

// Domain returns the first subject common name, even when SANs exist.
func (c *Certificate) Domain() string {
	for _, attribute := range c.parsed.Subject.Names {
		if attribute.Type.Equal(asn1.ObjectIdentifier{2, 5, 4, 3}) {
			value, _ := attribute.Value.(string)
			return value
		}
	}
	return ""
}

// SerialNumber returns the decimal serial number.
func (c *Certificate) SerialNumber() string { return c.parsed.SerialNumber.String() }

// Organization returns the first issuer organization, or an empty string.
func (c *Certificate) Organization() string { return first(c.parsed.Issuer.Organization) }

// SubjectOrganization returns the first subject organization, or an empty string.
func (c *Certificate) SubjectOrganization() string { return first(c.parsed.Subject.Organization) }
func first(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

// SignatureAlgorithm returns Go's algorithm name, such as SHA256-RSA.
func (c *Certificate) SignatureAlgorithm() string { return c.parsed.SignatureAlgorithm.String() }

// PublicKeyAlgorithm returns RSA, DSA, EC, Ed25519 or Unknown.
func (c *Certificate) PublicKeyAlgorithm() string {
	if c.parsed.PublicKeyAlgorithm == x509.ECDSA {
		return "EC"
	}
	if c.parsed.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		return "Unknown"
	}
	return c.parsed.PublicKeyAlgorithm.String()
}

// PublicKeySize returns the public key size in bits, or zero for unknown keys.
func (c *Certificate) PublicKeySize() int {
	switch key := c.parsed.PublicKey.(type) {
	case *rsa.PublicKey:
		return key.N.BitLen()
	case *ecdsa.PublicKey:
		return key.Curve.Params().BitSize
	case *dsa.PublicKey:
		return key.P.BitLen()
	case ed25519.PublicKey:
		return len(key) * 8
	default:
		return 0
	}
}

// Fingerprint returns the lowercase SHA-1 digest. Not for authentication.
func (c *Certificate) Fingerprint() string {
	sum := sha1.Sum(c.parsed.Raw)
	return hex.EncodeToString(sum[:])
}

// FingerprintSHA256 returns the lowercase SHA-256 digest without separators.
func (c *Certificate) FingerprintSHA256() string {
	sum := sha256.Sum256(c.parsed.Raw)
	return hex.EncodeToString(sum[:])
}

// AdditionalDomains returns DNS, IP, email and URI SANs in certificate order.
// IP, email and URI entries have IP Address:, email: and URI: prefixes.
func (c *Certificate) AdditionalDomains() []string {
	var names []string
	for _, extension := range c.parsed.Extensions {
		if !extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			continue
		}
		var sequence asn1.RawValue
		_, _ = asn1.Unmarshal(extension.Value, &sequence)
		for data := sequence.Bytes; len(data) > 0; {
			var name asn1.RawValue
			rest, err := asn1.Unmarshal(data, &name)
			if err != nil {
				break
			}
			data = rest
			if name.Class != asn1.ClassContextSpecific {
				continue
			}
			switch name.Tag {
			case 1:
				names = append(names, "email:"+string(name.Bytes))
			case 2:
				names = append(names, string(name.Bytes))
			case 6:
				names = append(names, "URI:"+string(name.Bytes))
			case 7:
				names = append(names, "IP Address:"+net.IP(name.Bytes).String())
			}
		}
	}
	return names
}

// Domains returns unique alternative names followed by the common name.
func (c *Certificate) Domains() []string {
	var result []string
	seen := make(map[string]bool)
	for _, name := range append(c.AdditionalDomains(), c.Domain()) {
		if name != "" && !seen[name] {
			result = append(result, name)
			seen[name] = true
		}
	}
	return result
}

// AppliesToURL checks case-insensitive name coverage without checking dates or
// trust. Unlike TLS verification it includes the common name alongside SANs.
// Wildcards match one DNS label, never an IP address or the root domain.
func (c *Certificate) AppliesToURL(input string) bool {
	host := input
	if net.ParseIP(host) == nil {
		u, err := ParseURL(input)
		if err != nil {
			return false
		}
		host = u.HostName
	}
	hostIP := net.ParseIP(host)
	for _, name := range c.Domains() {
		name = strings.TrimPrefix(strings.ToLower(name), "ip address:")
		if ip := net.ParseIP(name); ip != nil {
			if hostIP != nil && ip.Equal(hostIP) {
				return true
			}
			continue
		}
		if hostIP != nil || strings.ContainsAny(name, ":@") {
			continue
		}
		if host == name {
			return true
		}
		if strings.HasPrefix(name, "*.") {
			suffix := name[1:]
			if strings.HasSuffix(host, suffix) {
				prefix := strings.TrimSuffix(host, suffix)
				if prefix != "" && !strings.Contains(prefix, ".") {
					return true
				}
			}
		}
	}
	return false
}

// ContainsDomain checks case-sensitive literal membership, including subdomains
// of an entry. It treats * literally and is not TLS hostname verification.
func (c *Certificate) ContainsDomain(domain string) bool {
	for _, name := range c.Domains() {
		if domain == name || strings.HasSuffix(domain, "."+name) {
			return true
		}
	}
	return false
}

// ValidFromDate returns the inclusive start of validity in UTC.
func (c *Certificate) ValidFromDate() time.Time { return c.parsed.NotBefore.UTC() }

// ExpirationDate returns the inclusive end of validity in UTC.
func (c *Certificate) ExpirationDate() time.Time { return c.parsed.NotAfter.UTC() }

// LifespanInDays returns whole 24-hour days, truncating toward zero.
func (c *Certificate) LifespanInDays() int {
	return wholeDaysBetween(c.parsed.NotBefore, c.parsed.NotAfter)
}

// IsExpired reports whether expiration is strictly before now.
func (c *Certificate) IsExpired() bool { return c.IsExpiredAt(time.Now()) }

// IsExpiredAt is the deterministic version of IsExpired.
func (c *Certificate) IsExpiredAt(now time.Time) bool { return c.parsed.NotAfter.Before(now) }

// IsValid checks current dates and, if nonempty, URL coverage. It does not verify trust.
func (c *Certificate) IsValid(url string) bool { return c.IsValidAt(time.Now(), url) }

// IsValidAt checks inclusive validity boundaries and optional URL coverage.
func (c *Certificate) IsValidAt(now time.Time, url string) bool {
	return !now.Before(c.parsed.NotBefore) && !now.After(c.parsed.NotAfter) && (url == "" || c.AppliesToURL(url))
}

// IsValidUntil checks current validity and requires expiration strictly after date.
func (c *Certificate) IsValidUntil(date time.Time, url string) bool {
	return c.IsValidUntilAt(time.Now(), date, url)
}

// IsValidUntilAt is the deterministic version of IsValidUntil.
func (c *Certificate) IsValidUntilAt(now, date time.Time, url string) bool {
	return c.parsed.NotAfter.After(date) && c.IsValidAt(now, url)
}

// DaysUntilExpirationDate returns signed whole days from now to expiration.
func (c *Certificate) DaysUntilExpirationDate() int { return c.DaysUntilExpirationDateAt(time.Now()) }

// DaysUntilExpirationDateAt truncates signed 24-hour days toward zero.
func (c *Certificate) DaysUntilExpirationDateAt(now time.Time) int {
	return wholeDaysBetween(now, c.parsed.NotAfter)
}

func wholeDaysBetween(start, end time.Time) int {
	// time.Duration saturates at about 292 years, shorter than X.509 validity.
	seconds := end.Unix() - start.Unix()
	if seconds > 0 && end.Nanosecond() < start.Nanosecond() {
		seconds--
	} else if seconds < 0 && end.Nanosecond() > start.Nanosecond() {
		seconds++
	}
	return int(seconds / 86400)
}

// IsSelfSigned compares issuer and subject common names, as PHP does.
// This is a heuristic, not signature verification.
func (c *Certificate) IsSelfSigned() bool { return c.Issuer() == c.Domain() }

// UsesSHA1Hash checks the certificate signature algorithm, not its fingerprint.
func (c *Certificate) UsesSHA1Hash() bool {
	switch c.parsed.SignatureAlgorithm {
	case x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return true
	}
	return false
}

// IsPreCertificate checks for the certificate transparency poison extension.
func (c *Certificate) IsPreCertificate() bool {
	for _, extension := range c.parsed.Extensions {
		if extension.Id.Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 11129, 2, 4, 3}) {
			return true
		}
	}
	return false
}

// RemoteAddress returns the peer socket address, or an empty string for local input.
func (c *Certificate) RemoteAddress() string { return c.remoteAddress }
