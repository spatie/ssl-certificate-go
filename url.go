package sslcertificate

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
)

// ErrInvalidURL means a host, scheme or port could not be validated.
var ErrInvalidURL = errors.New("invalid certificate URL")

// URL is a normalized host and TLS port. An omitted port defaults to 443,
// including for http URLs. ExplicitPort distinguishes a URL override.
type URL struct {
	HostName     string
	Port         int
	ExplicitPort bool
}

// ParseURL accepts bare names, IP addresses, host:port and http, https or ssl
// URLs. It ignores paths and normalizes international domain names to ASCII.
func ParseURL(input string) (URL, error) {
	invalid := func() (URL, error) { return URL{}, fmt.Errorf("%w: %q", ErrInvalidURL, input) }
	if input == "" || strings.ContainsFunc(input, unicode.IsSpace) {
		return invalid()
	}
	if net.ParseIP(input) != nil {
		return URL{HostName: net.ParseIP(input).String(), Port: 443}, nil
	}
	value := input
	if !strings.Contains(value, "://") {
		value = "https://" + value
	}
	u, err := url.Parse(value)
	if err != nil || u.User != nil || u.Opaque != "" {
		return invalid()
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "ssl":
	default:
		return invalid()
	}
	host := u.Hostname()
	if host == "" {
		return invalid()
	}
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	} else {
		host, err = idna.Lookup.ToASCII(host)
		if err != nil || len(host) > 253 {
			return invalid()
		}
		host = strings.ToLower(host)
		for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
			if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return invalid()
			}
			for _, r := range label {
				if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
					return invalid()
				}
			}
		}
	}
	port := 443
	explicit := u.Port() != ""
	if explicit {
		port, err = strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return invalid()
		}
	}
	if strings.HasSuffix(u.Host, ":") {
		return invalid()
	}
	return URL{host, port, explicit}, nil
}
