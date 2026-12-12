// ABOUTME: S9 URL policy: https only, with an opt-in allowance for plain http
// ABOUTME: to loopback hosts. Shared by config validation and the token envelope.

package config

import (
	"fmt"
	"net/url"
)

// loopbackHosts are the only hosts plain http may reach, and only with the
// explicit allow_insecure_loopback opt-in.
var loopbackHosts = map[string]bool{"127.0.0.1": true, "localhost": true, "::1": true}

// CheckURL validates raw as an absolute https URL with a host and no userinfo,
// query or fragment. With allowLoopback, http is also accepted when the host
// is 127.0.0.1, localhost or [::1]. field names the key in errors.
func CheckURL(field, raw string, allowLoopback bool) error {
	if raw == "" {
		return fmt.Errorf("%w: %s is required", ErrInvalid, field)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: %s is not a valid URL", ErrInvalid, field)
	}
	if u.Host == "" || u.Hostname() == "" {
		return fmt.Errorf("%w: %s must be an absolute URL with a host", ErrInvalid, field)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" {
		return fmt.Errorf("%w: %s must not contain userinfo, a query or a fragment", ErrInvalid, field)
	}
	switch {
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && allowLoopback && loopbackHosts[u.Hostname()]:
		return nil
	case u.Scheme == "http" && loopbackHosts[u.Hostname()]:
		return fmt.Errorf("%w: %s uses http; loopback http needs allow_insecure_loopback: true", ErrInsecureURL, field)
	default:
		return fmt.Errorf("%w: %s must use https", ErrInsecureURL, field)
	}
}
