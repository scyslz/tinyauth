package utils

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/weppos/publicsuffix-go/publicsuffix"
	"golang.org/x/net/idna"
)

var (
	ErrEmptyURL = fmt.Errorf("invalid url")
)

func SafeParseAppURL(str string) (string, error) {
	if strings.TrimSpace(str) == "" {
		return "", ErrEmptyURL
	}

	u, err := url.Parse(str)

	if err != nil {
		return "", fmt.Errorf("invalid url: %w", err)
	}

	if u.Host == "" ||
		(u.Scheme != "http" &&
			u.Scheme != "https") {
		return "", fmt.Errorf("invalid url, must be in format https(s)://host")
	}

	hostname := strings.ToLower(u.Hostname())
	hostname = strings.TrimSuffix(hostname, ".")

	if netIP := net.ParseIP(hostname); netIP != nil {
		return "", fmt.Errorf("ip addresses not allowed")
	}

	i := idna.New(
		idna.MapForLookup(),
		idna.Transitional(false),
		idna.BidiRule(),
		idna.StrictDomainName(false),
		idna.CheckHyphens(true),
		idna.CheckJoiners(false),
	)

	hostname, err = i.ToASCII(hostname)

	if err != nil {
		return "", fmt.Errorf("failed to convert hostname to ascii: %w", err)
	}

	appURL := fmt.Sprintf("%s://%s", u.Scheme, hostname)

	if u.Port() != "" {
		appURL += ":" + u.Port()
	}

	return appURL, nil
}

// GetCookieDomain parses the app URL and returns the domain value to use for cookies.
// When auth for subdomains is enabled, it strips the leftmost label
// GetCookieDomain assumes the app URL is first parsed with SafeParseAppURL
// (e.g. sub1.sub2.domain.com -> sub2.domain.com), otherwise it returns the full hostname.
func GetCookieDomain(appUrl string, subdomainsEnabled bool) (string, error) {
	u, err := url.Parse(appUrl)

	if err != nil {
		return "", fmt.Errorf("invalid app url: %w", err)
	}

	hostname := strings.ToLower(u.Hostname())

	parts := strings.Split(hostname, ".")

	if len(parts) < 2 {
		return "", fmt.Errorf("invalid app url, must be in format subdomain.domain.tld or domain.tld")
	}

	if !subdomainsEnabled || len(parts) == 2 {
		_, err = publicsuffix.DomainFromListWithOptions(publicsuffix.DefaultList, hostname, nil)

		if err != nil {
			return "", fmt.Errorf("domain in public suffix list, cannot set cookies: %w", err)
		}

		return hostname, nil
	}

	domain := strings.Join(parts[1:], ".")

	_, err = publicsuffix.DomainFromListWithOptions(publicsuffix.DefaultList, domain, nil)

	if err != nil {
		return "", fmt.Errorf("domain in public suffix list, cannot set cookies: %w", err)
	}

	return domain, nil
}

// IsAllowedRedirect reports whether redirectURI is permitted by one of the
// configured allowed redirect URLs (scheme and effective port must match).
//
// An entry covers its own hostname and all of its subdomains, with a dot
// boundary: https://app.b.com allows app.b.com and *.app.b.com but never
// evilapp.b.com or app.b.com.evil.com. Entries in allowed are trusted admin
// configuration, so IPs are permitted there.
func IsAllowedRedirect(redirectURI string, allowed []string) bool {
	u, err := url.Parse(redirectURI)

	if err != nil || u.Host == "" || u.User != nil {
		return false
	}

	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}

	hostname := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	port := effectivePort(u)

	for _, candidate := range allowed {
		au, err := url.Parse(candidate)

		if err != nil || au.Host == "" || au.User != nil {
			continue
		}

		if au.Scheme != u.Scheme || effectivePort(au) != port {
			continue
		}

		allowedHost := strings.ToLower(strings.TrimSuffix(au.Hostname(), "."))

		if hostname == allowedHost || strings.HasSuffix(hostname, "."+allowedHost) {
			return true
		}
	}

	return false
}

// ExtractRegistrableDomain returns the registrable domain (eTLD+1) of a
// hostname using the public suffix list. It is used to decide whether two
// hosts share a parent domain and therefore can share a cookie.
func ExtractRegistrableDomain(hostname string) (string, error) {
	hostname = strings.ToLower(strings.TrimSuffix(hostname, "."))

	if net.ParseIP(hostname) != nil {
		return "", fmt.Errorf("ip addresses are not supported")
	}

	domain, err := publicsuffix.DomainFromListWithOptions(publicsuffix.DefaultList, hostname, nil)
	if err != nil {
		return "", fmt.Errorf("could not determine registrable domain: %w", err)
	}

	return strings.ToLower(domain), nil
}

// SameRegistrableDomain reports whether two URLs share the same registrable
// domain (eTLD+1). Hosts that differ only by subdomain return true.
func SameRegistrableDomain(a, b string) bool {
	au, err := url.Parse(a)

	if err != nil || au.Host == "" {
		return false
	}

	bu, err := url.Parse(b)

	if err != nil || bu.Host == "" {
		return false
	}

	ad, err := ExtractRegistrableDomain(au.Hostname())

	if err != nil {
		return false
	}

	bd, err := ExtractRegistrableDomain(bu.Hostname())

	if err != nil {
		return false
	}

	return ad == bd
}

// FindEntryForDomain returns the first configured auth entry whose registrable
// domain matches the target URL's registrable domain.
func FindEntryForDomain(target string, entries []string) (string, bool) {
	targetURL, err := url.Parse(target)

	if err != nil || targetURL.Host == "" {
		return "", false
	}

	targetDomain, err := ExtractRegistrableDomain(targetURL.Hostname())

	if err != nil {
		return "", false
	}

	for _, entry := range entries {
		entryURL, err := url.Parse(entry)

		if err != nil || entryURL.Host == "" {
			continue
		}

		entryDomain, err := ExtractRegistrableDomain(entryURL.Hostname())

		if err != nil {
			continue
		}

		if entryDomain == targetDomain {
			return entry, true
		}
	}

	return "", false
}

func effectivePort(u *url.URL) string {
	if u.Port() != "" {
		return u.Port()
	}

	if u.Scheme == "https" {
		return "443"
	}

	return "80"
}

func ParseFileToLine(content string) string {
	lines := strings.Split(content, "\n")
	users := make([]string, 0)

	for _, line := range lines {
		if strings.TrimSpace(line) == "" {
			continue
		}
		users = append(users, strings.TrimSpace(line))
	}

	return strings.Join(users, ",")
}

func Filter[T any](slice []T, test func(T) bool) (res []T) {
	res = make([]T, 0)
	for _, value := range slice {
		if test(value) {
			res = append(res, value)
		}
	}
	return res
}
