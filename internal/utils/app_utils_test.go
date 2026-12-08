package utils_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/tinyauthapp/tinyauth/internal/utils"
)

func TestSafeParseAPPURL(t *testing.T) {
	// Normal app url
	appURL := "http://sub.tinyauth.app"
	expected := "http://sub.tinyauth.app"
	result, err := utils.SafeParseAppURL(appURL)
	assert.NoError(t, err)
	assert.Equal(t, expected, result)

	// Strip path
	appURL = "http://sub.tinyauth.app/path"
	expected = "http://sub.tinyauth.app"
	result, err = utils.SafeParseAppURL(appURL)
	assert.NoError(t, err)
	assert.Equal(t, expected, result)

	// Preserve port
	appURL = "http://sub.tinyauth.app:8080"
	expected = "http://sub.tinyauth.app:8080"
	result, err = utils.SafeParseAppURL(appURL)
	assert.NoError(t, err)
	assert.Equal(t, expected, result)

	// Remove trailing dot
	appURL = "http://sub.tinyauth.app."
	expected = "http://sub.tinyauth.app"
	result, err = utils.SafeParseAppURL(appURL)
	assert.NoError(t, err)
	assert.Equal(t, expected, result)

	// Convert to ascii
	appURL = "http://bücher.example.com"
	expected = "http://xn--bcher-kva.example.com"
	result, err = utils.SafeParseAppURL(appURL)
	assert.NoError(t, err)
	assert.Equal(t, expected, result)

	// Underscores
	appURL = "http://sub_tinyauth.app"
	expected = "http://sub_tinyauth.app"
	result, err = utils.SafeParseAppURL(appURL)
	assert.NoError(t, err)
	assert.Equal(t, expected, result)

	// Lowercase
	appURL = "HTTP://SUb.tinyAUth.aPP"
	expected = "http://sub.tinyauth.app"
	result, err = utils.SafeParseAppURL(appURL)
	assert.NoError(t, err)
	assert.Equal(t, expected, result)

	// Empty string
	appURL = ""
	_, err = utils.SafeParseAppURL(appURL)
	assert.ErrorIs(t, err, utils.ErrEmptyURL)

	// Invalid URL
	appURL = "invalidurl"
	_, err = utils.SafeParseAppURL(appURL)
	assert.ErrorContains(t, err, "invalid url")

	// Non http or https URL
	appURL = "ftp://sub.tinyauth.app"
	_, err = utils.SafeParseAppURL(appURL)
	assert.ErrorContains(t, err, "invalid url")

	// Invalid punycode
	appURL = "http://xn--h-kva.example.com"
	_, err = utils.SafeParseAppURL(appURL)
	assert.ErrorContains(t, err, "failed to convert hostname to ascii")

	// IP address
	appURL = "http://10.10.10.10"
	_, err = utils.SafeParseAppURL(appURL)
	assert.ErrorContains(t, err, "ip addresses not allowed")

	// IPv6 address
	appURL = "http://[::1]:8080"
	_, err = utils.SafeParseAppURL(appURL)
	assert.ErrorContains(t, err, "ip addresses not allowed")

	// Invalid URL
	appURL = "://"
	_, err = utils.SafeParseAppURL(appURL)
	assert.ErrorContains(t, err, "invalid url")
}

func TestGetCookieDomain(t *testing.T) {
	// Normal case
	domain := "http://sub.tinyauth.app"
	expected := "tinyauth.app"
	result, err := utils.GetCookieDomain(domain, true)
	assert.NoError(t, err)
	assert.Equal(t, expected, result)

	// Domain with multiple subdomains
	domain = "http://b.c.tinyauth.app"
	expected = "c.tinyauth.app"
	result, err = utils.GetCookieDomain(domain, true)
	assert.NoError(t, err)
	assert.Equal(t, expected, result)

	// Invalid domain (only TLD)
	domain = "com"
	_, err = utils.GetCookieDomain(domain, true)
	assert.EqualError(t, err, "invalid app url, must be in format subdomain.domain.tld or domain.tld")

	// Invalid URL
	domain = "http://[::1]:namedport"
	_, err = utils.GetCookieDomain(domain, true)
	assert.ErrorContains(t, err, "parse \"http://[::1]:namedport\": invalid port \":namedport\" after host")

	// URL with scheme and path
	domain = "https://sub.tinyauth.app/path"
	expected = "tinyauth.app"
	result, err = utils.GetCookieDomain(domain, true)
	assert.NoError(t, err)
	assert.Equal(t, expected, result)

	// URL with port
	domain = "http://sub.tinyauth.app:8080"
	expected = "tinyauth.app"
	result, err = utils.GetCookieDomain(domain, true)
	assert.NoError(t, err)
	assert.Equal(t, expected, result)

	// Domain managed by ICANN
	domain = "http://example.co.uk"
	_, err = utils.GetCookieDomain(domain, true)
	assert.ErrorContains(t, err, "domain in public suffix list, cannot set cookies")

	// Domain managed by ICANN without subdomain
	domain = "http://co.uk"
	_, err = utils.GetCookieDomain(domain, true)
	assert.ErrorContains(t, err, "domain in public suffix list, cannot set cookies")

	// Domain without subdomain
	domain = "http://tinyauth.app"
	expected = "tinyauth.app"
	result, err = utils.GetCookieDomain(domain, true)
	assert.NoError(t, err)
	assert.Equal(t, expected, result)

	// Case insensitivity
	domain = "http://Sub.Tinyauth.App"
	expected = "tinyauth.app"
	result, err = utils.GetCookieDomain(domain, true)
	assert.NoError(t, err)
	assert.Equal(t, expected, result)

	// Subdomains disabled
	domain = "http://sub.tinyauth.app"
	expected = "sub.tinyauth.app"
	result, err = utils.GetCookieDomain(domain, false)
	assert.NoError(t, err)
	assert.Equal(t, expected, result)
}

func TestIsAllowedRedirect(t *testing.T) {
	allowed := []string{
		"https://app.a.com",
		"https://app.b.com:8443",
		"http://localhost:3000",
	}

	testCases := []struct {
		description string
		redirectURI string
		expected    bool
	}{
		{
			description: "exact configured URL",
			redirectURI: "https://app.a.com",
			expected:    true,
		},
		{
			description: "configured URL with matching implicit port",
			redirectURI: "https://app.a.com:443",
			expected:    true,
		},
		{
			description: "configured URL with explicit non-default port",
			redirectURI: "https://app.b.com:8443",
			expected:    true,
		},
		{
			description: "case insensitive hostname",
			redirectURI: "https://APP.A.COM",
			expected:    true,
		},
		{
			description: "trailing dot in hostname",
			redirectURI: "https://app.a.com.",
			expected:    true,
		},
		{
			description: "subdomain of configured entry is allowed",
			redirectURI: "https://deep.app.a.com",
			expected:    true,
		},
		{
			description: "suffix attack is not allowed",
			redirectURI: "https://app.a.com.evil.com",
			expected:    false,
		},
		{
			description: "prefix-like sibling is not allowed",
			redirectURI: "https://evilapp.a.com",
			expected:    false,
		},
		{
			description: "scheme mismatch is not allowed",
			redirectURI: "http://app.a.com",
			expected:    false,
		},
		{
			description: "port mismatch is not allowed",
			redirectURI: "https://app.b.com",
			expected:    false,
		},
		{
			description: "userinfo trick is not allowed",
			redirectURI: "https://app.a.com@evil.com",
			expected:    false,
		},
		{
			description: "unconfigured root domain is not allowed",
			redirectURI: "https://a.com",
			expected:    false,
		},
		{
			description: "javascript scheme is not allowed",
			redirectURI: "javascript:alert(1)",
			expected:    false,
		},
		{
			description: "empty redirect URI",
			redirectURI: "",
			expected:    false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			assert.Equal(t, tc.expected, utils.IsAllowedRedirect(tc.redirectURI, allowed))
		})
	}

	t.Run("empty allow list rejects everything", func(t *testing.T) {
		assert.False(t, utils.IsAllowedRedirect("https://app.a.com", nil))
	})
}

func TestExtractRegistrableDomain(t *testing.T) {
	testCases := []struct {
		description string
		hostname    string
		expected    string
		expectError bool
	}{
		{description: "subdomain", hostname: "app.a.com", expected: "a.com"},
		{description: "deep subdomain", hostname: "deep.app.a.com", expected: "a.com"},
		{description: "registrable domain", hostname: "a.com", expected: "a.com"},
		{description: "two-level suffix", hostname: "app.a.co.uk", expected: "a.co.uk"},
		{description: "case insensitive", hostname: "APP.A.COM", expected: "a.com"},
		{description: "trailing dot", hostname: "app.a.com.", expected: "a.com"},
		{description: "ip address", hostname: "10.0.0.1", expectError: true},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			result, err := utils.ExtractRegistrableDomain(tc.hostname)

			if tc.expectError {
				assert.Error(t, err)
				return
			}

			assert.NoError(t, err)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestSameRegistrableDomain(t *testing.T) {
	testCases := []struct {
		description string
		a           string
		b           string
		expected    bool
	}{
		{description: "same parent domain", a: "https://app.a.com", b: "https://auth.a.com", expected: true},
		{description: "deep subdomain", a: "https://deep.app.a.com", b: "https://a.com", expected: true},
		{description: "different domains", a: "https://app.a.com", b: "https://app.b.com", expected: false},
		{description: "suffix trick", a: "https://a.com.evil.com", b: "https://a.com", expected: false},
		{description: "invalid url", a: "not-a-url", b: "https://a.com", expected: false},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			assert.Equal(t, tc.expected, utils.SameRegistrableDomain(tc.a, tc.b))
		})
	}
}

func TestFindEntryForDomain(t *testing.T) {
	entries := []string{"https://auth.a.com", "https://auth.b.com"}

	testCases := []struct {
		description string
		target      string
		expected    string
		found       bool
	}{
		{description: "matches b.com", target: "https://app.b.com", expected: "https://auth.b.com", found: true},
		{description: "matches a.com", target: "https://deep.app.a.com", expected: "https://auth.a.com", found: true},
		{description: "no match", target: "https://app.c.com", expected: "", found: false},
		{description: "invalid target", target: "not-a-url", expected: "", found: false},
	}

	for _, tc := range testCases {
		t.Run(tc.description, func(t *testing.T) {
			entry, found := utils.FindEntryForDomain(tc.target, entries)
			assert.Equal(t, tc.found, found)
			assert.Equal(t, tc.expected, entry)
		})
	}
}

func TestParseFileToLine(t *testing.T) {
	// Normal case
	content := "user1\nuser2\nuser3"
	expected := "user1,user2,user3"
	result := utils.ParseFileToLine(content)
	assert.Equal(t, expected, result)

	// Case with empty lines and spaces
	content = " user1 \n\n user2 \n user3 \n"
	expected = "user1,user2,user3"
	result = utils.ParseFileToLine(content)
	assert.Equal(t, expected, result)

	// Case with only empty lines
	content = "\n\n\n"
	expected = ""
	result = utils.ParseFileToLine(content)
	assert.Equal(t, expected, result)

	// Case with single user
	content = "singleuser"
	expected = "singleuser"
	result = utils.ParseFileToLine(content)
	assert.Equal(t, expected, result)

	// Case with trailing newline
	content = "user1\nuser2\n"
	expected = "user1,user2"
	result = utils.ParseFileToLine(content)
	assert.Equal(t, expected, result)
}

func TestFilter(t *testing.T) {
	// Normal case
	slice := []int{1, 2, 3, 4, 5}
	testFunc := func(n int) bool { return n%2 == 0 }
	expected := []int{2, 4}
	result := utils.Filter(slice, testFunc)
	assert.Equal(t, expected, result)

	// Case with no matches
	slice = []int{1, 3, 5}
	testFunc = func(n int) bool { return n%2 == 0 }
	expected = []int{}
	result = utils.Filter(slice, testFunc)
	assert.Equal(t, expected, result)

	// Case with all matches
	slice = []int{2, 4, 6}
	testFunc = func(n int) bool { return n%2 == 0 }
	expected = []int{2, 4, 6}
	result = utils.Filter(slice, testFunc)
	assert.Equal(t, expected, result)

	// Case with empty slice
	slice = []int{}
	testFunc = func(n int) bool { return n%2 == 0 }
	expected = []int{}
	result = utils.Filter(slice, testFunc)
	assert.Equal(t, expected, result)

	// Case with different type (string)
	sliceStr := []string{"apple", "banana", "cherry"}
	testFuncStr := func(s string) bool { return len(s) > 5 }
	expectedStr := []string{"banana", "cherry"}
	resultStr := utils.Filter(sliceStr, testFuncStr)
	assert.Equal(t, expectedStr, resultStr)
}
