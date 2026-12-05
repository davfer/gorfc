package client

import (
	"fmt"
	"regexp"
	"sync"
)

// RedirectURIValidator defines the strategy for validating a requested redirect_uri
// against an OAuth 2.0 Client.
// Callers may inject custom implementations or select one of the built-in validators:
//   - StrictRedirectURIValidator (default, RFC 6749 Section 3.1.2.3 & RFC 9700 Section 2.1)
//   - RegexRedirectURIValidator (anchored regular expression matching)
//   - AllOpenRedirectURIValidator (permissive opt-in validator for development/testing)
//
// Reference: RFC 6749, Section 3.1.2 & Section 10.6
type RedirectURIValidator interface {
	ValidateRedirectURI(c Client, redirectURI string) bool
}

// RedirectURIValidatorFunc is a function adapter implementing RedirectURIValidator.
type RedirectURIValidatorFunc func(c Client, redirectURI string) bool

// ValidateRedirectURI invokes the underlying function.
func (f RedirectURIValidatorFunc) ValidateRedirectURI(c Client, redirectURI string) bool {
	return f(c, redirectURI)
}

// DefaultRedirectURIValidator is the package-level default RedirectURIValidator used by
// ValidateRedirectURI and authorization handlers when no custom validator is injected.
// It defaults to StrictRedirectURIValidator (fail-closed, exact match).
// Reference: RFC 6749, Section 3.1.2.3 & Section 10.6
var DefaultRedirectURIValidator RedirectURIValidator = StrictRedirectURIValidator{}

// ValidateRedirectURI validates redirectURI for client c using DefaultRedirectURIValidator.
// If DefaultRedirectURIValidator is nil, it falls back safely to StrictRedirectURIValidator.
// Reference: RFC 6749, Section 3.1.2
func ValidateRedirectURI(c Client, redirectURI string) bool {
	if DefaultRedirectURIValidator != nil {
		return DefaultRedirectURIValidator.ValidateRedirectURI(c, redirectURI)
	}
	return (StrictRedirectURIValidator{}).ValidateRedirectURI(c, redirectURI)
}

// StrictRedirectURIValidator enforces fail-closed exact string matching against a client's
// registered redirect URIs.
// It rejects nil clients, empty redirect URIs, clients that do not implement RedirectURIClient,
// and clients with an empty registered redirect URI allowlist.
// Reference: RFC 6749, Section 3.1.2.3, Section 10.6 & RFC 9700, Section 2.1
type StrictRedirectURIValidator struct{}

// NewStrictRedirectURIValidator returns a new StrictRedirectURIValidator.
func NewStrictRedirectURIValidator() StrictRedirectURIValidator {
	return StrictRedirectURIValidator{}
}

// ValidateRedirectURI returns true only if c implements RedirectURIClient, has a non-empty
// list of registered redirect URIs, redirectURI is non-empty, and redirectURI matches one
// of the registered entries exactly.
func (StrictRedirectURIValidator) ValidateRedirectURI(c Client, redirectURI string) bool {
	if c == nil || redirectURI == "" {
		return false
	}
	rClient, ok := c.(RedirectURIClient)
	if !ok {
		return false
	}
	uris := rClient.RedirectURIs()
	if len(uris) == 0 {
		return false
	}
	for _, u := range uris {
		if u != "" && u == redirectURI {
			return true
		}
	}
	return false
}

// AllOpenRedirectURIValidator accepts any redirect URI without allowlist checks.
//
// WARNING: This validator disables redirect URI validation and fails open.
// Do NOT use in untrusted or production OAuth 2.0 / OIDC deployments, as unvalidated
// redirect URIs expose clients to open-redirect and authorization-code/token theft attacks
// (RFC 6749, Section 10.6). Intended only for controlled local development, testing,
// or deployments where redirect URI validation is enforced externally.
type AllOpenRedirectURIValidator struct{}

// NewAllOpenRedirectURIValidator returns a new AllOpenRedirectURIValidator.
func NewAllOpenRedirectURIValidator() AllOpenRedirectURIValidator {
	return AllOpenRedirectURIValidator{}
}

// ValidateRedirectURI unconditionally returns true.
func (AllOpenRedirectURIValidator) ValidateRedirectURI(_ Client, _ string) bool {
	return true
}

// RegexRedirectURIValidator validates redirect URIs against full-string anchored regular
// expressions (`\A(?:<pattern>)\z`).
//
// Two modes are supported:
//   - Per-client patterns (zero value or NewRegexRedirectURIValidator()): treats each entry
//     in c.(RedirectURIClient).RedirectURIs() as a regular expression pattern and caches
//     compiled expressions safely across goroutines. Fails closed if the client has no
//     registered patterns or does not implement RedirectURIClient.
//   - Pre-compiled patterns (NewRegexRedirectURIValidatorWithPatterns(patterns...)): matches
//     redirectURI against the explicitly supplied patterns.
//
// Reference: RFC 6749, Section 3.1.2 & Section 10.6
type RegexRedirectURIValidator struct {
	patterns []*regexp.Regexp

	mu    sync.RWMutex
	cache map[string]*regexp.Regexp
}

// NewRegexRedirectURIValidator returns a RegexRedirectURIValidator that compiles and caches
// regular expressions from each client's RedirectURIs() slice.
func NewRegexRedirectURIValidator() *RegexRedirectURIValidator {
	return &RegexRedirectURIValidator{
		cache: make(map[string]*regexp.Regexp),
	}
}

// NewRegexRedirectURIValidatorWithPatterns pre-compiles explicit full-string anchored regular
// expression patterns. Returns an error if no patterns are supplied or any pattern is invalid.
func NewRegexRedirectURIValidatorWithPatterns(patterns ...string) (*RegexRedirectURIValidator, error) {
	if len(patterns) == 0 {
		return nil, fmt.Errorf("client: at least one regex pattern is required")
	}
	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		re, err := compileAnchoredRedirectPattern(p)
		if err != nil {
			return nil, err
		}
		compiled = append(compiled, re)
	}
	return &RegexRedirectURIValidator{
		patterns: compiled,
	}, nil
}

// ValidateRedirectURI returns true if redirectURI is non-empty and matches at least one
// full-string anchored regular expression pattern. Fails closed on nil client, empty URI,
// empty pattern list, or invalid regex syntax.
func (v *RegexRedirectURIValidator) ValidateRedirectURI(c Client, redirectURI string) bool {
	if c == nil || redirectURI == "" {
		return false
	}
	if v == nil {
		return false
	}

	if len(v.patterns) > 0 {
		for _, re := range v.patterns {
			if re != nil && re.MatchString(redirectURI) {
				return true
			}
		}
		return false
	}

	rClient, ok := c.(RedirectURIClient)
	if !ok {
		return false
	}
	uris := rClient.RedirectURIs()
	if len(uris) == 0 {
		return false
	}

	for _, pattern := range uris {
		re, err := v.getOrCompile(pattern)
		if err != nil {
			continue
		}
		if re.MatchString(redirectURI) {
			return true
		}
	}
	return false
}

func (v *RegexRedirectURIValidator) getOrCompile(pattern string) (*regexp.Regexp, error) {
	v.mu.RLock()
	if v.cache != nil {
		if re, ok := v.cache[pattern]; ok {
			v.mu.RUnlock()
			return re, nil
		}
	}
	v.mu.RUnlock()

	re, err := compileAnchoredRedirectPattern(pattern)
	if err != nil {
		return nil, err
	}

	v.mu.Lock()
	if v.cache == nil {
		v.cache = make(map[string]*regexp.Regexp)
	}
	v.cache[pattern] = re
	v.mu.Unlock()
	return re, nil
}

func compileAnchoredRedirectPattern(pattern string) (*regexp.Regexp, error) {
	if pattern == "" {
		return nil, fmt.Errorf("client: redirect URI regex pattern must not be empty")
	}
	// Wrap in \A(?:...)\z so the pattern must match the entire redirect_uri string
	// (preventing partial-match and multiline newline-injection bypasses).
	re, err := regexp.Compile(`\A(?:` + pattern + `)\z`)
	if err != nil {
		return nil, fmt.Errorf("client: invalid redirect URI regex pattern %q: %w", pattern, err)
	}
	return re, nil
}
