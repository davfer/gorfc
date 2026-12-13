package rfc7643

import (
	"errors"
	"strings"
)

// Validation errors for SCIM 2.0 Core Schema objects.
// Reference: RFC 7643, Sections 2.1, 3.1, 4.1 & 4.2
var (
	ErrMissingSchemas     = errors.New("rfc7643: schemas attribute must contain at least one URI")
	ErrMissingUserName    = errors.New("rfc7643: userName is required")
	ErrMissingDisplayName = errors.New("rfc7643: displayName is required")
	ErrInvalidSchemaURI   = errors.New("rfc7643: invalid schema URI")
)

// IsValidAttrName checks whether name conforms to RFC 7643 Section 2.1 ABNF:
//
//	ATTRNAME = ALPHA *(nameChar)
//	nameChar = "-" / "_" / DIGIT / ALPHA
//
// Note: "$ref" is also explicitly permitted by RFC 7643 Section 2.4 for reference sub-attributes.
// Reference: RFC 7643, Section 2.1 & Section 2.4
func IsValidAttrName(name string) bool {
	if name == "$ref" {
		return true
	}
	if len(name) == 0 || !isAlpha(name[0]) {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if !isAlpha(c) && !isDigit(c) && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

// IsValidSchemaURI checks whether uri is a non-empty URN-formatted SCIM schema identifier
// containing no whitespace or control characters.
// Reference: RFC 7643, Section 3.1 & Section 10
func IsValidSchemaURI(uri string) bool {
	if !strings.HasPrefix(strings.ToLower(uri), "urn:") || len(uri) <= 4 {
		return false
	}
	for i := 0; i < len(uri); i++ {
		c := uri[i]
		if c <= 0x20 || c >= 0x7F {
			return false
		}
	}
	return true
}

// Validate checks required Core User Schema attributes.
// Reference: RFC 7643, Section 4.1
func (u User) Validate() error {
	if len(u.Schemas) == 0 {
		return ErrMissingSchemas
	}
	for _, s := range u.Schemas {
		if !IsValidSchemaURI(s) {
			return ErrInvalidSchemaURI
		}
	}
	if strings.TrimSpace(u.UserName) == "" {
		return ErrMissingUserName
	}
	return nil
}

// Validate checks required Core Group Schema attributes.
// Reference: RFC 7643, Section 4.2
func (g Group) Validate() error {
	if len(g.Schemas) == 0 {
		return ErrMissingSchemas
	}
	for _, s := range g.Schemas {
		if !IsValidSchemaURI(s) {
			return ErrInvalidSchemaURI
		}
	}
	if strings.TrimSpace(g.DisplayName) == "" {
		return ErrMissingDisplayName
	}
	return nil
}

func isAlpha(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}
