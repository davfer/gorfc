package rfc7009

import (
	"mime"
	"net/http"
	"strings"

	"github.com/davfer/gorfc/rfc6749"
)

// OAuth 2.0 Token Revocation request parameter names.
// Reference: RFC 7009, Section 2.1
const (
	// ParamToken is the REQUIRED parameter carrying the token to be revoked.
	// Reference: RFC 7009, Section 2.1
	ParamToken = "token"

	// ParamTokenTypeHint is the OPTIONAL hint about the type of the token submitted for revocation.
	// Reference: RFC 7009, Section 2.1
	ParamTokenTypeHint = "token_type_hint"
)

// Standard Token Type Hint values registered in the IANA OAuth Token Type Hints Registry.
// Reference: RFC 7009, Section 2.1 & Section 4.1.2
const (
	// TokenTypeHintAccessToken hints that the token is an OAuth 2.0 access token.
	// Reference: RFC 7009, Section 2.1
	TokenTypeHintAccessToken = "access_token"

	// TokenTypeHintRefreshToken hints that the token is an OAuth 2.0 refresh token.
	// Reference: RFC 7009, Section 2.1
	TokenTypeHintRefreshToken = "refresh_token"
)

// Revocation-specific error codes.
// Reference: RFC 7009, Section 2.2.1
const (
	// ErrUnsupportedTokenType indicates the authorization server does not support
	// the revocation of the presented token type.
	// Reference: RFC 7009, Section 2.2.1
	ErrUnsupportedTokenType = "unsupported_token_type"
)

// RevocationRequest represents an OAuth 2.0 Token Revocation Request.
// Reference: RFC 7009, Section 2.1
type RevocationRequest struct {
	Token         string `json:"token"`                     // REQUIRED
	TokenTypeHint string `json:"token_type_hint,omitempty"` // OPTIONAL
}

// ParseRevocationRequest parses an HTTP POST application/x-www-form-urlencoded revocation request.
// Parameters are read strictly from the HTTP request entity-body (not URL query parameters)
// and duplicate token/token_type_hint parameters are rejected per RFC 7009 Section 2.1 and RFC 6749 Section 3.2.
// Reference: RFC 7009, Section 2.1
func ParseRevocationRequest(r *http.Request) (RevocationRequest, error) {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get(rfc6749.HeaderContentType))
	if err != nil || mediaType != rfc6749.ContentTypeFormUrlEncoded {
		return RevocationRequest{}, rfc6749.ProtocolError{Response: rfc6749.ErrorResponse{
			Error:            rfc6749.ErrInvalidRequest,
			ErrorDescription: "Content-Type must be " + rfc6749.ContentTypeFormUrlEncoded,
		}}
	}
	if err := r.ParseForm(); err != nil {
		return RevocationRequest{}, rfc6749.ProtocolError{Response: rfc6749.ErrorResponse{
			Error:            rfc6749.ErrInvalidRequest,
			ErrorDescription: "failed to parse form body",
		}}
	}

	tokens := r.PostForm[ParamToken]
	if len(tokens) > 1 {
		return RevocationRequest{}, rfc6749.ProtocolError{Response: rfc6749.ErrorResponse{
			Error:            rfc6749.ErrInvalidRequest,
			ErrorDescription: "duplicate token parameter",
		}}
	}
	var token string
	if len(tokens) == 1 {
		token = tokens[0]
	}
	if strings.TrimSpace(token) == "" {
		return RevocationRequest{}, rfc6749.ProtocolError{Response: rfc6749.ErrorResponse{
			Error:            rfc6749.ErrInvalidRequest,
			ErrorDescription: "token parameter is required",
		}}
	}

	hints := r.PostForm[ParamTokenTypeHint]
	if len(hints) > 1 {
		return RevocationRequest{}, rfc6749.ProtocolError{Response: rfc6749.ErrorResponse{
			Error:            rfc6749.ErrInvalidRequest,
			ErrorDescription: "duplicate token_type_hint parameter",
		}}
	}
	var hint string
	if len(hints) == 1 {
		hint = strings.TrimSpace(hints[0])
	}

	return RevocationRequest{
		Token:         token,
		TokenTypeHint: hint,
	}, nil
}
