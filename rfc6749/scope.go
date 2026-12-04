package rfc6749

import (
	"fmt"
	"strings"
)

// ValidateScopeSubset enforces RFC 6749 Section 6 scope narrowing rules:
// - If requestedScope is empty, it defaults to grantedScope.
// - If requestedScope is provided, it MUST conform to RFC 6749 Section 3.3 ABNF syntax
//   and MUST NOT include any scope token absent from grantedScope.
// - If allowedScopes is non-empty, every resulting scope token MUST also be present in allowedScopes.
// Returns the deduplicated, space-delimited effective scope string, or a ProtocolError(ErrInvalidScope).
// Reference: RFC 6749, Section 3.3 & Section 6
func ValidateScopeSubset(requestedScope, grantedScope string, allowedScopes []string) (string, error) {
	grantedTokens := strings.Fields(strings.TrimSpace(grantedScope))
	grantedSet := make(map[string]struct{}, len(grantedTokens))
	for _, tok := range grantedTokens {
		grantedSet[tok] = struct{}{}
	}

	var allowedSet map[string]struct{}
	if len(allowedScopes) > 0 {
		allowedSet = make(map[string]struct{}, len(allowedScopes))
		for _, tok := range allowedScopes {
			if t := strings.TrimSpace(tok); t != "" {
				allowedSet[t] = struct{}{}
			}
		}
	}

	requestedScope = strings.TrimSpace(requestedScope)
	if requestedScope == "" {
		seen := make(map[string]struct{}, len(grantedTokens))
		deduped := make([]string, 0, len(grantedTokens))
		for _, tok := range grantedTokens {
			if allowedSet != nil {
				if _, ok := allowedSet[tok]; !ok {
					return "", ProtocolError{Response: ErrorResponse{
						Error:            ErrInvalidScope,
						ErrorDescription: fmt.Sprintf("scope %q is not allowed for this client", tok),
					}}
				}
			}
			if _, dup := seen[tok]; !dup {
				seen[tok] = struct{}{}
				deduped = append(deduped, tok)
			}
		}
		return strings.Join(deduped, " "), nil
	}

	if !IsValidScope(requestedScope) {
		return "", ProtocolError{Response: ErrorResponse{
			Error:            ErrInvalidScope,
			ErrorDescription: "requested scope is malformed",
		}}
	}

	reqTokens := strings.Fields(requestedScope)
	seen := make(map[string]struct{}, len(reqTokens))
	validated := make([]string, 0, len(reqTokens))
	for _, tok := range reqTokens {
		if _, ok := grantedSet[tok]; !ok {
			return "", ProtocolError{Response: ErrorResponse{
				Error:            ErrInvalidScope,
				ErrorDescription: fmt.Sprintf("requested scope %q exceeds originally granted scope", tok),
			}}
		}
		if allowedSet != nil {
			if _, ok := allowedSet[tok]; !ok {
				return "", ProtocolError{Response: ErrorResponse{
					Error:            ErrInvalidScope,
					ErrorDescription: fmt.Sprintf("requested scope %q is not allowed for this client", tok),
				}}
			}
		}
		if _, dup := seen[tok]; !dup {
			seen[tok] = struct{}{}
			validated = append(validated, tok)
		}
	}

	return strings.Join(validated, " "), nil
}
