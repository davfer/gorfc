// Package rfc9967 implements the SCIM Profile for Security Event Tokens (SETs),
// SCIM Event URIs, Set-Txn and Prefer: respond-async HTTP helpers, and validation
// per RFC 9967.
package rfc9967

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/davfer/gorfc/rfc7519"
	"github.com/davfer/gorfc/rfc7643"
	"github.com/davfer/gorfc/rfc7644"
)

// HTTP Header Names and Preference Tokens for Asynchronous SCIM Requests.
// Reference: RFC 9967, Section 2.5.1.1, Section 3 & Section 7.1
const (
	// HeaderSetTxn is the permanent HTTP response header registered in IANA HTTP Field Name Registry
	// correlating a 202 Accepted asynchronous SCIM response with a subsequent SET's "txn" claim.
	// Reference: RFC 9967, Section 3 & Section 7.1
	HeaderSetTxn = "Set-Txn"

	// HeaderPrefer is the HTTP Prefer request header (RFC 7240) used to request asynchronous processing.
	// Reference: RFC 9967, Section 2.5.1.1
	HeaderPrefer = "Prefer"

	// HeaderPreferenceApplied is the HTTP Preference-Applied response header (RFC 7240).
	// Reference: RFC 9967, Section 2.5.1.1
	HeaderPreferenceApplied = "Preference-Applied"

	// PreferRespondAsync is the Prefer header token requesting asynchronous SCIM execution.
	// Reference: RFC 9967, Section 2.5.1.1 & RFC 7240, Section 4.1
	PreferRespondAsync = "respond-async"
)

// Subject Identifier format for SCIM Security Event Tokens.
// Reference: RFC 9967, Section 2.1 & RFC 9493
const (
	// SubjectFormatSCIM is the required "format" value inside a SCIM SET "sub_id" claim.
	// Reference: RFC 9967, Section 2.1
	SubjectFormatSCIM = "scim"
)

// SCIM Event URI Namespace Prefix and Event Classes.
// Reference: RFC 9967, Section 2 & Section 7.3
const (
	EventURIPrefix = "urn:ietf:params:scim:event:"

	EventClassFeed = "feed"
	EventClassProv = "prov"
	EventClassMisc = "misc"
)

// Initial SCIM Event URIs registered in the IANA "SCIM Event URIs" Registry.
// Reference: RFC 9967, Sections 2.3, 2.4, 2.5 & Section 7.4, Table 1
const (
	// Feed Control Events (Section 2.3)
	EventFeedAdd    = "urn:ietf:params:scim:event:feed:add"
	EventFeedRemove = "urn:ietf:params:scim:event:feed:remove"

	// Provisioning Events (Section 2.4)
	EventProvCreateNotice = "urn:ietf:params:scim:event:prov:create:notice"
	EventProvCreateFull   = "urn:ietf:params:scim:event:prov:create:full"
	EventProvPatchNotice  = "urn:ietf:params:scim:event:prov:patch:notice"
	EventProvPatchFull    = "urn:ietf:params:scim:event:prov:patch:full"
	EventProvPutNotice    = "urn:ietf:params:scim:event:prov:put:notice"
	EventProvPutFull      = "urn:ietf:params:scim:event:prov:put:full"
	EventProvDelete       = "urn:ietf:params:scim:event:prov:delete"
	EventProvActivate     = "urn:ietf:params:scim:event:prov:activate"
	EventProvDeactivate   = "urn:ietf:params:scim:event:prov:deactivate"

	// Miscellaneous Events (Section 2.5)
	EventMiscAsyncResp = "urn:ietf:params:scim:event:misc:asyncresp"
)

// ServiceProviderConfig securityEvents.asyncRequest Values.
// Reference: RFC 9967, Section 4
const (
	// AsyncRequestNone indicates asynchronous SCIM requests are not supported.
	AsyncRequestNone = "none"

	// AsyncRequestLong indicates the server completes requests asynchronously at its discretion.
	AsyncRequestLong = "long"

	// AsyncRequestRequest indicates the server completes requests asynchronously when requested by the client.
	AsyncRequestRequest = "request"
)

// SubjectID represents the RFC 9493 "sub_id" claim with format "scim".
// Extra may hold additional server- or globally-unique SCIM attributes (e.g., "userName", "emails")
// serialized at the top level of the sub_id object.
// Reference: RFC 9967, Section 2.1
type SubjectID struct {
	Format     string         `json:"format"`
	URI        string         `json:"uri"`
	ExternalID string         `json:"externalId,omitempty"`
	ID         string         `json:"id,omitempty"`
	Extra      map[string]any `json:"-"`
}

// MarshalJSON serializes SubjectID including any Extra unique attributes at top level.
func (s SubjectID) MarshalJSON() ([]byte, error) {
	m := make(map[string]any, 4+len(s.Extra))
	for k, v := range s.Extra {
		m[k] = v
	}
	format := s.Format
	if format == "" {
		format = SubjectFormatSCIM
	}
	m["format"] = format
	m["uri"] = s.URI
	if s.ExternalID != "" {
		m["externalId"] = s.ExternalID
	}
	if s.ID != "" {
		m["id"] = s.ID
	}
	return json.Marshal(m)
}

// UnmarshalJSON parses a SubjectID JSON object, storing additional unique attributes in Extra.
func (s *SubjectID) UnmarshalJSON(data []byte) error {
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if raw == nil {
		return errors.New("rfc9967: sub_id must be a JSON object")
	}
	var out SubjectID
	for k, v := range raw {
		switch k {
		case "format":
			str, ok := v.(string)
			if !ok {
				return errors.New("rfc9967: sub_id.format must be a string")
			}
			out.Format = str
		case "uri":
			str, ok := v.(string)
			if !ok {
				return errors.New("rfc9967: sub_id.uri must be a string")
			}
			out.URI = str
		case "externalId":
			str, ok := v.(string)
			if !ok {
				return errors.New("rfc9967: sub_id.externalId must be a string")
			}
			out.ExternalID = str
		case "id":
			str, ok := v.(string)
			if !ok {
				return errors.New("rfc9967: sub_id.id must be a string")
			}
			out.ID = str
		default:
			if out.Extra == nil {
				out.Extra = make(map[string]any)
			}
			out.Extra[k] = v
		}
	}
	*s = out
	return nil
}

// EventPayload represents the payload of a SCIM Provisioning Event inside the SET "events" claim.
// Per RFC 9967 Sections 2.2 & 2.4, exactly one of Data (for ":full" events) or Attributes (for ":notice" events)
// MUST be provided; both MUST NOT be present simultaneously.
// Reference: RFC 9967, Section 2.2 & Section 2.4
type EventPayload struct {
	Version    string          `json:"version,omitempty"`
	Data       json.RawMessage `json:"data,omitempty"`
	Attributes []string        `json:"attributes,omitempty"`
}

// AsyncResponseEvent represents the payload of "urn:ietf:params:scim:event:misc:asyncresp",
// mirroring a single SCIM Bulk Response Operation per RFC 7644 Section 3.7.3.
// Reference: RFC 9967, Section 2.5.1.3
type AsyncResponseEvent struct {
	Method   string                 `json:"method"`
	BulkID   string                 `json:"bulkId,omitempty"`
	Version  string                 `json:"version,omitempty"`
	Location string                 `json:"location,omitempty"`
	Status   rfc7644.StatusCode     `json:"status"`
	Response *rfc7644.ErrorResponse `json:"response,omitempty"`
}

// SCIMEventToken represents the JWT Claims Set of a SCIM Security Event Token (SET).
// Per RFC 9967 Section 2.1, the JWT "sub" claim MUST NOT be present; "sub_id" MUST be used instead.
// Reference: RFC 9967, Sections 2, 2.1 & 2.2; RFC 8417, Section 2.2
type SCIMEventToken struct {
	JTI      string                     `json:"jti"`
	Issuer   string                     `json:"iss"`
	IssuedAt int64                      `json:"iat"`
	Audience rfc7519.Audience           `json:"aud,omitempty"`
	Txn      string                     `json:"txn,omitempty"`
	SubID    *SubjectID                 `json:"sub_id"`
	Events   map[string]json.RawMessage `json:"events"`
}

type scimEventTokenAlias SCIMEventToken

// UnmarshalJSON parses a SCIMEventToken and rejects tokens carrying a top-level "sub" claim
// per RFC 9967 Section 2.1.
func (t *SCIMEventToken) UnmarshalJSON(data []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	if _, hasSub := raw[rfc7519.ClaimSub]; hasSub {
		return ErrSubClaimForbidden
	}
	var alias scimEventTokenAlias
	if err := json.Unmarshal(data, &alias); err != nil {
		return err
	}
	*t = SCIMEventToken(alias)
	return nil
}

// SetEvent marshals payload and stores it under eventURI in the token's Events map.
func (t *SCIMEventToken) SetEvent(eventURI string, payload any) error {
	if payload == nil {
		payload = struct{}{}
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("rfc9967: marshal event %q: %w", eventURI, err)
	}
	if t.Events == nil {
		t.Events = make(map[string]json.RawMessage)
	}
	t.Events[eventURI] = b
	return nil
}

// SecurityEventsConfig represents the optional "securityEvents" attribute added to
// /ServiceProviderConfig by RFC 9967.
// Reference: RFC 9967, Section 4
type SecurityEventsConfig struct {
	AsyncRequest string   `json:"asyncRequest,omitempty"` // "none", "long", or "request"
	EventURIs    []string `json:"eventUris,omitempty"`
}

// ServiceProviderConfig extends rfc7643.ServiceProviderConfig with the RFC 9967 "securityEvents" attribute.
// Reference: RFC 9967, Section 4 & RFC 7643, Section 5
type ServiceProviderConfig struct {
	rfc7643.ServiceProviderConfig
	SecurityEvents *SecurityEventsConfig `json:"securityEvents,omitempty"`
}
