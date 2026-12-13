package rfc9967

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/davfer/gorfc/rfc9110"
)

// Validation errors for RFC 9967 SCIM Security Event Tokens.
var (
	ErrSubClaimForbidden       = errors.New("rfc9967: JWT 'sub' claim must not be used in SCIM SETs; use 'sub_id'")
	ErrMissingSubID            = errors.New("rfc9967: sub_id claim is required")
	ErrInvalidSubIDFormat      = errors.New("rfc9967: sub_id.format must be 'scim'")
	ErrMissingSubIDURI         = errors.New("rfc9967: sub_id.uri is required")
	ErrMissingEvents           = errors.New("rfc9967: events claim must contain at least one event")
	ErrInvalidEventURI         = errors.New("rfc9967: invalid SCIM event URI")
	ErrDataAndAttributesMutEx  = errors.New("rfc9967: event payload must not contain both 'data' and 'attributes'")
	ErrMissingEventData        = errors.New("rfc9967: ':full' provisioning event requires 'data' attribute")
	ErrMissingEventAttributes  = errors.New("rfc9967: ':notice' provisioning event requires 'attributes' attribute")
	ErrUnexpectedDeletePayload = errors.New("rfc9967: prov:delete event must not contain payload attributes")
	ErrMissingTxnForAsyncResp  = errors.New("rfc9967: txn claim is required for misc:asyncresp event")
)

// IsValidEventURI checks whether uri conforms to the RFC 9967 Section 7.3 syntactic structure:
//
//	urn:ietf:params:scim:event:{class}:{name}[:{other}]
//
// where class is one of "feed", "prov", or "misc", and name/other are non-empty ASCII URN segments.
// Reference: RFC 9967, Section 7.3
func IsValidEventURI(uri string) bool {
	if !strings.HasPrefix(uri, EventURIPrefix) {
		return false
	}
	rest := strings.TrimPrefix(uri, EventURIPrefix)
	parts := strings.Split(rest, ":")
	if len(parts) < 2 || len(parts) > 3 {
		return false
	}
	switch parts[0] {
	case EventClassFeed, EventClassProv, EventClassMisc:
	default:
		return false
	}
	for _, seg := range parts[1:] {
		if !isValidURNSegment(seg) {
			return false
		}
	}
	return true
}

func isValidURNSegment(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isValid := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_'
		if !isValid {
			return false
		}
	}
	return true
}

// IsFullEvent reports whether eventURI is a ":full" SCIM provisioning event.
// Reference: RFC 9967, Section 2.4
func IsFullEvent(eventURI string) bool {
	return strings.HasPrefix(eventURI, EventURIPrefix+EventClassProv+":") && strings.HasSuffix(eventURI, ":full")
}

// IsNoticeEvent reports whether eventURI is a ":notice" SCIM provisioning event.
// Reference: RFC 9967, Section 2.4
func IsNoticeEvent(eventURI string) bool {
	return strings.HasPrefix(eventURI, EventURIPrefix+EventClassProv+":") && strings.HasSuffix(eventURI, ":notice")
}

// FormatBulkTxn builds the per-operation "txn" claim value (`<baseTxn>:<opIndex>`)
// for asynchronous SCIM Bulk requests per RFC 9967 Section 2.5.1.2.
// Reference: RFC 9967, Section 2.5.1.2
func FormatBulkTxn(baseTxn string, opIndex int) (string, error) {
	if strings.TrimSpace(baseTxn) == "" {
		return "", errors.New("rfc9967: base txn must not be empty")
	}
	if opIndex < 0 {
		return "", errors.New("rfc9967: bulk operation index must be >= 0")
	}
	return baseTxn + ":" + strconv.Itoa(opIndex), nil
}

// ParseBulkTxn splits an asynchronous bulk "txn" value (`<baseTxn>:<opIndex>`) into its base
// transaction identifier and zero-based operation index.
// Reference: RFC 9967, Section 2.5.1.2
func ParseBulkTxn(txn string) (baseTxn string, opIndex int, isBulk bool) {
	idx := strings.LastIndexByte(txn, ':')
	if idx <= 0 || idx == len(txn)-1 {
		return txn, 0, false
	}
	n, err := strconv.Atoi(txn[idx+1:])
	if err != nil || n < 0 {
		return txn, 0, false
	}
	return txn[:idx], n, true
}

// IsRespondAsyncRequested reports whether the HTTP request includes `Prefer: respond-async`
// per RFC 7240 Section 4.1 and RFC 9967 Section 2.5.1.1.
// Reference: RFC 9967, Section 2.5.1.1 & RFC 7240, Section 4.1
func IsRespondAsyncRequested(r *http.Request) bool {
	if r == nil {
		return false
	}
	for _, headerVal := range r.Header.Values(HeaderPrefer) {
		for _, pref := range strings.Split(headerVal, ",") {
			// Strip optional preference parameters (e.g., "respond-async; wait=10")
			token := pref
			if semi := strings.IndexByte(pref, ';'); semi >= 0 {
				token = pref[:semi]
			}
			if strings.EqualFold(strings.TrimSpace(token), PreferRespondAsync) {
				return true
			}
		}
	}
	return false
}

// WriteAcceptedAsync writes an RFC 9967 Section 2.5.1.1 / Section 3 HTTP 202 Accepted
// response with no message body, including Set-Txn, Preference-Applied, and optional Location headers.
// Reference: RFC 9967, Section 2.5.1.1 & Section 3
func WriteAcceptedAsync(w http.ResponseWriter, txn string, location string) {
	if txn != "" {
		w.Header().Set(HeaderSetTxn, txn)
	}
	w.Header().Set(HeaderPreferenceApplied, PreferRespondAsync)
	if location != "" {
		w.Header().Set(rfc9110.HeaderLocation, location)
	}
	w.WriteHeader(http.StatusAccepted)
}

// Validate checks required SubjectID fields per RFC 9967 Section 2.1.
func (s SubjectID) Validate() error {
	if s.Format != SubjectFormatSCIM {
		return ErrInvalidSubIDFormat
	}
	if strings.TrimSpace(s.URI) == "" {
		return ErrMissingSubIDURI
	}
	return nil
}

// ValidateForEvent validates an EventPayload against RFC 9967 Sections 2.2 & 2.4 rules
// for the given eventURI (mutual exclusion of data vs attributes, full vs notice requirements).
func (p EventPayload) ValidateForEvent(eventURI string) error {
	hasData := len(bytes.TrimSpace(p.Data)) > 0 && string(bytes.TrimSpace(p.Data)) != "null"
	hasAttrs := len(p.Attributes) > 0
	if hasData && hasAttrs {
		return ErrDataAndAttributesMutEx
	}
	if IsFullEvent(eventURI) && !hasData {
		return ErrMissingEventData
	}
	if IsNoticeEvent(eventURI) && !hasAttrs {
		return ErrMissingEventAttributes
	}
	return nil
}

// Validate checks required AsyncResponseEvent fields per RFC 9967 Section 2.5.1.3.
func (a AsyncResponseEvent) Validate() error {
	if strings.TrimSpace(a.Method) == "" {
		return errors.New("rfc9967: asyncresp method is required")
	}
	code, err := a.Status.Int()
	if err != nil || code < 100 || code > 599 {
		return fmt.Errorf("rfc9967: invalid asyncresp status %q", a.Status)
	}
	if (code < 200 || code >= 300) && a.Response == nil {
		return errors.New("rfc9967: asyncresp error status requires 'response' attribute")
	}
	return nil
}

// Validate verifies a SCIMEventToken against RFC 9967 Sections 2.1, 2.2, 2.4, and 2.5.
func (t SCIMEventToken) Validate() error {
	if t.SubID == nil {
		return ErrMissingSubID
	}
	if err := t.SubID.Validate(); err != nil {
		return err
	}
	if len(t.Events) == 0 {
		return ErrMissingEvents
	}

	for uri, rawPayload := range t.Events {
		if !IsValidEventURI(uri) {
			return fmt.Errorf("%w: %q", ErrInvalidEventURI, uri)
		}
		switch {
		case uri == EventProvDelete:
			var obj map[string]any
			if err := json.Unmarshal(rawPayload, &obj); err != nil {
				return fmt.Errorf("rfc9967: invalid payload for %s: %w", uri, err)
			}
			if len(obj) > 0 {
				return ErrUnexpectedDeletePayload
			}
		case uri == EventMiscAsyncResp:
			if strings.TrimSpace(t.Txn) == "" {
				return ErrMissingTxnForAsyncResp
			}
			var asyncEv AsyncResponseEvent
			if err := json.Unmarshal(rawPayload, &asyncEv); err != nil {
				return fmt.Errorf("rfc9967: invalid asyncresp payload: %w", err)
			}
			if err := asyncEv.Validate(); err != nil {
				return err
			}
		case IsFullEvent(uri) || IsNoticeEvent(uri):
			var ep EventPayload
			if err := json.Unmarshal(rawPayload, &ep); err != nil {
				return fmt.Errorf("rfc9967: invalid provisioning payload for %s: %w", uri, err)
			}
			if err := ep.ValidateForEvent(uri); err != nil {
				return err
			}
		}
	}
	return nil
}

// Validate checks SecurityEventsConfig values per RFC 9967 Section 4.
func (c SecurityEventsConfig) Validate() error {
	if c.AsyncRequest != "" {
		switch strings.ToLower(c.AsyncRequest) {
		case AsyncRequestNone, AsyncRequestLong, AsyncRequestRequest:
		default:
			return fmt.Errorf("rfc9967: invalid asyncRequest value %q", c.AsyncRequest)
		}
	}
	for _, uri := range c.EventURIs {
		if !IsValidEventURI(uri) {
			return fmt.Errorf("%w: %q", ErrInvalidEventURI, uri)
		}
	}
	return nil
}
