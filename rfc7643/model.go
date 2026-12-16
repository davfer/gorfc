// Package rfc7643 implements the SCIM 2.0 Core Schema data models (User, Group,
// EnterpriseUser, ServiceProviderConfig, ResourceType, Schema), constants, and ABNF
// validators per RFC 7643.
package rfc7643

import (
	"bytes"
	"encoding/json"
	"strings"
)

func isJSONNull(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
}

// Core SCIM 2.0 Schema URIs registered in the IANA SCIM Schema URIs Registry.
// Reference: RFC 7643, Sections 4, 5, 6, 7 & 10
const (
	// SchemaUser is the core schema URI for a User resource.
	// Reference: RFC 7643, Section 4.1
	SchemaUser = "urn:ietf:params:scim:schemas:core:2.0:User"

	// SchemaGroup is the core schema URI for a Group resource.
	// Reference: RFC 7643, Section 4.2
	SchemaGroup = "urn:ietf:params:scim:schemas:core:2.0:Group"

	// SchemaEnterpriseUser is the Enterprise User Schema Extension URI.
	// Reference: RFC 7643, Section 4.3
	SchemaEnterpriseUser = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"

	// SchemaServiceProviderConfig is the schema URI for Service Provider Configuration.
	// Reference: RFC 7643, Section 5
	SchemaServiceProviderConfig = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"

	// SchemaResourceType is the schema URI for ResourceType discovery metadata.
	// Reference: RFC 7643, Section 6
	SchemaResourceType = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"

	// SchemaSchema is the schema URI for Schema discovery definitions.
	// Reference: RFC 7643, Section 7
	SchemaSchema = "urn:ietf:params:scim:schemas:core:2.0:Schema"
)

// Standard SCIM 2.0 Resource Type Names.
// Reference: RFC 7643, Sections 4, 5, 6 & 7
const (
	ResourceTypeUser                  = "User"
	ResourceTypeGroup                 = "Group"
	ResourceTypeServiceProviderConfig = "ServiceProviderConfig"
	ResourceTypeResourceType          = "ResourceType"
	ResourceTypeSchema                = "Schema"
)

// Standard SCIM 2.0 Group Member Types.
// Reference: RFC 7643, Section 4.2
const (
	MemberTypeUser  = "User"
	MemberTypeGroup = "Group"
)

// Standard SCIM 2.0 Attribute Data Types.
// Reference: RFC 7643, Section 2.3 & Section 7
const (
	TypeString    = "string"
	TypeBoolean   = "boolean"
	TypeDecimal   = "decimal"
	TypeInteger   = "integer"
	TypeDateTime  = "dateTime"
	TypeReference = "reference"
	TypeComplex   = "complex"
	TypeBinary    = "binary"
)

// Standard SCIM 2.0 Attribute Mutability Characteristics.
// Reference: RFC 7643, Section 2.2 & Section 7
const (
	MutabilityReadOnly  = "readOnly"
	MutabilityReadWrite = "readWrite"
	MutabilityImmutable = "immutable"
	MutabilityWriteOnly = "writeOnly"
)

// Standard SCIM 2.0 Attribute Returnability Characteristics.
// Reference: RFC 7643, Section 2.2 & Section 7
const (
	ReturnedAlways  = "always"
	ReturnedNever   = "never"
	ReturnedDefault = "default"
	ReturnedRequest = "request"
)

// Standard SCIM 2.0 Attribute Uniqueness Characteristics.
// Reference: RFC 7643, Section 2.2 & Section 7
const (
	UniquenessNone   = "none"
	UniquenessServer = "server"
	UniquenessGlobal = "global"
)

// Standard SCIM 2.0 Canonical Multi-Valued Attribute Types.
// Reference: RFC 7643, Section 4.1.2
const (
	AttrTypeWork     = "work"
	AttrTypeHome     = "home"
	AttrTypeOther    = "other"
	AttrTypeMobile   = "mobile"
	AttrTypeFax      = "fax"
	AttrTypePager    = "pager"
	AttrTypePhoto    = "photo"
	AttrTypeThumb    = "thumbnail"
	AttrTypeDirect   = "direct"
	AttrTypeIndirect = "indirect"
)

// Meta represents the complex "meta" common attribute containing resource metadata.
// Reference: RFC 7643, Section 3.1
type Meta struct {
	ResourceType string `json:"resourceType,omitempty"`
	Created      string `json:"created,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
	Location     string `json:"location,omitempty"`
	Version      string `json:"version,omitempty"`
}

// Resource contains the SCIM common attributes shared by all SCIM resources.
// Reference: RFC 7643, Section 3.1
type Resource struct {
	Schemas    []string `json:"schemas"`
	ID         string   `json:"id,omitempty"`
	ExternalID string   `json:"externalId,omitempty"`
	Meta       *Meta    `json:"meta,omitempty"`
}

// HasSchema reports whether the resource declares the given schema URI (case-insensitive per RFC 7643).
func (r Resource) HasSchema(schemaURI string) bool {
	for _, s := range r.Schemas {
		if strings.EqualFold(s, schemaURI) {
			return true
		}
	}
	return false
}

// Name represents the components of a User's real name.
// Reference: RFC 7643, Section 4.1.1
type Name struct {
	Formatted       string `json:"formatted,omitempty"`
	FamilyName      string `json:"familyName,omitempty"`
	GivenName       string `json:"givenName,omitempty"`
	MiddleName      string `json:"middleName,omitempty"`
	HonorificPrefix string `json:"honorificPrefix,omitempty"`
	HonorificSuffix string `json:"honorificSuffix,omitempty"`
}

// MultiValuedAttribute represents a standard SCIM multi-valued attribute
// (used for emails, phoneNumbers, ims, photos, entitlements, roles, x509Certificates).
// Reference: RFC 7643, Section 2.4 & Section 4.1.2
type MultiValuedAttribute struct {
	Value   string `json:"value,omitempty"`
	Display string `json:"display,omitempty"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
	Ref     string `json:"$ref,omitempty"`
}

// Address represents a physical mailing address for a User.
// Reference: RFC 7643, Section 4.1.2
type Address struct {
	Formatted     string `json:"formatted,omitempty"`
	StreetAddress string `json:"streetAddress,omitempty"`
	Locality      string `json:"locality,omitempty"`
	Region        string `json:"region,omitempty"`
	PostalCode    string `json:"postalCode,omitempty"`
	Country       string `json:"country,omitempty"`
	Type          string `json:"type,omitempty"`
	Primary       bool   `json:"primary,omitempty"`
}

// GroupRef represents a read-only reference to a Group of which a resource is a member.
// Reference: RFC 7643, Section 4.1.2
type GroupRef struct {
	Value   string `json:"value,omitempty"`
	Ref     string `json:"$ref,omitempty"`
	Display string `json:"display,omitempty"`
	Type    string `json:"type,omitempty"` // "direct" or "indirect"
}

// Manager represents the User's manager within the Enterprise User Schema Extension.
// Reference: RFC 7643, Section 4.3
type Manager struct {
	Value       string `json:"value,omitempty"`
	Ref         string `json:"$ref,omitempty"`
	DisplayName string `json:"displayName,omitempty"`
}

// EnterpriseUser represents the SCIM Enterprise User Schema Extension
// ("urn:ietf:params:scim:schemas:extension:enterprise:2.0:User").
// Reference: RFC 7643, Section 4.3
type EnterpriseUser struct {
	EmployeeNumber string   `json:"employeeNumber,omitempty"`
	CostCenter     string   `json:"costCenter,omitempty"`
	Organization   string   `json:"organization,omitempty"`
	Division       string   `json:"division,omitempty"`
	Department     string   `json:"department,omitempty"`
	Manager        *Manager `json:"manager,omitempty"`
}

// User represents a SCIM 2.0 Core User Resource ("urn:ietf:params:scim:schemas:core:2.0:User")
// with optional EnterpriseUser and arbitrary schema extensions serialized as top-level URN keys.
// Reference: RFC 7643, Section 4.1 & Section 4.3
type User struct {
	Schemas           []string                   `json:"schemas"`
	ID                string                     `json:"id,omitempty"`
	ExternalID        string                     `json:"externalId,omitempty"`
	Meta              *Meta                      `json:"meta,omitempty"`
	UserName          string                     `json:"userName"`
	Name              *Name                      `json:"name,omitempty"`
	DisplayName       string                     `json:"displayName,omitempty"`
	NickName          string                     `json:"nickName,omitempty"`
	ProfileURL        string                     `json:"profileUrl,omitempty"`
	Title             string                     `json:"title,omitempty"`
	UserType          string                     `json:"userType,omitempty"`
	PreferredLanguage string                     `json:"preferredLanguage,omitempty"`
	Locale            string                     `json:"locale,omitempty"`
	Timezone          string                     `json:"timezone,omitempty"`
	Active            *bool                      `json:"active,omitempty"`
	Password          string                     `json:"password,omitempty"` // writeOnly, returned: never (RFC 7643 Section 4.1.1)
	Emails            []MultiValuedAttribute     `json:"emails,omitempty"`
	PhoneNumbers      []MultiValuedAttribute     `json:"phoneNumbers,omitempty"`
	IMs               []MultiValuedAttribute     `json:"ims,omitempty"`
	Photos            []MultiValuedAttribute     `json:"photos,omitempty"`
	Addresses         []Address                  `json:"addresses,omitempty"`
	Groups            []GroupRef                 `json:"groups,omitempty"`
	Entitlements      []MultiValuedAttribute     `json:"entitlements,omitempty"`
	Roles             []MultiValuedAttribute     `json:"roles,omitempty"`
	X509Certificates  []MultiValuedAttribute     `json:"x509Certificates,omitempty"`
	Enterprise        *EnterpriseUser            `json:"-"`
	Extensions        map[string]json.RawMessage `json:"-"`
}

// Sanitize returns a shallow copy of the User with write-only/never-returned fields
// (such as password) cleared for safe serialization in API responses.
// Reference: RFC 7643, Section 4.1.1
func (u User) Sanitize() User {
	u.Password = ""
	return u
}

// HasSchema reports whether the User declares the given schema URI.
func (u User) HasSchema(schemaURI string) bool {
	return Resource{Schemas: u.Schemas}.HasSchema(schemaURI)
}

type userAlias User

// MarshalJSON serializes User along with EnterpriseUser and any custom schema extensions
// as top-level JSON attributes keyed by their schema URN per RFC 7643 Section 3.3.
func (u User) MarshalJSON() ([]byte, error) {
	uCopy := u
	if len(uCopy.Schemas) == 0 {
		uCopy.Schemas = []string{SchemaUser}
	}
	if uCopy.Enterprise != nil && !uCopy.HasSchema(SchemaEnterpriseUser) {
		uCopy.Schemas = append(append([]string(nil), uCopy.Schemas...), SchemaEnterpriseUser)
	}
	for extURI := range uCopy.Extensions {
		if !uCopy.HasSchema(extURI) {
			uCopy.Schemas = append(append([]string(nil), uCopy.Schemas...), extURI)
		}
	}

	baseBytes, err := json.Marshal(userAlias(uCopy))
	if err != nil {
		return nil, err
	}
	if uCopy.Enterprise == nil && len(uCopy.Extensions) == 0 {
		return baseBytes, nil
	}

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(baseBytes, &raw); err != nil {
		return nil, err
	}
	for k, v := range uCopy.Extensions {
		raw[k] = v
	}
	if uCopy.Enterprise != nil {
		entBytes, err := json.Marshal(uCopy.Enterprise)
		if err != nil {
			return nil, err
		}
		raw[SchemaEnterpriseUser] = entBytes
	}
	return json.Marshal(raw)
}

// UnmarshalJSON parses a User JSON document, capturing the EnterpriseUser extension and
// any additional schema extensions (keys starting with "urn:") into Extensions.
func (u *User) UnmarshalJSON(data []byte) error {
	var alias userAlias
	if err := json.Unmarshal(data, &alias); err != nil {
		return err
	}
	*u = User(alias)

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	for k, v := range raw {
		if isJSONNull(v) {
			continue
		}
		if strings.EqualFold(k, SchemaEnterpriseUser) {
			var ent EnterpriseUser
			if err := json.Unmarshal(v, &ent); err != nil {
				return err
			}
			u.Enterprise = &ent
			continue
		}
		if strings.HasPrefix(strings.ToLower(k), "urn:") {
			if u.Extensions == nil {
				u.Extensions = make(map[string]json.RawMessage)
			}
			u.Extensions[k] = v
		}
	}
	return nil
}

// Member represents a member of a SCIM Group.
// Reference: RFC 7643, Section 4.2
type Member struct {
	Value   string `json:"value,omitempty"`
	Ref     string `json:"$ref,omitempty"`
	Display string `json:"display,omitempty"`
	Type    string `json:"type,omitempty"` // e.g., "User", "Group"
}

// Group represents a SCIM 2.0 Core Group Resource ("urn:ietf:params:scim:schemas:core:2.0:Group").
// Reference: RFC 7643, Section 4.2
type Group struct {
	Schemas     []string                   `json:"schemas"`
	ID          string                     `json:"id,omitempty"`
	ExternalID  string                     `json:"externalId,omitempty"`
	Meta        *Meta                      `json:"meta,omitempty"`
	DisplayName string                     `json:"displayName"`
	Members     []Member                   `json:"members,omitempty"`
	Extensions  map[string]json.RawMessage `json:"-"`
}

// HasSchema reports whether the Group declares the given schema URI.
func (g Group) HasSchema(schemaURI string) bool {
	return Resource{Schemas: g.Schemas}.HasSchema(schemaURI)
}

type groupAlias Group

// MarshalJSON serializes Group along with any schema extensions as top-level URN attributes.
func (g Group) MarshalJSON() ([]byte, error) {
	gCopy := g
	if len(gCopy.Schemas) == 0 {
		gCopy.Schemas = []string{SchemaGroup}
	}
	for extURI := range gCopy.Extensions {
		if !gCopy.HasSchema(extURI) {
			gCopy.Schemas = append(append([]string(nil), gCopy.Schemas...), extURI)
		}
	}
	baseBytes, err := json.Marshal(groupAlias(gCopy))
	if err != nil {
		return nil, err
	}
	if len(gCopy.Extensions) == 0 {
		return baseBytes, nil
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(baseBytes, &raw); err != nil {
		return nil, err
	}
	for k, v := range gCopy.Extensions {
		raw[k] = v
	}
	return json.Marshal(raw)
}

// UnmarshalJSON parses a Group JSON document, capturing any URN-keyed extensions into Extensions.
func (g *Group) UnmarshalJSON(data []byte) error {
	var alias groupAlias
	if err := json.Unmarshal(data, &alias); err != nil {
		return err
	}
	*g = Group(alias)

	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	for k, v := range raw {
		if isJSONNull(v) {
			continue
		}
		if strings.HasPrefix(strings.ToLower(k), "urn:") {
			if g.Extensions == nil {
				g.Extensions = make(map[string]json.RawMessage)
			}
			g.Extensions[k] = v
		}
	}
	return nil
}

// SupportedConfig represents a simple boolean feature toggle in ServiceProviderConfig.
// Reference: RFC 7643, Section 5
type SupportedConfig struct {
	Supported bool `json:"supported"`
}

// BulkConfig describes SCIM Bulk Operations support in ServiceProviderConfig.
// Reference: RFC 7643, Section 5
type BulkConfig struct {
	Supported      bool `json:"supported"`
	MaxOperations  int  `json:"maxOperations"`
	MaxPayloadSize int  `json:"maxPayloadSize"`
}

// FilterConfig describes SCIM Filter support in ServiceProviderConfig.
// Reference: RFC 7643, Section 5
type FilterConfig struct {
	Supported  bool `json:"supported"`
	MaxResults int  `json:"maxResults"`
}

// AuthenticationScheme describes an authentication mechanism supported by the SCIM Service Provider.
// Reference: RFC 7643, Section 5
type AuthenticationScheme struct {
	Type             string `json:"type"`
	Name             string `json:"name"`
	Description      string `json:"description"`
	SpecURI          string `json:"specUri,omitempty"`
	DocumentationURI string `json:"documentationUri,omitempty"`
	Primary          bool   `json:"primary,omitempty"`
}

// ServiceProviderConfig represents SCIM Service Provider Configuration metadata
// ("urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig").
// Reference: RFC 7643, Section 5
type ServiceProviderConfig struct {
	Schemas               []string               `json:"schemas"`
	DocumentationURI      string                 `json:"documentationUri,omitempty"`
	Patch                 SupportedConfig        `json:"patch"`
	Bulk                  BulkConfig             `json:"bulk"`
	Filter                FilterConfig           `json:"filter"`
	ChangePassword        SupportedConfig        `json:"changePassword"`
	Sort                  SupportedConfig        `json:"sort"`
	ETag                  SupportedConfig        `json:"etag"`
	AuthenticationSchemes []AuthenticationScheme `json:"authenticationSchemes"`
	Meta                  *Meta                  `json:"meta,omitempty"`
}

// SchemaExtension references a schema extension associated with a ResourceType.
// Reference: RFC 7643, Section 6
type SchemaExtension struct {
	Schema   string `json:"schema"`
	Required bool   `json:"required"`
}

// ResourceType represents metadata about a SCIM Resource Type
// ("urn:ietf:params:scim:schemas:core:2.0:ResourceType").
// Reference: RFC 7643, Section 6
type ResourceType struct {
	Schemas          []string          `json:"schemas"`
	ID               string            `json:"id,omitempty"`
	Name             string            `json:"name"`
	Description      string            `json:"description,omitempty"`
	Endpoint         string            `json:"endpoint"`
	Schema           string            `json:"schema"`
	SchemaExtensions []SchemaExtension `json:"schemaExtensions,omitempty"`
	Meta             *Meta             `json:"meta,omitempty"`
}

// Attribute represents an attribute definition within a SCIM Schema discovery resource.
// Reference: RFC 7643, Section 7
type Attribute struct {
	Name            string      `json:"name"`
	Type            string      `json:"type"`
	SubAttributes   []Attribute `json:"subAttributes,omitempty"`
	MultiValued     bool        `json:"multiValued"`
	Description     string      `json:"description,omitempty"`
	Required        bool        `json:"required"`
	CanonicalValues []string    `json:"canonicalValues,omitempty"`
	CaseExact       bool        `json:"caseExact"`
	Mutability      string      `json:"mutability,omitempty"`
	Returned        string      `json:"returned,omitempty"`
	Uniqueness      string      `json:"uniqueness,omitempty"`
	ReferenceTypes  []string    `json:"referenceTypes,omitempty"`
}

// Schema represents a SCIM Schema discovery resource
// ("urn:ietf:params:scim:schemas:core:2.0:Schema").
// Reference: RFC 7643, Section 7
type Schema struct {
	Schemas     []string    `json:"schemas,omitempty"`
	ID          string      `json:"id"`
	Name        string      `json:"name,omitempty"`
	Description string      `json:"description,omitempty"`
	Attributes  []Attribute `json:"attributes,omitempty"`
	Meta        *Meta       `json:"meta,omitempty"`
}
