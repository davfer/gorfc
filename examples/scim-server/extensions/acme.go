package extensions

import (
	"strings"

	"github.com/davfer/gorfc/rfc7643"
	"github.com/davfer/gorfc/rfc7644"
)

// SchemaAcmeUser is a custom company SCIM User Schema Extension URN demonstrating
// how enterprises extend RFC 7643 Core User alongside RFC 7643 EnterpriseUser.
// Reference: RFC 7643, Section 3.3 & Section 7
const SchemaAcmeUser = "urn:example:params:scim:schemas:extension:acme:2.0:User"

// AcmeUserExtension represents Acme Corp's custom SCIM User attributes.
// Struct tags (`json` and `scim`) drive automatic scim/patch validation and mutability enforcement.
type AcmeUserExtension struct {
	BadgeID        string   `json:"badgeId,omitempty" scim:"immutable"`
	ClearanceLevel string   `json:"clearanceLevel,omitempty"`
	Tags           []string `json:"tags,omitempty"`
}

// AcmeUserSchema returns the RFC 7643 Section 7 Schema discovery descriptor served at
// GET /Schemas/urn:example:params:scim:schemas:extension:acme:2.0:User.
func AcmeUserSchema(baseURL string) rfc7643.Schema {
	meta := &rfc7643.Meta{ResourceType: rfc7643.ResourceTypeSchema}
	if baseURL != "" {
		meta.Location = strings.TrimRight(baseURL, "/") + rfc7644.EndpointSchemas + "/" + SchemaAcmeUser
	}
	return rfc7643.Schema{
		Schemas:     []string{rfc7643.SchemaSchema},
		ID:          SchemaAcmeUser,
		Name:        "AcmeUser",
		Description: "Acme Corp Custom User Extension",
		Attributes: []rfc7643.Attribute{
			{
				Name:       "badgeId",
				Type:       rfc7643.TypeString,
				Mutability: rfc7643.MutabilityImmutable,
				Returned:   rfc7643.ReturnedDefault,
				Uniqueness: rfc7643.UniquenessServer,
			},
			{
				Name:            "clearanceLevel",
				Type:            rfc7643.TypeString,
				CanonicalValues: []string{"public", "internal", "confidential", "restricted"},
				Mutability:      rfc7643.MutabilityReadWrite,
				Returned:        rfc7643.ReturnedDefault,
			},
			{
				Name:        "tags",
				Type:        rfc7643.TypeString,
				MultiValued: true,
				Mutability:  rfc7643.MutabilityReadWrite,
				Returned:    rfc7643.ReturnedDefault,
			},
		},
		Meta: meta,
	}
}
