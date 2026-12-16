package rfc7643

import (
	"encoding/json"
	"errors"
	"testing"
)

func TestUser_JSONRoundTripWithEnterpriseAndCustomExtensions(t *testing.T) {
	active := true
	user := User{
		Schemas:  []string{SchemaUser},
		ID:       "2819c223-7f76-453a-919d-413861904646",
		UserName: "bjensen@example.com",
		Name: &Name{
			Formatted:  "Ms. Barbara J Jensen, III",
			FamilyName: "Jensen",
			GivenName:  "Barbara",
		},
		Active:   &active,
		Password: "top-secret-password",
		Emails: []MultiValuedAttribute{
			{Value: "bjensen@example.com", Type: AttrTypeWork, Primary: true},
		},
		Enterprise: &EnterpriseUser{
			EmployeeNumber: "701984",
			Department:     "Tour Operations",
			Manager: &Manager{
				Value:       "26118915-6090-4610-87e4-49d8ca9f808d",
				DisplayName: "John Smith",
			},
		},
		Extensions: map[string]json.RawMessage{
			"urn:example:params:scim:schemas:extension:custom:2.0:User": json.RawMessage(`{"badgeId":"B-42"}`),
		},
	}

	// Sanitize must strip write-only password before API response serialization
	sanitized := user.Sanitize()
	if sanitized.Password != "" {
		t.Fatalf("expected sanitized password to be empty, got %q", sanitized.Password)
	}
	if user.Password != "top-secret-password" {
		t.Fatal("Sanitize must not mutate original User")
	}

	raw, err := json.Marshal(sanitized)
	if err != nil {
		t.Fatalf("Marshal user failed: %v", err)
	}

	var decoded User
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("Unmarshal user failed: %v", err)
	}

	if !decoded.HasSchema(SchemaUser) || !decoded.HasSchema(SchemaEnterpriseUser) {
		t.Fatalf("expected core & enterprise schemas, got %v", decoded.Schemas)
	}
	if decoded.Password != "" {
		t.Fatal("password should not appear in sanitized JSON")
	}
	if decoded.Enterprise == nil || decoded.Enterprise.EmployeeNumber != "701984" || decoded.Enterprise.Manager.DisplayName != "John Smith" {
		t.Fatalf("unexpected enterprise extension: %+v", decoded.Enterprise)
	}
	if string(decoded.Extensions["urn:example:params:scim:schemas:extension:custom:2.0:User"]) != `{"badgeId":"B-42"}` {
		t.Fatalf("unexpected custom extension: %s", string(decoded.Extensions["urn:example:params:scim:schemas:extension:custom:2.0:User"]))
	}
}

func TestGroup_JSONRoundTripAndValidation(t *testing.T) {
	g := Group{
		Schemas:     []string{SchemaGroup},
		DisplayName: "Tour Guides",
		Members: []Member{
			{Value: "user-1", Display: "Babs Jensen", Type: MemberTypeUser},
		},
		Extensions: map[string]json.RawMessage{
			"urn:example:params:scim:schemas:extension:org:2.0:Group": json.RawMessage(`{"tier":"gold"}`),
		},
	}
	if err := g.Validate(); err != nil {
		t.Fatalf("expected valid group, got %v", err)
	}

	b, err := json.Marshal(g)
	if err != nil {
		t.Fatalf("marshal group: %v", err)
	}
	var out Group
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal group: %v", err)
	}
	if out.DisplayName != "Tour Guides" || len(out.Members) != 1 {
		t.Fatalf("unexpected group: %+v", out)
	}
	if string(out.Extensions["urn:example:params:scim:schemas:extension:org:2.0:Group"]) != `{"tier":"gold"}` {
		t.Fatalf("unexpected group extension: %+v", out.Extensions)
	}
}

func TestValidationHelpers(t *testing.T) {
	for _, valid := range []string{"userName", "family_name", "custom-attr1", "$ref"} {
		if !IsValidAttrName(valid) {
			t.Errorf("expected valid attr name: %q", valid)
		}
	}
	for _, invalid := range []string{"", "1bad", "-bad", "bad name", "bad.name"} {
		if IsValidAttrName(invalid) {
			t.Errorf("expected invalid attr name: %q", invalid)
		}
	}

	if !IsValidSchemaURI(SchemaUser) || IsValidSchemaURI("https://example.com") || IsValidSchemaURI("urn:bad uri") {
		t.Fatal("unexpected IsValidSchemaURI result")
	}

	if err := (User{}).Validate(); !errors.Is(err, ErrMissingSchemas) {
		t.Fatalf("expected ErrMissingSchemas, got %v", err)
	}
	if err := (User{Schemas: []string{SchemaUser}}).Validate(); !errors.Is(err, ErrMissingUserName) {
		t.Fatalf("expected ErrMissingUserName, got %v", err)
	}
	if err := (Group{Schemas: []string{SchemaGroup}}).Validate(); !errors.Is(err, ErrMissingDisplayName) {
		t.Fatalf("expected ErrMissingDisplayName, got %v", err)
	}
}

func TestUnmarshalNullExtensionsIgnored(t *testing.T) {
	rawUser := `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"nulltest","urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":null,"urn:example:custom:null":null}`
	var u User
	if err := json.Unmarshal([]byte(rawUser), &u); err != nil {
		t.Fatalf("unmarshal user with null extensions: %v", err)
	}
	if u.Enterprise != nil {
		t.Fatalf("expected nil Enterprise for JSON null, got %+v", u.Enterprise)
	}
	if len(u.Extensions) != 0 {
		t.Fatalf("expected empty Extensions for JSON null, got %+v", u.Extensions)
	}
}
