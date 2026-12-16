package patch

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/davfer/gorfc/rfc7643"
	"github.com/davfer/gorfc/rfc7644"
	"github.com/davfer/gorfc/rfc9944"
)

type customProfile struct {
	Title      string `json:"title,omitempty"`
	Department string `json:"department,omitempty"`
}

type customContact struct {
	Type  string `json:"type"`
	Email string `json:"email"`
	Label string `json:"label,omitempty"`
}

type customAccount struct {
	ID          string          `json:"id" scim:"readOnly"`
	TenantCode  string          `json:"tenantCode,omitempty" scim:"immutable"`
	DisplayName string          `json:"displayName,omitempty"`
	Active      bool            `json:"active"`
	Profile     *customProfile  `json:"profile,omitempty"`
	Tags        []string        `json:"tags,omitempty"`
	Contacts    []customContact `json:"contacts,omitempty"`
}

func TestBuilderAndPathBuilder(t *testing.T) {
	emailPath := Path("emails").Where("type", rfc7644.OpEqual, "work").Sub("value").String()
	if emailPath != `emails[type eq "work"].value` {
		t.Fatalf("unexpected PathBuilder output: %q", emailPath)
	}

	extPath := ExtPath(rfc7643.SchemaEnterpriseUser, "department")
	if extPath != rfc7643.SchemaEnterpriseUser+":department" {
		t.Fatalf("unexpected ExtPath: %q", extPath)
	}

	op, err := NewBuilder().
		Replace("displayName", "Alice Updated").
		Add("tags", []string{"vip", "beta"}).
		ReplaceWhere("contacts", `type eq "work"`, "email", "alice.work@example.com").
		RemoveWhere("contacts", `type eq "home"`, "").
		Build()
	if err != nil {
		t.Fatalf("Builder.Build() failed: %v", err)
	}
	if len(op.Operations) != 4 {
		t.Fatalf("expected 4 operations, got %d", len(op.Operations))
	}

	rawJSON, err := NewBuilder().Replace("displayName", "Bob").MarshalJSON()
	if err != nil {
		t.Fatalf("Builder.MarshalJSON() failed: %v", err)
	}
	parsed, err := Parse(rawJSON)
	if err != nil {
		t.Fatalf("Parse() failed: %v", err)
	}
	if len(parsed.Operations) != 1 || parsed.Operations[0].Path.Attribute != "displayName" {
		t.Fatalf("unexpected parsed patch: %+v", parsed)
	}
}

func TestApply_CustomStruct_ArraysNestedAndCaseInsensitive(t *testing.T) {
	acct := customAccount{
		ID:          "acct-1",
		DisplayName: "Alice",
		Active:      true,
		Profile:     &customProfile{Title: "Engineer", Department: "Platform"},
		Tags:        []string{"alpha", "beta"},
		Contacts: []customContact{
			{Type: "work", Email: "old@corp.example", Label: "Primary"},
			{Type: "home", Email: "home@personal.example"},
		},
	}

	op, err := NewBuilder().
		// Immutable field can be set once when initially empty
		Add("tenantCode", "acme-01").
		// Case-insensitive attribute & sub-attribute paths
		Replace("DISPLAYNAME", "Alice Smith").
		Replace("PROFILE.TITLE", "Staff Engineer").
		// Add single item + array with duplicate ("alpha" already exists -> deduplicated)
		Add("tags", "gamma").
		Add("tags", []string{"alpha", "delta"}).
		// Remove specific primitive element using value filter
		Remove(Path("tags").Where("value", rfc7644.OpEqual, "beta").String()).
		// Add complex element to slice
		Add("contacts", customContact{Type: "other", Email: "backup@example.com"}).
		// Update sub-attribute of matching complex slice element (case-insensitive path)
		Replace(`CONTACTS[TYPE eq "work"].EMAIL`, "new@corp.example").
		// Remove sub-attribute from matching complex slice element
		Remove(`contacts[type eq "work"].label`).
		// Remove matching complex slice element
		RemoveWhere("contacts", `type eq "home"`, "").
		Build()
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}

	if err := Apply(&acct, op); err != nil {
		t.Fatalf("Apply failed: %v", err)
	}

	if acct.TenantCode != "acme-01" {
		t.Fatalf("expected TenantCode=acme-01, got %q", acct.TenantCode)
	}
	if acct.DisplayName != "Alice Smith" {
		t.Fatalf("expected DisplayName='Alice Smith', got %q", acct.DisplayName)
	}
	if acct.Profile == nil || acct.Profile.Title != "Staff Engineer" || acct.Profile.Department != "Platform" {
		t.Fatalf("unexpected Profile: %+v", acct.Profile)
	}
	expectedTags := []string{"alpha", "gamma", "delta"}
	if len(acct.Tags) != len(expectedTags) {
		t.Fatalf("expected tags %v, got %v", expectedTags, acct.Tags)
	}
	for i := range expectedTags {
		if acct.Tags[i] != expectedTags[i] {
			t.Fatalf("expected tags %v, got %v", expectedTags, acct.Tags)
		}
	}
	if len(acct.Contacts) != 2 {
		t.Fatalf("expected 2 contacts after add+remove, got %+v", acct.Contacts)
	}
	if acct.Contacts[0].Email != "new@corp.example" || acct.Contacts[0].Label != "" {
		t.Fatalf("unexpected work contact: %+v", acct.Contacts[0])
	}
	if acct.Contacts[1].Type != "other" || acct.Contacts[1].Email != "backup@example.com" {
		t.Fatalf("unexpected other contact: %+v", acct.Contacts[1])
	}
}

func TestApply_ValidationMutabilityAndAtomicity(t *testing.T) {
	acct := customAccount{
		ID:          "acct-1",
		TenantCode:  "locked-tenant",
		DisplayName: "Original Name",
		Active:      true,
		Tags:        []string{"alpha"},
	}

	// 1. ReadOnly attribute rejected with mutability AND atomicity preserves DisplayName
	roPatch, err := NewBuilder().
		Replace("displayName", "Should Rollback").
		Replace("id", "hacked-id").
		Build()
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	err = Apply(&acct, roPatch)
	scimErr, ok := err.(rfc7644.ErrorResponse)
	if !ok || scimErr.SCIMType != rfc7644.ErrMutability {
		t.Fatalf("expected mutability ErrorResponse, got %v", err)
	}
	if acct.DisplayName != "Original Name" || acct.ID != "acct-1" {
		t.Fatalf("atomicity violated after failed patch: %+v", acct)
	}

	// 2. Immutable attribute cannot be changed once set
	immPatch, _ := NewBuilder().
		Replace("displayName", "Should Rollback 2").
		Replace("tenantCode", "different-tenant").
		Build()
	err = Apply(&acct, immPatch)
	if scimErr, ok := err.(rfc7644.ErrorResponse); !ok || scimErr.SCIMType != rfc7644.ErrMutability {
		t.Fatalf("expected mutability ErrorResponse for immutable field, got %v", err)
	}
	if acct.DisplayName != "Original Name" || acct.TenantCode != "locked-tenant" {
		t.Fatalf("atomicity violated after immutable failure: %+v", acct)
	}

	// 3. Unknown path rejected with invalidPath
	unknownPatch, _ := NewBuilder().Replace("nonExistentField", "x").Build()
	err = Apply(&acct, unknownPatch)
	if scimErr, ok := err.(rfc7644.ErrorResponse); !ok || scimErr.SCIMType != rfc7644.ErrInvalidPath {
		t.Fatalf("expected invalidPath ErrorResponse, got %v", err)
	}

	// 4. Value filter on singular field rejected with invalidPath
	singularFilterPatch, _ := NewBuilder().Replace(`displayName[value eq "Original Name"]`, "x").Build()
	err = Apply(&acct, singularFilterPatch)
	if scimErr, ok := err.(rfc7644.ErrorResponse); !ok || scimErr.SCIMType != rfc7644.ErrInvalidPath {
		t.Fatalf("expected invalidPath for value filter on singular field, got %v", err)
	}

	// 5. Wrong value type rejected with invalidValue
	wrongTypePatch, _ := NewBuilder().Replace("active", "not-a-bool").Build()
	err = Apply(&acct, wrongTypePatch)
	if scimErr, ok := err.(rfc7644.ErrorResponse); !ok || scimErr.SCIMType != rfc7644.ErrInvalidValue {
		t.Fatalf("expected invalidValue for string on bool field, got %v", err)
	}

	// 6. Unmatched value filter on remove returns noTarget (unless WithIgnoreNoTargetOnRemove is enabled)
	noMatchPatch, _ := NewBuilder().Remove(`tags[value eq "missing"]`).Build()
	err = Apply(&acct, noMatchPatch)
	if scimErr, ok := err.(rfc7644.ErrorResponse); !ok || scimErr.SCIMType != rfc7644.ErrNoTarget {
		t.Fatalf("expected noTarget for unmatched remove filter, got %v", err)
	}
	if err := Apply(&acct, noMatchPatch, WithIgnoreNoTargetOnRemove(true)); err != nil {
		t.Fatalf("expected noTarget ignored when configured, got %v", err)
	}
}

func TestApply_SCIMUserGroupAndDevice(t *testing.T) {
	// 1. rfc7643.User with Enterprise extension (auto-registered) + omitted-path root patch
	active := true
	user := rfc7643.User{
		Schemas:  []string{rfc7643.SchemaUser},
		ID:       "user-1",
		UserName: "bjensen",
		Active:   &active,
		Emails: []rfc7643.MultiValuedAttribute{
			{Value: "bjensen@old.example", Type: rfc7643.AttrTypeWork, Primary: true},
		},
	}

	userSchema, err := SchemaFor[rfc7643.User]()
	if err != nil {
		t.Fatalf("SchemaFor[User] failed: %v", err)
	}
	userSchema.SetReadOnly("id", "meta", "groups")

	userPatch, err := NewBuilder().
		ReplaceRoot(map[string]any{
			"displayName":    "Babs Jensen",
			"name.givenName": "Barbara",
			rfc7643.SchemaEnterpriseUser: map[string]any{
				"department": "Tour Operations",
			},
		}).
		Replace(ExtPath(rfc7643.SchemaEnterpriseUser, "employeeNumber"), "701984").
		ReplaceWhere("emails", `type eq "work"`, "value", "bjensen@new.example").
		Build()
	if err != nil {
		t.Fatalf("Build user patch: %v", err)
	}

	if err := Apply(&user, userPatch, WithSchema(userSchema)); err != nil {
		t.Fatalf("Apply user patch failed: %v", err)
	}
	if user.DisplayName != "Babs Jensen" || user.Name == nil || user.Name.GivenName != "Barbara" {
		t.Fatalf("unexpected patched user core fields: %+v", user)
	}
	if user.Enterprise == nil || user.Enterprise.Department != "Tour Operations" || user.Enterprise.EmployeeNumber != "701984" {
		t.Fatalf("unexpected patched enterprise extension: %+v", user.Enterprise)
	}
	if !user.HasSchema(rfc7643.SchemaEnterpriseUser) {
		t.Fatalf("expected enterprise schema URN to be added to schemas: %v", user.Schemas)
	}
	if len(user.Emails) != 1 || user.Emails[0].Value != "bjensen@new.example" {
		t.Fatalf("unexpected patched emails: %+v", user.Emails)
	}

	// 2. rfc7643.Group member add & remove
	group := rfc7643.Group{
		Schemas:     []string{rfc7643.SchemaGroup},
		ID:          "group-1",
		DisplayName: "Admins",
		Members: []rfc7643.Member{
			{Value: "u1", Display: "User One"},
			{Value: "u2", Display: "User Two"},
		},
	}
	groupPatch, err := NewBuilder().
		Add("members", rfc7643.Member{Value: "u3", Display: "User Three"}).
		Remove(Path("members").Where("value", rfc7644.OpEqual, "u1").String()).
		Build()
	if err != nil {
		t.Fatalf("Build group patch: %v", err)
	}
	if err := Apply(&group, groupPatch); err != nil {
		t.Fatalf("Apply group patch failed: %v", err)
	}
	if len(group.Members) != 2 || group.Members[0].Value != "u2" || group.Members[1].Value != "u3" {
		t.Fatalf("unexpected patched group members: %+v", group.Members)
	}

	// 3. rfc9944.Device with BLE extension
	devActive := true
	dev := rfc9944.Device{
		Schemas:     []string{rfc9944.SchemaDevice, rfc9944.SchemaBLE},
		DisplayName: "Heart Monitor",
		Active:      &devActive,
		BLE: &rfc9944.BLEExtension{
			DeviceMacAddress: "2C:54:91:88:C9:E2",
			VersionSupport:   []string{"5.3"},
			PairingMethods:   []string{rfc9944.SchemaPairingNull},
		},
	}
	devPatch, err := NewBuilder().
		Add(ExtPath(rfc9944.SchemaBLE, "versionSupport"), "5.4").
		Replace("active", false).
		Build()
	if err != nil {
		t.Fatalf("Build device patch: %v", err)
	}
	if err := Apply(&dev, devPatch); err != nil {
		t.Fatalf("Apply device patch failed: %v", err)
	}
	if dev.Active == nil || *dev.Active != false {
		t.Fatalf("expected device active=false, got %v", dev.Active)
	}
	if dev.BLE == nil || len(dev.BLE.VersionSupport) != 2 || dev.BLE.VersionSupport[1] != "5.4" {
		t.Fatalf("unexpected BLE versionSupport: %+v", dev.BLE)
	}
}

func TestEvalFilter_AndParseRequest(t *testing.T) {
	doc := map[string]any{
		"userName": "bjensen",
		"active":   true,
		"age":      float64(32),
		"meta": map[string]any{
			"lastModified": "2025-05-13T04:42:34Z",
		},
		"emails": []any{
			map[string]any{"type": "work", "value": "bjensen@example.com"},
			map[string]any{"type": "home", "value": "babs@home.org"},
		},
	}

	cases := []struct {
		filter string
		want   bool
	}{
		{`userName eq "BJENSEN"`, true},
		{`userName sw "bj" and active eq true`, true},
		{`age gt 30 and age le 32`, true},
		{`meta.lastModified gt "2024-01-01T00:00:00Z"`, true},
		{`emails[type eq "work" and value ew "@example.com"]`, true},
		{`not (emails[type eq "other"])`, true},
		{`title pr`, false},
	}
	for _, tc := range cases {
		expr, err := rfc7644.ParseFilter(tc.filter)
		if err != nil {
			t.Fatalf("ParseFilter(%q) failed: %v", tc.filter, err)
		}
		got, err := EvalFilter(expr, doc)
		if err != nil {
			t.Fatalf("EvalFilter(%q) error: %v", tc.filter, err)
		}
		if got != tc.want {
			t.Errorf("EvalFilter(%q) = %v, want %v", tc.filter, got, tc.want)
		}
	}

	// ParseRequest + ApplyMap end-to-end
	body, _ := NewBuilder().Replace("userName", "bjensen2").MarshalJSON()
	req := httptest.NewRequest(http.MethodPatch, "/Users/1", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", rfc7644.MediaTypeSCIMJSON)
	pp, err := ParseRequest(req)
	if err != nil {
		t.Fatalf("ParseRequest failed: %v", err)
	}
	updated, err := pp.ApplyMap(doc)
	if err != nil {
		t.Fatalf("ApplyMap failed: %v", err)
	}
	if updated["userName"] != "bjensen2" || doc["userName"] != "bjensen" {
		t.Fatalf("ApplyMap should return new map without mutating original: orig=%v updated=%v", doc["userName"], updated["userName"])
	}

	// ParseReader & ParseString decoupled from HTTP, applied later to a Go struct
	acctPatchJSON := `{
		"schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations": [
			{"op": "replace", "path": "displayName", "value": "Later Applied"},
			{"op": "add", "path": "tags", "value": "async"}
		]
	}`
	parsedFromReader, err := ParseReader(strings.NewReader(acctPatchJSON))
	if err != nil {
		t.Fatalf("ParseReader failed: %v", err)
	}
	acct := customAccount{ID: "acct-9", DisplayName: "Before", Tags: []string{"init"}}
	if err := parsedFromReader.Apply(&acct); err != nil {
		t.Fatalf("ParsedPatch.Apply failed: %v", err)
	}
	if acct.DisplayName != "Later Applied" || len(acct.Tags) != 2 || acct.Tags[1] != "async" {
		t.Fatalf("unexpected acct after deferred Apply: %+v", acct)
	}

	parsedFromStr, err := ParseString(acctPatchJSON)
	if err != nil {
		t.Fatalf("ParseString failed: %v", err)
	}
	acct2 := customAccount{ID: "acct-10", DisplayName: "Before 2"}
	if err := ApplyParsed(&acct2, parsedFromStr); err != nil {
		t.Fatalf("ApplyParsed failed: %v", err)
	}
	if acct2.DisplayName != "Later Applied" {
		t.Fatalf("unexpected acct2 after ApplyParsed: %+v", acct2)
	}
	_ = json.Valid(body)
}

type accountWithHooks struct {
	ID           string          `json:"id" scim:"readOnly"`
	DisplayName  string          `json:"displayName,omitempty"`
	Version      int             `json:"version"`
	Contacts     []customContact `json:"contacts,omitempty"`
	PasswordHash string          `json:"-"`
	AuditTrail   []string        `json:"-"`
}

func TestApply_ModifiersInterceptorsAndLifecycleHooks(t *testing.T) {
	acct := accountWithHooks{
		ID:          "u-1",
		DisplayName: "Alice",
		Version:     1,
		Contacts: []customContact{
			{Type: "work", Email: "old@example.com"},
		},
	}

	op, err := NewBuilder().
		// Virtual path handled by WithPathHandler (writes into json:"-" PasswordHash)
		Replace("password", "my-raw-secret").
		// Value filter sub-attribute normalized by WithPathModifier("contacts.email", ...)
		ReplaceWhere("contacts", `type eq "work"`, "email", "  ALICE.WORK@EXAMPLE.COM  ").
		// Omitted-path root update also triggers WithPathModifier("displayName", ...)
		ReplaceRoot(map[string]any{"displayName": "  Alice Wonderland  "}).
		// Intercepted alias path rewritten by WithOpInterceptor
		Add("ignoredVirtualOp", "noop").
		Build()
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}

	beforeCalled := false
	err = Apply(&acct, op,
		WithBeforeApply(func(a *accountWithHooks, _ *ParsedPatch) error {
			beforeCalled = true
			a.AuditTrail = append(a.AuditTrail, "before")
			return nil
		}),
		WithOpInterceptor(func(po *ParsedOperation) (bool, error) {
			if po.HasPath && po.Path.Attribute == "ignoredVirtualOp" {
				return true, nil // handled & skipped
			}
			return false, nil
		}),
		WithPathModifier("contacts.email", func(po *ParsedOperation) error {
			if s, ok := po.Value.(string); ok {
				po.Value = strings.ToLower(strings.TrimSpace(s))
			}
			return nil
		}),
		WithPathModifier("displayName", func(po *ParsedOperation) error {
			if s, ok := po.Value.(string); ok {
				po.Value = strings.TrimSpace(s)
			}
			return nil
		}),
		WithPathHandler("password", func(a *accountWithHooks, po ParsedOperation) error {
			raw, _ := po.Value.(string)
			a.PasswordHash = "hashed:" + raw
			return nil
		}),
		WithModifier(func(a *accountWithHooks, po ParsedOperation) error {
			a.AuditTrail = append(a.AuditTrail, po.Op+":"+po.Path.String())
			return nil
		}),
		WithAfterApply(func(a *accountWithHooks, _ *ParsedPatch) error {
			a.Version++
			a.AuditTrail = append(a.AuditTrail, "after")
			return nil
		}),
	)
	if err != nil {
		t.Fatalf("Apply with hooks failed: %v", err)
	}

	if !beforeCalled {
		t.Fatal("expected WithBeforeApply to be called")
	}
	if acct.PasswordHash != "hashed:my-raw-secret" {
		t.Fatalf("expected PasswordHash='hashed:my-raw-secret', got %q", acct.PasswordHash)
	}
	if acct.Contacts[0].Email != "alice.work@example.com" {
		t.Fatalf("expected normalized email, got %q", acct.Contacts[0].Email)
	}
	if acct.DisplayName != "Alice Wonderland" {
		t.Fatalf("expected trimmed displayName, got %q", acct.DisplayName)
	}
	if acct.Version != 2 {
		t.Fatalf("expected Version bumped to 2, got %d", acct.Version)
	}
	if len(acct.AuditTrail) != 5 || acct.AuditTrail[0] != "before" || acct.AuditTrail[4] != "after" {
		t.Fatalf("unexpected AuditTrail: %v", acct.AuditTrail)
	}
}

func TestApply_ModifierErrorRollsBackAtomically(t *testing.T) {
	acct := accountWithHooks{
		ID:           "u-1",
		DisplayName:  "Original",
		Version:      1,
		PasswordHash: "old-hash",
	}

	op, err := NewBuilder().
		Replace("password", "new-secret").
		Replace("displayName", "Mutated").
		Build()
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}

	err = Apply(&acct, op,
		WithPathHandler("password", func(a *accountWithHooks, po ParsedOperation) error {
			a.PasswordHash = "new-hash"
			return nil
		}),
		WithAfterApply(func(a *accountWithHooks, _ *ParsedPatch) error {
			return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, "business invariant failed")
		}),
	)
	if err == nil {
		t.Fatal("expected error from WithAfterApply")
	}
	if acct.DisplayName != "Original" || acct.PasswordHash != "old-hash" || acct.Version != 1 {
		t.Fatalf("atomicity violated after hook error: %+v", acct)
	}
}

func TestApply_SharedSchemaNoRaceWithAllowUnknownOverride(t *testing.T) {
	sharedSchema, err := SchemaFor[accountWithHooks]()
	if err != nil {
		t.Fatalf("SchemaFor failed: %v", err)
	}
	unknownOp, err := NewBuilder().Replace("nonExistentAttr", "x").Build()
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			acct := accountWithHooks{ID: "u-1", DisplayName: "A"}
			if err := Apply(&acct, unknownOp, WithSchema(sharedSchema), WithAllowUnknownPaths(true)); err != nil {
				t.Errorf("expected allowUnknown=true to succeed, got %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			acct := accountWithHooks{ID: "u-2", DisplayName: "B"}
			if err := Apply(&acct, unknownOp, WithSchema(sharedSchema), WithAllowUnknownPaths(false)); err == nil {
				t.Errorf("expected allowUnknown=false to fail on unknown path")
			}
		}()
	}
	wg.Wait()

	// Verify sharedSchema itself was not mutated to allowUnknown=true
	acct := accountWithHooks{ID: "u-3", DisplayName: "C"}
	if err := Apply(&acct, unknownOp, WithSchema(sharedSchema)); err == nil {
		t.Fatal("shared schema allowUnknown was unexpectedly mutated")
	}
}

func TestApply_FilteredSliceObjectAddRespectsImmutable(t *testing.T) {
	type badge struct {
		Kind   string `json:"kind"`
		Serial string `json:"serial" scim:"immutable"`
		Label  string `json:"label,omitempty"`
	}
	type holder struct {
		Badges []badge `json:"badges,omitempty"`
	}

	h := holder{
		Badges: []badge{{Kind: "primary", Serial: "SN-001", Label: "Old"}},
	}

	op, err := NewBuilder().
		Add(`badges[kind eq "primary"]`, map[string]any{"serial": "SN-999", "label": "New"}).
		Build()
	if err != nil {
		t.Fatalf("Build failed: %v", err)
	}
	err = Apply(&h, op)
	var scimErr rfc7644.ErrorResponse
	if !errors.As(err, &scimErr) || scimErr.SCIMType != rfc7644.ErrMutability {
		t.Fatalf("expected mutability error on immutable sub-attribute in slice add, got %v", err)
	}
	if h.Badges[0].Serial != "SN-001" || h.Badges[0].Label != "Old" {
		t.Fatalf("expected atomic rollback, got %+v", h.Badges)
	}
}
