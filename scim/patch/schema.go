package patch

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"strings"

	"github.com/davfer/gorfc/rfc7643"
	"github.com/davfer/gorfc/rfc7644"
	"github.com/davfer/gorfc/rfc9944"
)

// FieldKind describes the JSON/Go kind of a reflected struct field.
type FieldKind int

const (
	KindAny FieldKind = iota
	KindString
	KindBool
	KindInt
	KindFloat
	KindObject
	KindSlice
)

// FieldSchema describes a single SCIM attribute reflected from a Go struct's json/scim tags.
type FieldSchema struct {
	JSONName    string
	Kind        FieldKind
	MultiValued bool
	Mutability  string // rfc7643.MutabilityReadWrite (default), MutabilityReadOnly, MutabilityImmutable, MutabilityWriteOnly
	CaseExact   bool
	Elem        *FieldSchema            // Element schema when Kind == KindSlice
	Fields      map[string]*FieldSchema // Lowercased JSON name -> sub-field schema when Kind == KindObject
}

// Schema holds the reflected SCIM attribute tree (core fields + registered URN extensions)
// derived from a Go struct's json and optional scim tags.
//
// Supported `scim` struct tag directives (comma-separated):
//   - `readOnly` / `mutability=readOnly`
//   - `immutable` / `mutability=immutable`
//   - `writeOnly` / `mutability=writeOnly`
//   - `caseExact`
//   - `extension=<schema-urn>` (registers a field as a top-level SCIM schema extension URN)
type Schema struct {
	Fields       map[string]*FieldSchema            // Lowercased JSON name -> FieldSchema
	Extensions   map[string]map[string]*FieldSchema // Lowercased schema URN -> (lowercased attr -> FieldSchema)
	ExtensionURN map[string]string                  // Lowercased schema URN -> canonical schema URN
	allowUnknown bool
}

// SchemaFor reflects a SCIM patch Schema from the Go struct type T.
func SchemaFor[T any]() (*Schema, error) {
	var zero T
	return ReflectSchema(zero)
}

// ReflectSchema reflects a SCIM patch Schema from a Go struct value or pointer using its `json`
// and optional `scim` struct tags. Standard gorfc SCIM resources (rfc7643.User, rfc9944.Device)
// automatically register their known schema extensions.
func ReflectSchema(sample any) (*Schema, error) {
	if sample == nil {
		return nil, fmt.Errorf("patch: cannot reflect schema from nil value")
	}
	t := reflect.TypeOf(sample)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t.Kind() != reflect.Struct {
		return nil, fmt.Errorf("patch: schema target must be a struct, got %s", t.Kind())
	}

	s := &Schema{
		Fields:       make(map[string]*FieldSchema),
		Extensions:   make(map[string]map[string]*FieldSchema),
		ExtensionURN: make(map[string]string),
	}

	visited := map[reflect.Type]bool{t: true}
	collectStructFields(t, s.Fields, s, visited)

	// Auto-register well-known typed extensions for standard gorfc SCIM structs
	switch t {
	case reflect.TypeOf(rfc7643.User{}):
		_ = s.RegisterExtension(rfc7643.SchemaEnterpriseUser, rfc7643.EnterpriseUser{})
	case reflect.TypeOf(rfc9944.Device{}):
		_ = s.RegisterExtension(rfc9944.SchemaBLE, rfc9944.BLEExtension{})
		_ = s.RegisterExtension(rfc9944.SchemaDPP, rfc9944.DPPExtension{})
		_ = s.RegisterExtension(rfc9944.SchemaEthernetMAB, rfc9944.EthernetMABExtension{})
		_ = s.RegisterExtension(rfc9944.SchemaFDO, rfc9944.FDOExtension{})
		_ = s.RegisterExtension(rfc9944.SchemaZigbee, rfc9944.ZigbeeExtension{})
		_ = s.RegisterExtension(rfc9944.SchemaEndpointAppsExt, rfc9944.EndpointAppsExtension{})
	}

	return s, nil
}

// RegisterExtension registers a SCIM schema extension URN mapped to a Go struct's json/scim tags.
func (s *Schema) RegisterExtension(schemaURI string, extSample any) error {
	if strings.TrimSpace(schemaURI) == "" {
		return fmt.Errorf("patch: extension schema URI must not be empty")
	}
	extSchema, err := ReflectSchema(extSample)
	if err != nil {
		return err
	}
	lowerURI := strings.ToLower(schemaURI)
	if s.Extensions == nil {
		s.Extensions = make(map[string]map[string]*FieldSchema)
	}
	if s.ExtensionURN == nil {
		s.ExtensionURN = make(map[string]string)
	}
	s.Extensions[lowerURI] = extSchema.Fields
	s.ExtensionURN[lowerURI] = schemaURI
	return nil
}

// AllowUnknownPaths configures whether operations targeting paths not present in the struct schema
// are allowed (default false, rejecting unknown paths with RFC 7644 invalidPath).
func (s *Schema) AllowUnknownPaths(allow bool) *Schema {
	s.allowUnknown = allow
	return s
}

// SetReadOnly marks one or more attribute paths (e.g., "id", "meta", "groups", "urn:...:attr") as readOnly.
func (s *Schema) SetReadOnly(paths ...string) *Schema {
	s.setMutability(rfc7643.MutabilityReadOnly, paths...)
	return s
}

// SetImmutable marks one or more attribute paths as immutable.
func (s *Schema) SetImmutable(paths ...string) *Schema {
	s.setMutability(rfc7643.MutabilityImmutable, paths...)
	return s
}

func (s *Schema) setMutability(mut string, paths ...string) {
	for _, raw := range paths {
		ap, err := rfc7644.ParseAttributePath(raw)
		if err != nil {
			continue
		}
		if f := s.lookupField(ap); f != nil {
			f.Mutability = mut
		}
	}
}

func collectStructFields(t reflect.Type, dst map[string]*FieldSchema, root *Schema, visited map[reflect.Type]bool) {
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		if !sf.IsExported() {
			continue
		}

		scimTag := parseSCIMTag(sf.Tag.Get("scim"))
		if scimTag.extensionURN != "" && root != nil {
			ft := sf.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				extFields := make(map[string]*FieldSchema)
				nextVisited := copyVisited(visited)
				if !nextVisited[ft] {
					nextVisited[ft] = true
					collectStructFields(ft, extFields, nil, nextVisited)
				}
				lowerURN := strings.ToLower(scimTag.extensionURN)
				root.Extensions[lowerURN] = extFields
				root.ExtensionURN[lowerURN] = scimTag.extensionURN
			}
			continue
		}

		jsonTag := sf.Tag.Get("json")
		if jsonTag == "-" {
			continue
		}
		jsonName := strings.Split(jsonTag, ",")[0]

		// Handle anonymous embedded structs with no explicit JSON name
		if sf.Anonymous && jsonName == "" {
			ft := sf.Type
			for ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct && !visited[ft] {
				nextVisited := copyVisited(visited)
				nextVisited[ft] = true
				collectStructFields(ft, dst, root, nextVisited)
				continue
			}
		}

		if jsonName == "" {
			jsonName = sf.Name
		}

		fs := buildFieldSchema(jsonName, sf.Type, scimTag, visited)
		dst[strings.ToLower(jsonName)] = fs
	}
}

type parsedSCIMTag struct {
	mutability   string
	caseExact    bool
	extensionURN string
}

func parseSCIMTag(tag string) parsedSCIMTag {
	var out parsedSCIMTag
	out.mutability = rfc7643.MutabilityReadWrite
	if tag == "" {
		return out
	}
	for _, part := range strings.Split(tag, ",") {
		p := strings.TrimSpace(part)
		switch {
		case strings.EqualFold(p, "readOnly"), strings.EqualFold(p, "mutability=readOnly"):
			out.mutability = rfc7643.MutabilityReadOnly
		case strings.EqualFold(p, "immutable"), strings.EqualFold(p, "mutability=immutable"):
			out.mutability = rfc7643.MutabilityImmutable
		case strings.EqualFold(p, "writeOnly"), strings.EqualFold(p, "mutability=writeOnly"):
			out.mutability = rfc7643.MutabilityWriteOnly
		case strings.EqualFold(p, "readWrite"), strings.EqualFold(p, "mutability=readWrite"):
			out.mutability = rfc7643.MutabilityReadWrite
		case strings.EqualFold(p, "caseExact"):
			out.caseExact = true
		case strings.HasPrefix(p, "extension="):
			out.extensionURN = strings.TrimSpace(strings.TrimPrefix(p, "extension="))
		}
	}
	return out
}

var jsonRawMessageType = reflect.TypeOf(json.RawMessage{})

func buildFieldSchema(jsonName string, t reflect.Type, tag parsedSCIMTag, visited map[reflect.Type]bool) *FieldSchema {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}

	fs := &FieldSchema{
		JSONName:   jsonName,
		Mutability: tag.mutability,
		CaseExact:  tag.caseExact,
	}

	if t == jsonRawMessageType {
		fs.Kind = KindAny
		return fs
	}

	switch t.Kind() {
	case reflect.String:
		fs.Kind = KindString
	case reflect.Bool:
		fs.Kind = KindBool
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64,
		reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		fs.Kind = KindInt
	case reflect.Float32, reflect.Float64:
		fs.Kind = KindFloat
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			// []byte marshals as base64 string in Go encoding/json
			fs.Kind = KindString
			return fs
		}
		fs.Kind = KindSlice
		fs.MultiValued = true
		fs.Elem = buildFieldSchema("", t.Elem(), parsedSCIMTag{mutability: tag.mutability}, visited)
	case reflect.Map:
		fs.Kind = KindObject
	case reflect.Struct:
		fs.Kind = KindObject
		if !visited[t] {
			fs.Fields = make(map[string]*FieldSchema)
			nextVisited := copyVisited(visited)
			nextVisited[t] = true
			collectStructFields(t, fs.Fields, nil, nextVisited)
		}
	default:
		fs.Kind = KindAny
	}
	return fs
}

func copyVisited(in map[reflect.Type]bool) map[reflect.Type]bool {
	out := make(map[reflect.Type]bool, len(in)+1)
	for k, v := range in {
		out[k] = v
	}
	return out
}

func (s *Schema) lookupAttr(schemaURI, attr string) (*FieldSchema, string) {
	if s == nil {
		return nil, ""
	}
	lowerAttr := strings.ToLower(attr)
	if schemaURI != "" {
		lowerURI := strings.ToLower(schemaURI)
		extFields, ok := s.Extensions[lowerURI]
		if !ok {
			return nil, ""
		}
		return extFields[lowerAttr], s.ExtensionURN[lowerURI]
	}
	return s.Fields[lowerAttr], ""
}

func (s *Schema) lookupField(ap rfc7644.AttributePath) *FieldSchema {
	attrField, _ := s.lookupAttr(ap.SchemaURI, ap.Attribute)
	if attrField == nil {
		return nil
	}
	if ap.SubAttr == "" {
		return attrField
	}
	lowerSub := strings.ToLower(ap.SubAttr)
	if attrField.Kind == KindObject && attrField.Fields != nil {
		return attrField.Fields[lowerSub]
	}
	if attrField.Kind == KindSlice && attrField.Elem != nil && attrField.Elem.Kind == KindObject && attrField.Elem.Fields != nil {
		return attrField.Elem.Fields[lowerSub]
	}
	return nil
}

func (s *Schema) isPathCaseExact(ap rfc7644.AttributePath) bool {
	if f := s.lookupField(ap); f != nil {
		return f.CaseExact
	}
	return false
}

// ParsedOperation holds a normalized SCIM PATCH operation with its parsed AttributePath AST.
// Reference: RFC 7644, Section 3.5.2
type ParsedOperation struct {
	Index   int
	Op      string // lowercased: "add", "remove", "replace"
	HasPath bool
	Path    rfc7644.AttributePath
	Value   any
}

// ParsedPatch holds a compiled and structurally validated SCIM PatchOp ready for schema validation and application.
// Reference: RFC 7644, Section 3.5.2
type ParsedPatch struct {
	Raw        rfc7644.PatchOp
	Operations []ParsedOperation
}

// Parse unmarshals and compiles a raw SCIM PatchOp JSON payload into a ParsedPatch.
// Reference: RFC 7644, Section 3.5.2
func Parse(data []byte) (*ParsedPatch, error) {
	var op rfc7644.PatchOp
	if err := json.Unmarshal(data, &op); err != nil {
		return nil, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidSyntax, "invalid PatchOp JSON")
	}
	return Compile(op)
}

// ParseString unmarshals and compiles a SCIM PatchOp JSON string into a ParsedPatch.
// Reference: RFC 7644, Section 3.5.2
func ParseString(s string) (*ParsedPatch, error) {
	return Parse([]byte(s))
}

// ParseReader decodes and compiles a SCIM PatchOp JSON payload from any io.Reader
// (such as an HTTP request body, file, queue message, or buffer) without requiring an *http.Request.
// Reference: RFC 7644, Section 3.5.2
func ParseReader(r io.Reader) (*ParsedPatch, error) {
	if r == nil {
		return nil, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidSyntax, "patch reader must not be nil")
	}
	var op rfc7644.PatchOp
	if err := json.NewDecoder(r).Decode(&op); err != nil {
		var maxBytesErr *http.MaxBytesError
		if errors.As(err, &maxBytesErr) {
			return nil, rfc7644.NewErrorResponse(http.StatusRequestEntityTooLarge, "", "request body too large")
		}
		return nil, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidSyntax, "invalid PatchOp JSON")
	}
	return Compile(op)
}

// ParseRequest parses an HTTP SCIM PATCH request (validating Content-Type and JSON structure)
// into a compiled ParsedPatch.
// Reference: RFC 7644, Section 3.5.2
func ParseRequest(r *http.Request) (*ParsedPatch, error) {
	op, err := rfc7644.ParsePatchOp(r)
	if err != nil {
		return nil, err
	}
	return Compile(op)
}

// Compile validates an rfc7644.PatchOp and pre-parses all attribute paths and value-selection filters.
// Reference: RFC 7644, Section 3.5.2
func Compile(op rfc7644.PatchOp) (*ParsedPatch, error) {
	if err := op.Validate(); err != nil {
		return nil, err
	}
	parsedOps := make([]ParsedOperation, 0, len(op.Operations))
	for i, rawOp := range op.Operations {
		po := ParsedOperation{
			Index: i,
			Op:    strings.ToLower(rawOp.Op),
			Value: rawOp.Value,
		}
		if rawOp.Path != "" {
			ap, err := rfc7644.ParseAttributePath(rawOp.Path)
			if err != nil {
				return nil, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidPath, fmt.Sprintf("Operations[%d]: %v", i, err))
			}
			po.HasPath = true
			po.Path = ap
		}
		parsedOps = append(parsedOps, po)
	}
	return &ParsedPatch{
		Raw:        op,
		Operations: parsedOps,
	}, nil
}

// Validate validates an rfc7644.PatchOp against the reflected struct Schema.
// Returns an rfc7644.ErrorResponse (invalidPath, mutability, invalidValue, noTarget) on violation.
// Reference: RFC 7644, Section 3.5.2 & Section 3.12
func (s *Schema) Validate(op rfc7644.PatchOp) error {
	pp, err := Compile(op)
	if err != nil {
		return err
	}
	return s.ValidateParsed(pp)
}

// ValidateParsed validates a pre-compiled ParsedPatch against the reflected struct Schema.
func (s *Schema) ValidateParsed(pp *ParsedPatch) error {
	if s == nil || pp == nil {
		return nil
	}
	for _, op := range pp.Operations {
		if err := s.validateOp(op); err != nil {
			return err
		}
	}
	return nil
}

func (s *Schema) validateOp(op ParsedOperation) error {
	// Root-level add/replace with omitted path
	if !op.HasPath {
		if op.Op == rfc7644.PatchOpRemove {
			return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrNoTarget, fmt.Sprintf("Operations[%d]: remove requires a path", op.Index))
		}
		valMap, ok := toMap(op.Value)
		if !ok {
			return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, fmt.Sprintf("Operations[%d]: value must be a JSON object when path is omitted", op.Index))
		}
		for k, v := range valMap {
			if err := s.validateRootEntry(op.Index, op.Op, k, v); err != nil {
				return err
			}
		}
		return nil
	}

	return s.validatePathAndValue(op.Index, op.Op, op.Path, op.Value)
}

func (s *Schema) validateRootEntry(opIdx int, opName, key string, val any) error {
	// Check if key is a schema extension URN object: {"urn:ietf:...": {"department": "Eng"}}
	if strings.HasPrefix(strings.ToLower(key), "urn:") {
		if extFields, ok := s.Extensions[strings.ToLower(key)]; ok {
			extMap, isObj := toMap(val)
			if !isObj {
				return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, fmt.Sprintf("Operations[%d]: extension %q value must be a JSON object", opIdx, key))
			}
			for subK, subV := range extMap {
				fs := extFields[strings.ToLower(subK)]
				if fs == nil {
					if !s.allowUnknown {
						return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidPath, fmt.Sprintf("Operations[%d]: unknown extension attribute %q on %q", opIdx, subK, key))
					}
					continue
				}
				if fs.Mutability == rfc7643.MutabilityReadOnly {
					return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrMutability, fmt.Sprintf("Operations[%d]: attribute %q is readOnly", opIdx, fs.JSONName))
				}
				if err := validateValueAgainstField(opIdx, opName, fs, subV, false); err != nil {
					return err
				}
			}
			return nil
		}
		// Might be a URN-prefixed attribute path like "urn:...:department"
		if ap, err := rfc7644.ParseAttributePath(key); err == nil {
			return s.validatePathAndValue(opIdx, opName, ap, val)
		}
		if !s.allowUnknown {
			return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidPath, fmt.Sprintf("Operations[%d]: unknown extension %q", opIdx, key))
		}
		return nil
	}

	// Plain or dotted root key (e.g., "displayName" or "name.familyName")
	ap, err := rfc7644.ParseAttributePath(key)
	if err != nil {
		if !s.allowUnknown {
			return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidPath, fmt.Sprintf("Operations[%d]: invalid attribute key %q", opIdx, key))
		}
		return nil
	}
	return s.validatePathAndValue(opIdx, opName, ap, val)
}

func (s *Schema) validatePathAndValue(opIdx int, opName string, ap rfc7644.AttributePath, val any) error {
	attrField, _ := s.lookupAttr(ap.SchemaURI, ap.Attribute)
	if attrField == nil {
		if !s.allowUnknown {
			return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidPath, fmt.Sprintf("Operations[%d]: unknown attribute %q", opIdx, ap.String()))
		}
		return nil
	}
	if attrField.Mutability == rfc7643.MutabilityReadOnly {
		return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrMutability, fmt.Sprintf("Operations[%d]: attribute %q is readOnly", opIdx, attrField.JSONName))
	}
	if ap.ValueFilter != nil && attrField.Kind != KindSlice {
		return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidPath, fmt.Sprintf("Operations[%d]: value filter requires a multi-valued attribute, but %q is singular", opIdx, attrField.JSONName))
	}

	targetField := attrField
	targetIsElem := false

	if ap.ValueFilter != nil && attrField.Kind == KindSlice {
		if ap.SubAttr != "" {
			if attrField.Elem == nil || attrField.Elem.Kind != KindObject {
				return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidPath, fmt.Sprintf("Operations[%d]: attribute %q elements do not have sub-attribute %q", opIdx, attrField.JSONName, ap.SubAttr))
			}
			subField := attrField.Elem.Fields[strings.ToLower(ap.SubAttr)]
			if subField == nil {
				if !s.allowUnknown {
					return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidPath, fmt.Sprintf("Operations[%d]: unknown sub-attribute %q on %q", opIdx, ap.SubAttr, attrField.JSONName))
				}
				return nil
			}
			targetField = subField
		} else {
			// Value filter targeting element(s) directly (e.g., emails[type eq "work"])
			targetField = attrField.Elem
			targetIsElem = true
		}
	} else if ap.SubAttr != "" {
		if attrField.Kind != KindObject || attrField.Fields == nil {
			if !s.allowUnknown {
				return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidPath, fmt.Sprintf("Operations[%d]: attribute %q is not a complex object", opIdx, attrField.JSONName))
			}
			return nil
		}
		subField := attrField.Fields[strings.ToLower(ap.SubAttr)]
		if subField == nil {
			if !s.allowUnknown {
				return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidPath, fmt.Sprintf("Operations[%d]: unknown sub-attribute %q on %q", opIdx, ap.SubAttr, attrField.JSONName))
			}
			return nil
		}
		targetField = subField
	}

	if targetField != nil && targetField.Mutability == rfc7643.MutabilityReadOnly {
		return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrMutability, fmt.Sprintf("Operations[%d]: attribute %q is readOnly", opIdx, targetField.JSONName))
	}

	if opName == rfc7644.PatchOpRemove || targetField == nil {
		return nil
	}

	return validateValueAgainstField(opIdx, opName, targetField, val, targetIsElem)
}

func validateValueAgainstField(opIdx int, opName string, fs *FieldSchema, val any, isElem bool) error {
	if val == nil {
		return nil
	}
	// Normalize Go structs/slices via JSON round-trip when inspecting runtime values
	normVal := normalizeJSONValue(val)

	switch fs.Kind {
	case KindAny:
		return nil
	case KindString:
		if _, ok := normVal.(string); !ok {
			return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, fmt.Sprintf("Operations[%d]: attribute %q expects a string", opIdx, fs.JSONName))
		}
	case KindBool:
		if _, ok := normVal.(bool); !ok {
			return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, fmt.Sprintf("Operations[%d]: attribute %q expects a boolean", opIdx, fs.JSONName))
		}
	case KindInt:
		f, ok := toFloat64(normVal)
		if !ok || f != float64(int64(f)) {
			return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, fmt.Sprintf("Operations[%d]: attribute %q expects an integer", opIdx, fs.JSONName))
		}
	case KindFloat:
		if _, ok := toFloat64(normVal); !ok {
			return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, fmt.Sprintf("Operations[%d]: attribute %q expects a number", opIdx, fs.JSONName))
		}
	case KindObject:
		obj, ok := normVal.(map[string]any)
		if !ok {
			return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, fmt.Sprintf("Operations[%d]: attribute %q expects a JSON object", opIdx, fs.JSONName))
		}
		if fs.Fields != nil {
			for k, subVal := range obj {
				if subFS := fs.Fields[strings.ToLower(k)]; subFS != nil {
					if subFS.Mutability == rfc7643.MutabilityReadOnly {
						return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrMutability, fmt.Sprintf("Operations[%d]: sub-attribute %q is readOnly", opIdx, subFS.JSONName))
					}
					if err := validateValueAgainstField(opIdx, opName, subFS, subVal, false); err != nil {
						return err
					}
				}
			}
		}
	case KindSlice:
		if slice, ok := normVal.([]any); ok {
			if fs.Elem != nil {
				for _, elem := range slice {
					if err := validateValueAgainstField(opIdx, opName, fs.Elem, elem, true); err != nil {
						return err
					}
				}
			}
			return nil
		}
		// Per RFC 7644 Section 3.5.2.1, "add" (and element-level replace) on a multi-valued attribute
		// MAY provide a single element value instead of a 1-element array.
		if !isElem && (opName == rfc7644.PatchOpAdd || opName == rfc7644.PatchOpReplace) && fs.Elem != nil {
			return validateValueAgainstField(opIdx, opName, fs.Elem, normVal, true)
		}
		return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, fmt.Sprintf("Operations[%d]: attribute %q expects an array", opIdx, fs.JSONName))
	}
	return nil
}

func normalizeJSONValue(v any) any {
	if v == nil {
		return nil
	}
	switch v.(type) {
	case string, bool, float64, int, int64, map[string]any, []any:
		// Check if map or slice contains nested Go structs; only fast-path primitives
		switch v.(type) {
		case string, bool, float64, int, int64:
			return v
		}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return v
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		return v
	}
	return out
}

func toMap(v any) (map[string]any, bool) {
	if v == nil {
		return nil, false
	}
	norm := normalizeJSONValue(v)
	m, ok := norm.(map[string]any)
	return m, ok
}
