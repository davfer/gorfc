package patch

import (
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"strings"

	"github.com/davfer/gorfc/rfc7643"
	"github.com/davfer/gorfc/rfc7644"
)

// Option configures an Applier or Apply call.
type Option func(*applierConfig)

type applierConfig struct {
	schema                 *Schema
	allowUnknownPaths      *bool
	ignoreNoTargetOnRemove bool
	customValidator        func(op ParsedOperation) error
	opInterceptors         []OpInterceptor
	pathModifiers          []pathModifierEntry
	pathHandlers           []pathHandlerEntry
	structModifiers        []structModifierFn
	beforeApply            []patchLifecycleFn
	afterApply             []patchLifecycleFn
}

// WithSchema provides a pre-built *Schema (e.g., with registered extensions or readOnly/immutable rules)
// instead of reflecting a fresh Schema on each Apply call.
func WithSchema(schema *Schema) Option {
	return func(c *applierConfig) {
		c.schema = schema
	}
}

// WithAllowUnknownPaths overrides whether unknown attribute paths are accepted during Apply.
func WithAllowUnknownPaths(allow bool) Option {
	return func(c *applierConfig) {
		c.allowUnknownPaths = &allow
	}
}

// WithIgnoreNoTargetOnRemove makes "remove" operations whose value filter matches no elements
// succeed idempotently instead of returning RFC 7644 "noTarget" (HTTP 400).
func WithIgnoreNoTargetOnRemove(ignore bool) Option {
	return func(c *applierConfig) {
		c.ignoreNoTargetOnRemove = ignore
	}
}

// WithCustomValidator registers an additional per-operation validator hook invoked before applying mutations.
func WithCustomValidator(fn func(op ParsedOperation) error) Option {
	return func(c *applierConfig) {
		c.customValidator = fn
	}
}

// Applier validates and atomically applies RFC 7644 PatchOp requests against Go structs or maps.
// Reference: RFC 7644, Section 3.5.2
type Applier struct {
	schema                 *Schema
	ignoreNoTargetOnRemove bool
	customValidator        func(op ParsedOperation) error
	opInterceptors         []OpInterceptor
	pathModifiers          []pathModifierEntry
	pathHandlers           []pathHandlerEntry
	structModifiers        []structModifierFn
	beforeApply            []patchLifecycleFn
	afterApply             []patchLifecycleFn
}

func newApplierFromConfig(cfg applierConfig) *Applier {
	schema := cfg.schema
	if schema != nil && cfg.allowUnknownPaths != nil {
		// Copy the Schema header so per-call overrides never mutate or race on a shared *Schema.
		copied := *schema
		copied.allowUnknown = *cfg.allowUnknownPaths
		schema = &copied
	}
	return &Applier{
		schema:                 schema,
		ignoreNoTargetOnRemove: cfg.ignoreNoTargetOnRemove,
		customValidator:        cfg.customValidator,
		opInterceptors:         cfg.opInterceptors,
		pathModifiers:          cfg.pathModifiers,
		pathHandlers:           cfg.pathHandlers,
		structModifiers:        cfg.structModifiers,
		beforeApply:            cfg.beforeApply,
		afterApply:             cfg.afterApply,
	}
}

// NewApplier constructs an Applier bound to schema (which may be nil for schemaless map patching).
func NewApplier(schema *Schema, opts ...Option) *Applier {
	cfg := applierConfig{schema: schema}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return newApplierFromConfig(cfg)
}

// Apply atomically validates and applies op onto target (a pointer to any JSON-tagged Go struct).
// If any operation or modifier hook fails, target is left completely unmodified (RFC 7644 Section 3.5.2).
// Reference: RFC 7644, Section 3.5.2
func Apply[T any](target *T, op rfc7644.PatchOp, opts ...Option) error {
	pp, err := Compile(op)
	if err != nil {
		return err
	}
	return ApplyParsed(target, pp, opts...)
}

// ApplyParsed atomically validates and applies a previously parsed/compiled ParsedPatch onto target
// without re-parsing its paths or filters.
// Reference: RFC 7644, Section 3.5.2
func ApplyParsed[T any](target *T, pp *ParsedPatch, opts ...Option) error {
	if target == nil {
		return fmt.Errorf("patch: target pointer must not be nil")
	}
	cfg := applierConfig{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.schema == nil {
		s, err := SchemaFor[T]()
		if err != nil {
			return err
		}
		cfg.schema = s
	}
	return newApplierFromConfig(cfg).ApplyParsedStruct(target, pp)
}

// Apply atomically validates and applies this ParsedPatch onto target (a non-nil pointer to any
// JSON-tagged Go struct), reflecting target's schema automatically unless WithSchema is supplied.
// Reference: RFC 7644, Section 3.5.2
func (p *ParsedPatch) Apply(target any, opts ...Option) error {
	if target == nil {
		return fmt.Errorf("patch: target must not be nil")
	}
	cfg := applierConfig{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	if cfg.schema == nil {
		s, err := ReflectSchema(target)
		if err != nil {
			return err
		}
		cfg.schema = s
	}
	return newApplierFromConfig(cfg).ApplyParsedStruct(target, p)
}

// ApplyMap atomically validates and applies this ParsedPatch onto a copy of doc, returning the updated map.
// Reference: RFC 7644, Section 3.5.2
func (p *ParsedPatch) ApplyMap(doc map[string]any, opts ...Option) (map[string]any, error) {
	return NewApplier(nil, opts...).ApplyParsedMap(doc, p)
}

// ApplyStruct atomically validates and applies op onto target (must be a non-nil pointer to a struct).
// Reference: RFC 7644, Section 3.5.2
func (a *Applier) ApplyStruct(target any, op rfc7644.PatchOp) error {
	pp, err := Compile(op)
	if err != nil {
		return err
	}
	return a.ApplyParsedStruct(target, pp)
}

var jsonUnmarshalerType = reflect.TypeOf((*json.Unmarshaler)(nil)).Elem()

// ApplyParsedStruct atomically validates and applies a pre-parsed ParsedPatch onto target
// (must be a non-nil pointer to a struct).
// Reference: RFC 7644, Section 3.5.2
func (a *Applier) ApplyParsedStruct(target any, pp *ParsedPatch) error {
	if target == nil {
		return fmt.Errorf("patch: target must not be nil")
	}
	if pp == nil {
		return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidSyntax, "parsed patch must not be nil")
	}
	rv := reflect.ValueOf(target)
	if rv.Kind() != reflect.Pointer || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		return fmt.Errorf("patch: target must be a non-nil pointer to a struct")
	}
	elemType := rv.Elem().Type()
	hasCustomUnmarshaler := reflect.PointerTo(elemType).Implements(jsonUnmarshalerType)

	// Create an isolated working copy of the struct so all hooks/mutations are 100% atomic
	workingStruct := reflect.New(elemType)
	doc, err := structToMap(target)
	if err != nil {
		return err
	}
	if err := mapToStruct(doc, workingStruct, rv.Elem(), hasCustomUnmarshaler); err != nil {
		return err
	}

	// 1. Run WithBeforeApply lifecycle hooks on isolated workingStruct
	if len(a.beforeApply) > 0 {
		for _, hook := range a.beforeApply {
			if err := hook(workingStruct.Interface(), pp); err != nil {
				return err
			}
		}
		doc, err = structToMap(workingStruct.Interface())
		if err != nil {
			return err
		}
	}

	// 2. Execute each operation sequentially with interceptors, path modifiers/handlers, and struct modifiers
	for _, origOp := range pp.Operations {
		po := origOp
		po.Value = cloneJSONValue(origOp.Value)

		if a.customValidator != nil {
			if err := a.customValidator(po); err != nil {
				return err
			}
		}

		handled, err := a.runOpInterceptors(&po)
		if err != nil {
			return err
		}
		if handled {
			continue
		}

		if err := a.applyOpWithHooks(doc, &workingStruct, elemType, hasCustomUnmarshaler, po); err != nil {
			return err
		}

		// Run typed struct modifiers after this operation
		if len(a.structModifiers) > 0 {
			nextStruct := reflect.New(elemType)
			if err := mapToStruct(doc, nextStruct, workingStruct.Elem(), hasCustomUnmarshaler); err != nil {
				return err
			}
			workingStruct = nextStruct
			for _, mod := range a.structModifiers {
				if err := mod(workingStruct.Interface(), po); err != nil {
					return err
				}
			}
			doc, err = structToMap(workingStruct.Interface())
			if err != nil {
				return err
			}
		}
	}

	// 3. Decode final mutated document into a fresh struct instance (preserving non-JSON fields)
	finalStruct := reflect.New(elemType)
	if err := mapToStruct(doc, finalStruct, workingStruct.Elem(), hasCustomUnmarshaler); err != nil {
		return err
	}

	// 4. Run WithAfterApply lifecycle hooks before atomic commit
	for _, hook := range a.afterApply {
		if err := hook(finalStruct.Interface(), pp); err != nil {
			return err
		}
	}

	// 5. Atomic commit: only reached when every operation and hook succeeded
	rv.Elem().Set(finalStruct.Elem())
	return nil
}

// ApplyMap atomically validates and applies op onto a deep copy of doc, returning the new map.
// The input map is never modified if an error occurs.
// Reference: RFC 7644, Section 3.5.2
func (a *Applier) ApplyMap(doc map[string]any, op rfc7644.PatchOp) (map[string]any, error) {
	pp, err := Compile(op)
	if err != nil {
		return nil, err
	}
	return a.ApplyParsedMap(doc, pp)
}

// ApplyParsedMap atomically validates and applies a pre-parsed ParsedPatch onto a deep copy of doc.
// Reference: RFC 7644, Section 3.5.2
func (a *Applier) ApplyParsedMap(doc map[string]any, pp *ParsedPatch) (map[string]any, error) {
	if pp == nil {
		return nil, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidSyntax, "parsed patch must not be nil")
	}

	rawBytes, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("patch: clone map: %w", err)
	}
	var working map[string]any
	if err := json.Unmarshal(rawBytes, &working); err != nil {
		return nil, fmt.Errorf("patch: decode cloned map: %w", err)
	}
	if working == nil {
		working = make(map[string]any)
	}

	for _, origOp := range pp.Operations {
		po := origOp
		po.Value = cloneJSONValue(origOp.Value)

		if a.customValidator != nil {
			if err := a.customValidator(po); err != nil {
				return nil, err
			}
		}

		handled, err := a.runOpInterceptors(&po)
		if err != nil {
			return nil, err
		}
		if handled {
			continue
		}

		if err := a.applyOpWithHooks(working, nil, nil, false, po); err != nil {
			return nil, err
		}
	}
	return working, nil
}

func (a *Applier) runOpInterceptors(po *ParsedOperation) (bool, error) {
	for _, interceptor := range a.opInterceptors {
		handled, err := interceptor(po)
		if err != nil {
			return false, err
		}
		if handled {
			return true, nil
		}
	}
	return false, nil
}

func (a *Applier) runPathModifiers(po *ParsedOperation) error {
	if !po.HasPath || len(a.pathModifiers) == 0 {
		return nil
	}
	for _, entry := range a.pathModifiers {
		if entry.hasPath && pathMatches(entry.parsed, po.Path) {
			if err := entry.fn(po); err != nil {
				return err
			}
		}
	}
	return nil
}

func (a *Applier) findPathHandler(ap rfc7644.AttributePath) *pathHandlerEntry {
	for i := range a.pathHandlers {
		if a.pathHandlers[i].hasPath && pathMatches(a.pathHandlers[i].parsed, ap) {
			return &a.pathHandlers[i]
		}
	}
	return nil
}

func (a *Applier) applyOpWithHooks(doc map[string]any, workingStruct *reflect.Value, elemType reflect.Type, hasCustomUnmarshaler bool, po ParsedOperation) error {
	if !po.HasPath {
		if po.Op == rfc7644.PatchOpRemove {
			return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrNoTarget, fmt.Sprintf("Operations[%d]: remove requires a path", po.Index))
		}
		valMap, ok := toMap(po.Value)
		if !ok {
			return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, fmt.Sprintf("Operations[%d]: value must be a JSON object when path is omitted", po.Index))
		}
		for k, v := range valMap {
			if err := a.applyRootEntryWithHooks(doc, workingStruct, elemType, hasCustomUnmarshaler, po.Index, po.Op, k, v); err != nil {
				return err
			}
		}
		return nil
	}

	return a.applySinglePathOpWithHooks(doc, workingStruct, elemType, hasCustomUnmarshaler, po)
}

func (a *Applier) applyRootEntryWithHooks(doc map[string]any, workingStruct *reflect.Value, elemType reflect.Type, hasCustomUnmarshaler bool, opIdx int, opName, key string, val any) error {
	// Schema extension URN object: {"urn:ietf:params:scim:schemas:extension:...": {"department": "Eng"}}
	if strings.HasPrefix(strings.ToLower(key), "urn:") {
		isKnownExt := a.schema != nil && a.schema.Extensions[strings.ToLower(key)] != nil
		_, existingExt := mapKeyCI(doc, key)
		if extMap, isObj := toMap(val); isObj && (isKnownExt || existingExt || !strings.Contains(strings.TrimPrefix(key, "urn:"), ".")) {
			canonicalURN := key
			if a.schema != nil {
				if u, ok := a.schema.ExtensionURN[strings.ToLower(key)]; ok {
					canonicalURN = u
				}
			}
			for subK, subV := range extMap {
				subOp := ParsedOperation{
					Index:   opIdx,
					Op:      opName,
					HasPath: true,
					Path:    rfc7644.AttributePath{SchemaURI: canonicalURN, Attribute: subK},
					Value:   subV,
				}
				if err := a.applySinglePathOpWithHooks(doc, workingStruct, elemType, hasCustomUnmarshaler, subOp); err != nil {
					return err
				}
			}
			return nil
		}
	}

	ap, err := rfc7644.ParseAttributePath(key)
	if err != nil {
		return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidPath, fmt.Sprintf("Operations[%d]: invalid attribute key %q", opIdx, key))
	}
	subOp := ParsedOperation{
		Index:   opIdx,
		Op:      opName,
		HasPath: true,
		Path:    ap,
		Value:   val,
	}
	return a.applySinglePathOpWithHooks(doc, workingStruct, elemType, hasCustomUnmarshaler, subOp)
}

func (a *Applier) applySinglePathOpWithHooks(doc map[string]any, workingStruct *reflect.Value, elemType reflect.Type, hasCustomUnmarshaler bool, po ParsedOperation) error {
	if err := a.runPathModifiers(&po); err != nil {
		return err
	}

	// If a typed WithPathHandler matches this path (and we are patching a struct), delegate directly to it
	if workingStruct != nil {
		if handler := a.findPathHandler(po.Path); handler != nil {
			nextStruct := reflect.New(elemType)
			if err := mapToStruct(doc, nextStruct, workingStruct.Elem(), hasCustomUnmarshaler); err != nil {
				return err
			}
			*workingStruct = nextStruct
			if err := handler.fn(workingStruct.Interface(), po); err != nil {
				return err
			}
			updatedDoc, err := structToMap(workingStruct.Interface())
			if err != nil {
				return err
			}
			replaceMapContents(doc, updatedDoc)
			return nil
		}
	}

	if a.schema != nil {
		if err := a.schema.validatePathAndValue(po.Index, po.Op, po.Path, po.Value); err != nil {
			return err
		}
	}

	return a.applyPathOp(doc, po.Index, po.Op, po.Path, po.Value)
}

func structToMap(v any) (map[string]any, error) {
	rawBytes, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("patch: marshal target: %w", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(rawBytes, &doc); err != nil {
		return nil, fmt.Errorf("patch: unmarshal target into working map: %w", err)
	}
	if doc == nil {
		doc = make(map[string]any)
	}
	return doc, nil
}

func mapToStruct(doc map[string]any, dstPtr reflect.Value, prevStruct reflect.Value, hasCustomUnmarshaler bool) error {
	mutatedBytes, err := json.Marshal(doc)
	if err != nil {
		return fmt.Errorf("patch: marshal mutated document: %w", err)
	}
	if err := json.Unmarshal(mutatedBytes, dstPtr.Interface()); err != nil {
		return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, fmt.Sprintf("patched document does not match target model: %v", err))
	}
	if !hasCustomUnmarshaler && prevStruct.IsValid() {
		preserveNonJSONFields(dstPtr.Elem(), prevStruct)
	}
	return nil
}

func preserveNonJSONFields(dst, src reflect.Value) {
	t := dst.Type()
	for i := 0; i < t.NumField(); i++ {
		sf := t.Field(i)
		if !sf.IsExported() {
			continue
		}
		if sf.Tag.Get("json") == "-" {
			dst.Field(i).Set(src.Field(i))
		}
	}
}

func replaceMapContents(dst, src map[string]any) {
	for k := range dst {
		delete(dst, k)
	}
	for k, v := range src {
		dst[k] = v
	}
}

func (a *Applier) applyPathOp(doc map[string]any, opIdx int, opName string, ap rfc7644.AttributePath, rawVal any) error {
	container := doc
	var attrFS *FieldSchema
	canonicalURN := ap.SchemaURI

	if a.schema != nil {
		var u string
		attrFS, u = a.schema.lookupAttr(ap.SchemaURI, ap.Attribute)
		if u != "" {
			canonicalURN = u
		}
	}

	if canonicalURN != "" {
		extKey := canonicalURN
		if existingKey, ok := mapKeyCI(doc, canonicalURN); ok {
			extKey = existingKey
		}
		if opName == rfc7644.PatchOpRemove {
			extVal, exists := doc[extKey]
			if !exists {
				if ap.ValueFilter != nil && !a.ignoreNoTargetOnRemove {
					return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrNoTarget, fmt.Sprintf("Operations[%d]: target %q not found", opIdx, ap.String()))
				}
				return nil
			}
			extMap, ok := extVal.(map[string]any)
			if !ok {
				return nil
			}
			container = extMap
		} else {
			extVal, exists := doc[extKey]
			if !exists || extVal == nil {
				extMap := make(map[string]any)
				doc[extKey] = extMap
				container = extMap
				ensureSchemaURI(doc, canonicalURN)
			} else if extMap, ok := extVal.(map[string]any); ok {
				container = extMap
				ensureSchemaURI(doc, canonicalURN)
			} else {
				return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidPath, fmt.Sprintf("Operations[%d]: extension %q is not an object", opIdx, canonicalURN))
			}
		}
	}

	// Determine canonical JSON key for ap.Attribute
	attrKey := ap.Attribute
	if attrFS != nil && attrFS.JSONName != "" {
		attrKey = attrFS.JSONName
	}
	if existingKey, ok := mapKeyCI(container, attrKey); ok {
		if existingKey != attrKey {
			// Migrate case-mismatched key to canonical key
			container[attrKey] = container[existingKey]
			delete(container, existingKey)
		}
	}

	// Detect whether target attribute is multi-valued (from schema or runtime value)
	isMultiValued := false
	if attrFS != nil && attrFS.Kind == KindSlice {
		isMultiValued = true
	} else if _, ok := container[attrKey].([]any); ok {
		isMultiValued = true
	} else if ap.ValueFilter != nil {
		isMultiValued = true
	}

	if isMultiValued {
		return a.applySliceOp(container, attrKey, attrFS, opIdx, opName, ap, rawVal)
	}

	// Complex object sub-attribute path (e.g., "name.givenName")
	if ap.SubAttr != "" {
		return a.applySubAttrOp(container, attrKey, attrFS, opIdx, opName, ap.SubAttr, rawVal)
	}

	// Singular or complex top-level attribute
	return a.applyScalarOrObjectOp(container, attrKey, attrFS, opIdx, opName, rawVal)
}

func (a *Applier) applyScalarOrObjectOp(container map[string]any, attrKey string, fs *FieldSchema, opIdx int, opName string, rawVal any) error {
	existing, hasExisting := container[attrKey]
	normVal := normalizeJSONValue(rawVal)
	if fs != nil && fs.Kind == KindObject {
		normVal = canonicalizeObjectKeys(normVal, fs)
	}

	if fs != nil && fs.Mutability == rfc7643.MutabilityImmutable && isPresent(existing, hasExisting) {
		if opName == rfc7644.PatchOpRemove || !deepEqualSCIM(existing, normVal) {
			return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrMutability, fmt.Sprintf("Operations[%d]: immutable attribute %q cannot be modified", opIdx, attrKey))
		}
	}

	switch opName {
	case rfc7644.PatchOpRemove:
		delete(container, attrKey)
		return nil

	case rfc7644.PatchOpAdd:
		// If both existing and new value are complex objects, merge sub-attributes per RFC 7644 Section 3.5.2.1
		if newMap, okNew := normVal.(map[string]any); okNew {
			if existingMap, okOld := existing.(map[string]any); okOld && existingMap != nil {
				for k, v := range newMap {
					var subFS *FieldSchema
					if fs != nil && fs.Fields != nil {
						subFS = fs.Fields[strings.ToLower(k)]
					}
					if err := a.applyScalarOrObjectOp(existingMap, k, subFS, opIdx, rfc7644.PatchOpAdd, v); err != nil {
						return err
					}
				}
				return nil
			}
		}
		container[attrKey] = normVal
		return nil

	case rfc7644.PatchOpReplace:
		container[attrKey] = normVal
		return nil

	default:
		return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, fmt.Sprintf("Operations[%d]: unsupported op %q", opIdx, opName))
	}
}

func (a *Applier) applySubAttrOp(container map[string]any, attrKey string, parentFS *FieldSchema, opIdx int, opName string, subAttr string, rawVal any) error {
	var subFS *FieldSchema
	subKey := subAttr
	if parentFS != nil && parentFS.Fields != nil {
		if sf := parentFS.Fields[strings.ToLower(subAttr)]; sf != nil {
			subFS = sf
			subKey = sf.JSONName
		}
	}

	existingParent, hasParent := container[attrKey]
	if opName == rfc7644.PatchOpRemove {
		if !hasParent || existingParent == nil {
			return nil
		}
		parentMap, ok := existingParent.(map[string]any)
		if !ok {
			return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidPath, fmt.Sprintf("Operations[%d]: %q is not a complex object", opIdx, attrKey))
		}
		if existingKey, ok := mapKeyCI(parentMap, subKey); ok {
			if subFS != nil && subFS.Mutability == rfc7643.MutabilityImmutable && isPresent(parentMap[existingKey], true) {
				return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrMutability, fmt.Sprintf("Operations[%d]: immutable attribute %q.%q cannot be removed", opIdx, attrKey, subKey))
			}
			delete(parentMap, existingKey)
		}
		return nil
	}

	var parentMap map[string]any
	if !hasParent || existingParent == nil {
		parentMap = make(map[string]any)
		container[attrKey] = parentMap
	} else {
		var ok bool
		parentMap, ok = existingParent.(map[string]any)
		if !ok {
			return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidPath, fmt.Sprintf("Operations[%d]: %q is not a complex object", opIdx, attrKey))
		}
	}

	if existingKey, ok := mapKeyCI(parentMap, subKey); ok && existingKey != subKey {
		parentMap[subKey] = parentMap[existingKey]
		delete(parentMap, existingKey)
	}

	if subFS != nil && subFS.Kind == KindSlice {
		return a.applySliceOp(parentMap, subKey, subFS, opIdx, opName, rfc7644.AttributePath{Attribute: subKey}, rawVal)
	}
	return a.applyScalarOrObjectOp(parentMap, subKey, subFS, opIdx, opName, rawVal)
}

func (a *Applier) applySliceOp(container map[string]any, attrKey string, fs *FieldSchema, opIdx int, opName string, ap rfc7644.AttributePath, rawVal any) error {
	var current []any
	if existing, ok := container[attrKey]; ok && existing != nil {
		if s, ok := existing.([]any); ok {
			current = s
		} else {
			return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidPath, fmt.Sprintf("Operations[%d]: attribute %q is not an array", opIdx, attrKey))
		}
	}

	if fs != nil && fs.Mutability == rfc7643.MutabilityImmutable && len(current) > 0 {
		return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrMutability, fmt.Sprintf("Operations[%d]: immutable attribute %q cannot be modified", opIdx, attrKey))
	}

	var elemFS *FieldSchema
	if fs != nil {
		elemFS = fs.Elem
	}

	// Case A: Operation WITHOUT a value filter (targets the entire array)
	if ap.ValueFilter == nil {
		switch opName {
		case rfc7644.PatchOpRemove:
			delete(container, attrKey)
			return nil

		case rfc7644.PatchOpAdd:
			items := toSlice(normalizeJSONValue(rawVal))
			for _, item := range items {
				if elemFS != nil && elemFS.Kind == KindObject {
					item = canonicalizeObjectKeys(item, elemFS)
				}
				if !sliceContains(current, item) {
					current = append(current, item)
				}
			}
			container[attrKey] = current
			return nil

		case rfc7644.PatchOpReplace:
			items := toSlice(normalizeJSONValue(rawVal))
			replaced := make([]any, 0, len(items))
			for _, item := range items {
				if elemFS != nil && elemFS.Kind == KindObject {
					item = canonicalizeObjectKeys(item, elemFS)
				}
				replaced = append(replaced, item)
			}
			container[attrKey] = replaced
			return nil

		default:
			return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, fmt.Sprintf("Operations[%d]: unsupported op %q", opIdx, opName))
		}
	}

	// Case B: Operation WITH a value-selection filter (e.g., `emails[type eq "work"].value`, `members[value eq "u1"]`)
	var matchedIndices []int
	for i, elem := range current {
		matched, err := evalFilter(ap.ValueFilter, elem, nil)
		if err != nil {
			return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidFilter, fmt.Sprintf("Operations[%d]: %v", opIdx, err))
		}
		if matched {
			matchedIndices = append(matchedIndices, i)
		}
	}

	if len(matchedIndices) == 0 {
		if opName == rfc7644.PatchOpRemove && a.ignoreNoTargetOnRemove {
			return nil
		}
		return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrNoTarget, fmt.Sprintf("Operations[%d]: no elements matched filter in %q", opIdx, ap.String()))
	}

	var subFS *FieldSchema
	subKey := ap.SubAttr
	if ap.SubAttr != "" && elemFS != nil && elemFS.Fields != nil {
		if sf := elemFS.Fields[strings.ToLower(ap.SubAttr)]; sf != nil {
			subFS = sf
			subKey = sf.JSONName
		}
	}

	switch opName {
	case rfc7644.PatchOpRemove:
		if ap.SubAttr == "" {
			// Remove all matching elements from the slice
			matchSet := make(map[int]struct{}, len(matchedIndices))
			for _, idx := range matchedIndices {
				matchSet[idx] = struct{}{}
			}
			filtered := make([]any, 0, len(current)-len(matchedIndices))
			for i, elem := range current {
				if _, remove := matchSet[i]; !remove {
					filtered = append(filtered, elem)
				}
			}
			container[attrKey] = filtered
			return nil
		}
		// Remove sub-attribute from each matching object element
		for _, idx := range matchedIndices {
			elemMap, ok := current[idx].(map[string]any)
			if !ok {
				return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidPath, fmt.Sprintf("Operations[%d]: matched element in %q is not an object", opIdx, attrKey))
			}
			if existingKey, ok := mapKeyCI(elemMap, subKey); ok {
				if subFS != nil && subFS.Mutability == rfc7643.MutabilityImmutable && isPresent(elemMap[existingKey], true) {
					return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrMutability, fmt.Sprintf("Operations[%d]: immutable sub-attribute %q cannot be removed", opIdx, subKey))
				}
				delete(elemMap, existingKey)
			}
		}
		return nil

	case rfc7644.PatchOpAdd, rfc7644.PatchOpReplace:
		normVal := normalizeJSONValue(rawVal)
		if ap.SubAttr != "" {
			if subFS != nil && subFS.Kind == KindObject {
				normVal = canonicalizeObjectKeys(normVal, subFS)
			}
			for _, idx := range matchedIndices {
				elemMap, ok := current[idx].(map[string]any)
				if !ok {
					return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidPath, fmt.Sprintf("Operations[%d]: matched element in %q is not an object", opIdx, attrKey))
				}
				if existingKey, ok := mapKeyCI(elemMap, subKey); ok && existingKey != subKey {
					elemMap[subKey] = elemMap[existingKey]
					delete(elemMap, existingKey)
				}
				if err := a.applyScalarOrObjectOp(elemMap, subKey, subFS, opIdx, opName, normVal); err != nil {
					return err
				}
			}
			return nil
		}

		// No sub-attribute: mutate matched element(s) directly
		if elemFS != nil && elemFS.Kind == KindObject {
			normVal = canonicalizeObjectKeys(normVal, elemFS)
		}
		for _, idx := range matchedIndices {
			if opName == rfc7644.PatchOpAdd {
				if newMap, okNew := normVal.(map[string]any); okNew {
					if elemMap, okOld := current[idx].(map[string]any); okOld {
						for k, v := range newMap {
							var subFS *FieldSchema
							if elemFS != nil && elemFS.Fields != nil {
								subFS = elemFS.Fields[strings.ToLower(k)]
							}
							if err := a.applyScalarOrObjectOp(elemMap, k, subFS, opIdx, rfc7644.PatchOpAdd, v); err != nil {
								return err
							}
						}
						continue
					}
				}
			}
			current[idx] = cloneJSONValue(normVal)
		}
		container[attrKey] = current
		return nil

	default:
		return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, fmt.Sprintf("Operations[%d]: unsupported op %q", opIdx, opName))
	}
}

func canonicalizeObjectKeys(v any, fs *FieldSchema) any {
	if fs == nil || fs.Fields == nil {
		return v
	}
	m, ok := v.(map[string]any)
	if !ok {
		return v
	}
	out := make(map[string]any, len(m))
	for k, val := range m {
		if subFS := fs.Fields[strings.ToLower(k)]; subFS != nil {
			if subFS.Kind == KindObject {
				val = canonicalizeObjectKeys(val, subFS)
			}
			out[subFS.JSONName] = val
		} else {
			out[k] = val
		}
	}
	return out
}

func ensureSchemaURI(doc map[string]any, uri string) {
	schemasKey, ok := mapKeyCI(doc, "schemas")
	if !ok {
		return
	}
	schemas, ok := doc[schemasKey].([]any)
	if !ok {
		return
	}
	for _, s := range schemas {
		if str, ok := s.(string); ok && strings.EqualFold(str, uri) {
			return
		}
	}
	doc[schemasKey] = append(schemas, uri)
}

func toSlice(v any) []any {
	if v == nil {
		return nil
	}
	if s, ok := v.([]any); ok {
		return s
	}
	return []any{v}
}

func sliceContains(slice []any, target any) bool {
	for _, elem := range slice {
		if deepEqualSCIM(elem, target) {
			return true
		}
	}
	return false
}

func deepEqualSCIM(a, b any) bool {
	return reflect.DeepEqual(normalizeJSONValue(a), normalizeJSONValue(b))
}

func cloneJSONValue(v any) any {
	if v == nil {
		return nil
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
