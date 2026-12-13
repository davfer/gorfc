// Package patch provides a fluent SCIM 2.0 PATCH (RFC 7644 Section 3.5.2) builder,
// filter evaluator, struct-tag schema reflection/validator, modifier/interceptor hooks,
// and atomic applier for Go structs and JSON maps.
package patch

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/davfer/gorfc/rfc7644"
)

// Builder fluently constructs and validates an RFC 7644 Section 3.5.2 PatchOp message.
// Reference: RFC 7644, Section 3.5.2
type Builder struct {
	ops []rfc7644.PatchOperation
}

// NewBuilder creates a new SCIM PatchOp Builder.
// Reference: RFC 7644, Section 3.5.2
func NewBuilder() *Builder {
	return &Builder{}
}

// Add appends a SCIM PATCH "add" operation at the given path.
// Path may be empty if value is an object mapping top-level attributes to add.
// Reference: RFC 7644, Section 3.5.2.1
func (b *Builder) Add(path string, value any) *Builder {
	b.ops = append(b.ops, rfc7644.PatchOperation{
		Op:    rfc7644.PatchOpAdd,
		Path:  path,
		Value: value,
	})
	return b
}

// AddRoot appends a SCIM PATCH "add" operation with no path (merging attrs onto the root resource).
// Reference: RFC 7644, Section 3.5.2.1
func (b *Builder) AddRoot(attrs map[string]any) *Builder {
	return b.Add("", attrs)
}

// Replace appends a SCIM PATCH "replace" operation at the given path.
// Path may be empty if value is an object mapping top-level attributes to replace.
// Reference: RFC 7644, Section 3.5.2.3
func (b *Builder) Replace(path string, value any) *Builder {
	b.ops = append(b.ops, rfc7644.PatchOperation{
		Op:    rfc7644.PatchOpReplace,
		Path:  path,
		Value: value,
	})
	return b
}

// ReplaceRoot appends a SCIM PATCH "replace" operation with no path (replacing attrs on the root resource).
// Reference: RFC 7644, Section 3.5.2.3
func (b *Builder) ReplaceRoot(attrs map[string]any) *Builder {
	return b.Replace("", attrs)
}

// Remove appends a SCIM PATCH "remove" operation targeting the given path.
// Reference: RFC 7644, Section 3.5.2.2
func (b *Builder) Remove(path string) *Builder {
	b.ops = append(b.ops, rfc7644.PatchOperation{
		Op:   rfc7644.PatchOpRemove,
		Path: path,
	})
	return b
}

// AddWhere appends an "add" operation targeting elements of attr matching filterExpr
// (and optionally a sub-attribute, e.g., `emails[type eq "work"].display`).
// Reference: RFC 7644, Section 3.5.2.1
func (b *Builder) AddWhere(attr, filterExpr, subAttr string, value any) *Builder {
	return b.Add(formatValueFilterPath(attr, filterExpr, subAttr), value)
}

// ReplaceWhere appends a "replace" operation targeting elements of attr matching filterExpr
// (and optionally a sub-attribute, e.g., `emails[type eq "work"].value`).
// Reference: RFC 7644, Section 3.5.2.3
func (b *Builder) ReplaceWhere(attr, filterExpr, subAttr string, value any) *Builder {
	return b.Replace(formatValueFilterPath(attr, filterExpr, subAttr), value)
}

// RemoveWhere appends a "remove" operation targeting elements of attr matching filterExpr
// (and optionally a sub-attribute, e.g., `members[value eq "user-1"]`).
// Reference: RFC 7644, Section 3.5.2.2
func (b *Builder) RemoveWhere(attr, filterExpr, subAttr string) *Builder {
	return b.Remove(formatValueFilterPath(attr, filterExpr, subAttr))
}

// Operation appends a pre-constructed rfc7644.PatchOperation.
func (b *Builder) Operation(op rfc7644.PatchOperation) *Builder {
	b.ops = append(b.ops, op)
	return b
}

// Build validates and returns the constructed rfc7644.PatchOp.
// Reference: RFC 7644, Section 3.5.2
func (b *Builder) Build() (rfc7644.PatchOp, error) {
	ops := make([]rfc7644.PatchOperation, len(b.ops))
	copy(ops, b.ops)
	p := rfc7644.PatchOp{
		Schemas:    []string{rfc7644.SchemaPatchOp},
		Operations: ops,
	}
	if err := p.Validate(); err != nil {
		return rfc7644.PatchOp{}, err
	}
	return p, nil
}

// MarshalJSON builds, validates, and serializes the PatchOp to JSON.
func (b *Builder) MarshalJSON() ([]byte, error) {
	p, err := b.Build()
	if err != nil {
		return nil, err
	}
	return json.Marshal(p)
}

// PathBuilder fluently constructs RFC 7644 Section 3.5.2 attribute and value-selection paths
// without manual quote escaping.
// Reference: RFC 7644, Section 3.5.2
type PathBuilder struct {
	schemaURI string
	attr      string
	filters   []string
	subAttr   string
}

// Path starts building a SCIM attribute path for attr (e.g., `Path("emails").Where("type", "eq", "work").Sub("value")`).
func Path(attr string) *PathBuilder {
	return &PathBuilder{attr: attr}
}

// ExtPath formats a schema-extension-prefixed SCIM attribute path (`<schemaURI>:<attrPath>`).
// Reference: RFC 7644, Section 3.5.2
func ExtPath(schemaURI, attrPath string) string {
	if schemaURI == "" {
		return attrPath
	}
	return schemaURI + ":" + attrPath
}

// InSchema prefixes the path with a SCIM schema extension URN.
func (p *PathBuilder) InSchema(schemaURI string) *PathBuilder {
	p.schemaURI = schemaURI
	return p
}

// Where appends a value-selection filter clause (combined with "and" if called multiple times).
// For presence checks (rfc7644.OpPresent), value is ignored.
func (p *PathBuilder) Where(attr, operator string, value any) *PathBuilder {
	op := strings.ToLower(operator)
	if op == rfc7644.OpPresent {
		p.filters = append(p.filters, attr+" pr")
		return p
	}
	p.filters = append(p.filters, fmt.Sprintf("%s %s %s", attr, op, formatLiteral(value)))
	return p
}

// WhereRaw appends a raw SCIM filter expression inside the bracket value filter.
func (p *PathBuilder) WhereRaw(filterExpr string) *PathBuilder {
	if strings.TrimSpace(filterExpr) != "" {
		p.filters = append(p.filters, filterExpr)
	}
	return p
}

// Sub sets the sub-attribute component following the attribute or bracket value filter.
func (p *PathBuilder) Sub(subAttr string) *PathBuilder {
	p.subAttr = subAttr
	return p
}

// String renders the formatted SCIM attribute path.
func (p *PathBuilder) String() string {
	var b strings.Builder
	if p.schemaURI != "" {
		b.WriteString(p.schemaURI)
		b.WriteByte(':')
	}
	b.WriteString(p.attr)
	if len(p.filters) > 0 {
		b.WriteByte('[')
		b.WriteString(strings.Join(p.filters, " and "))
		b.WriteByte(']')
	}
	if p.subAttr != "" {
		b.WriteByte('.')
		b.WriteString(p.subAttr)
	}
	return b.String()
}

func formatValueFilterPath(attr, filterExpr, subAttr string) string {
	var b strings.Builder
	b.WriteString(attr)
	if strings.TrimSpace(filterExpr) != "" {
		b.WriteByte('[')
		b.WriteString(filterExpr)
		b.WriteByte(']')
	}
	if subAttr != "" {
		b.WriteByte('.')
		b.WriteString(subAttr)
	}
	return b.String()
}

func formatLiteral(v any) string {
	switch val := v.(type) {
	case nil:
		return "null"
	case string:
		return strconv.Quote(val)
	case bool:
		return strconv.FormatBool(val)
	case int:
		return strconv.Itoa(val)
	case int64:
		return strconv.FormatInt(val, 10)
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64)
	default:
		return strconv.Quote(fmt.Sprintf("%v", val))
	}
}
