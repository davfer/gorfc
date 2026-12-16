package rfc7644

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode"

	"github.com/davfer/gorfc/rfc7643"
)

// SCIM 2.0 Filter Comparison and Logical Operators.
// Reference: RFC 7644, Section 3.4.2.2
const (
	OpEqual              = "eq"
	OpNotEqual           = "ne"
	OpContains           = "co"
	OpStartsWith         = "sw"
	OpEndsWith           = "ew"
	OpPresent            = "pr"
	OpGreaterThan        = "gt"
	OpGreaterThanOrEqual = "ge"
	OpLessThan           = "lt"
	OpLessThanOrEqual    = "le"

	LogicalAnd = "and"
	LogicalOr  = "or"
	LogicalNot = "not"
)

const maxFilterDepth = 64

// AttributePath represents a parsed SCIM attribute path such as
// "userName", "name.familyName", "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department",
// or a PATCH/filter value path like "emails[type eq \"work\"].value".
// Reference: RFC 7644, Section 3.4.2.2 & Section 3.5.2
type AttributePath struct {
	SchemaURI   string     // Optional schema URN prefix
	Attribute   string     // Primary attribute name
	ValueFilter FilterExpr // Optional value selection filter inside [...]
	SubAttr     string     // Optional sub-attribute name after '.'
}

// String returns the canonical string representation of the AttributePath.
func (p AttributePath) String() string {
	var b strings.Builder
	if p.SchemaURI != "" {
		b.WriteString(p.SchemaURI)
		b.WriteByte(':')
	}
	b.WriteString(p.Attribute)
	if p.ValueFilter != nil {
		b.WriteByte('[')
		b.WriteString(p.ValueFilter.String())
		b.WriteByte(']')
	}
	if p.SubAttr != "" {
		b.WriteByte('.')
		b.WriteString(p.SubAttr)
	}
	return b.String()
}

// FilterExpr is the AST node interface for parsed SCIM 2.0 filter expressions.
// Reference: RFC 7644, Section 3.4.2.2
type FilterExpr interface {
	filterExpr()
	String() string
}

// AttrExpr represents an attribute comparison or presence expression (e.g., `userName eq "bjensen"` or `title pr`).
// Reference: RFC 7644, Section 3.4.2.2
type AttrExpr struct {
	Path     AttributePath
	Operator string // lowercased: eq, ne, co, sw, ew, pr, gt, ge, lt, le
	Value    any    // string, float64, int64, bool, or nil (for pr / null)
}

func (AttrExpr) filterExpr() {}

// String formats the AttrExpr as a SCIM filter expression.
func (e AttrExpr) String() string {
	if e.Operator == OpPresent {
		return e.Path.String() + " pr"
	}
	return fmt.Sprintf("%s %s %s", e.Path.String(), e.Operator, formatFilterValue(e.Value))
}

// LogicalExpr represents a binary logical filter expression ("and" / "or").
// Reference: RFC 7644, Section 3.4.2.2
type LogicalExpr struct {
	Operator string // "and" or "or"
	Left     FilterExpr
	Right    FilterExpr
}

func (LogicalExpr) filterExpr() {}

// String formats the LogicalExpr.
func (e LogicalExpr) String() string {
	return fmt.Sprintf("(%s %s %s)", e.Left.String(), e.Operator, e.Right.String())
}

// NotExpr represents a negated filter expression ("not (...)").
// Reference: RFC 7644, Section 3.4.2.2
type NotExpr struct {
	Inner FilterExpr
}

func (NotExpr) filterExpr() {}

// String formats the NotExpr.
func (e NotExpr) String() string {
	return fmt.Sprintf("not (%s)", e.Inner.String())
}

// ValuePathExpr represents a complex attribute value filter (e.g., `emails[type eq "work" and value co "@example.com"]`).
// Reference: RFC 7644, Section 3.4.2.2
type ValuePathExpr struct {
	Path   AttributePath
	Filter FilterExpr
}

func (ValuePathExpr) filterExpr() {}

// String formats the ValuePathExpr.
func (e ValuePathExpr) String() string {
	return fmt.Sprintf("%s[%s]", e.Path.String(), e.Filter.String())
}

func formatFilterValue(v any) string {
	switch val := v.(type) {
	case nil:
		return "null"
	case string:
		return strconv.Quote(val)
	case bool:
		return strconv.FormatBool(val)
	case int64:
		return strconv.FormatInt(val, 10)
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64)
	default:
		return fmt.Sprintf("%v", val)
	}
}

// ParseFilter parses a SCIM 2.0 filter expression per RFC 7644 Section 3.4.2.2 ABNF.
// Reference: RFC 7644, Section 3.4.2.2
func ParseFilter(input string) (FilterExpr, error) {
	p := &filterParser{src: input}
	expr, err := p.parseOr(0)
	if err != nil {
		return nil, err
	}
	p.skipWS()
	if !p.eof() {
		return nil, fmt.Errorf("rfc7644: unexpected trailing token at position %d", p.pos)
	}
	return expr, nil
}

// ParseAttributePath parses a SCIM attribute path (used in PATCH paths, sortBy, attributes, and filters).
// Reference: RFC 7644, Section 3.4.2.2 & Section 3.5.2
func ParseAttributePath(input string) (AttributePath, error) {
	p := &filterParser{src: input}
	p.skipWS()
	path, err := p.parseAttrPath(true, 0)
	if err != nil {
		return AttributePath{}, err
	}
	p.skipWS()
	if !p.eof() {
		return AttributePath{}, fmt.Errorf("rfc7644: unexpected trailing token in path at position %d", p.pos)
	}
	return path, nil
}

type filterParser struct {
	src string
	pos int
}

func (p *filterParser) eof() bool {
	return p.pos >= len(p.src)
}

func (p *filterParser) peek() byte {
	if p.eof() {
		return 0
	}
	return p.src[p.pos]
}

func (p *filterParser) skipWS() {
	for !p.eof() && (p.src[p.pos] == ' ' || p.src[p.pos] == '\t' || p.src[p.pos] == '\r' || p.src[p.pos] == '\n') {
		p.pos++
	}
}

func (p *filterParser) parseOr(depth int) (FilterExpr, error) {
	if depth > maxFilterDepth {
		return nil, errors.New("rfc7644: filter expression exceeds maximum nesting depth")
	}
	left, err := p.parseAnd(depth + 1)
	if err != nil {
		return nil, err
	}
	for {
		if !p.consumeKeyword(LogicalOr) {
			break
		}
		right, err := p.parseAnd(depth + 1)
		if err != nil {
			return nil, err
		}
		left = LogicalExpr{Operator: LogicalOr, Left: left, Right: right}
	}
	return left, nil
}

func (p *filterParser) parseAnd(depth int) (FilterExpr, error) {
	if depth > maxFilterDepth {
		return nil, errors.New("rfc7644: filter expression exceeds maximum nesting depth")
	}
	left, err := p.parsePrimary(depth + 1)
	if err != nil {
		return nil, err
	}
	for {
		if !p.consumeKeyword(LogicalAnd) {
			break
		}
		right, err := p.parsePrimary(depth + 1)
		if err != nil {
			return nil, err
		}
		left = LogicalExpr{Operator: LogicalAnd, Left: left, Right: right}
	}
	return left, nil
}

func (p *filterParser) parsePrimary(depth int) (FilterExpr, error) {
	if depth > maxFilterDepth {
		return nil, errors.New("rfc7644: filter expression exceeds maximum nesting depth")
	}
	p.skipWS()
	if p.eof() {
		return nil, errors.New("rfc7644: unexpected end of filter expression")
	}

	if p.peek() == '(' {
		p.pos++
		expr, err := p.parseOr(depth + 1)
		if err != nil {
			return nil, err
		}
		p.skipWS()
		if p.peek() != ')' {
			return nil, fmt.Errorf("rfc7644: expected ')' at position %d", p.pos)
		}
		p.pos++
		return expr, nil
	}

	if p.consumeKeyword(LogicalNot) {
		p.skipWS()
		if p.peek() != '(' {
			return nil, fmt.Errorf("rfc7644: 'not' must be followed by '(' at position %d", p.pos)
		}
		p.pos++
		inner, err := p.parseOr(depth + 1)
		if err != nil {
			return nil, err
		}
		p.skipWS()
		if p.peek() != ')' {
			return nil, fmt.Errorf("rfc7644: expected ')' after 'not' expression at position %d", p.pos)
		}
		p.pos++
		return NotExpr{Inner: inner}, nil
	}

	path, err := p.parseAttrPath(false, depth+1)
	if err != nil {
		return nil, err
	}

	// Check for valuePath: attrPath "[" valFilter "]"
	if p.peek() == '[' {
		p.pos++
		valFilter, err := p.parseOr(depth + 1)
		if err != nil {
			return nil, err
		}
		p.skipWS()
		if p.peek() != ']' {
			return nil, fmt.Errorf("rfc7644: expected ']' at position %d", p.pos)
		}
		p.pos++
		return ValuePathExpr{Path: path, Filter: valFilter}, nil
	}

	p.skipWS()
	op, err := p.readWord()
	if err != nil {
		return nil, fmt.Errorf("rfc7644: expected operator after %q at position %d", path.String(), p.pos)
	}
	opLower := strings.ToLower(op)
	if opLower == OpPresent {
		return AttrExpr{Path: path, Operator: OpPresent}, nil
	}
	switch opLower {
	case OpEqual, OpNotEqual, OpContains, OpStartsWith, OpEndsWith,
		OpGreaterThan, OpGreaterThanOrEqual, OpLessThan, OpLessThanOrEqual:
	default:
		return nil, fmt.Errorf("rfc7644: unsupported filter operator %q", op)
	}

	p.skipWS()
	val, err := p.parseValue()
	if err != nil {
		return nil, err
	}
	return AttrExpr{Path: path, Operator: opLower, Value: val}, nil
}

func (p *filterParser) parseAttrPath(allowBracketFilter bool, depth int) (AttributePath, error) {
	if depth > maxFilterDepth {
		return AttributePath{}, errors.New("rfc7644: path exceeds maximum nesting depth")
	}
	p.skipWS()
	start := p.pos
	for !p.eof() {
		c := p.src[p.pos]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '[' || c == ']' || c == '(' || c == ')' {
			break
		}
		p.pos++
	}
	raw := p.src[start:p.pos]
	if raw == "" {
		return AttributePath{}, fmt.Errorf("rfc7644: expected attribute path at position %d", start)
	}

	var ap AttributePath
	attrPart := raw
	if strings.HasPrefix(strings.ToLower(raw), "urn:") {
		lastColon := strings.LastIndexByte(raw, ':')
		if lastColon <= 3 || lastColon == len(raw)-1 {
			return AttributePath{}, fmt.Errorf("rfc7644: invalid schema URN prefix in path %q", raw)
		}
		ap.SchemaURI = raw[:lastColon]
		if !rfc7643.IsValidSchemaURI(ap.SchemaURI) {
			return AttributePath{}, fmt.Errorf("rfc7644: invalid schema URN %q", ap.SchemaURI)
		}
		attrPart = raw[lastColon+1:]
	}

	if dot := strings.IndexByte(attrPart, '.'); dot >= 0 {
		ap.Attribute = attrPart[:dot]
		ap.SubAttr = attrPart[dot+1:]
		if !rfc7643.IsValidAttrName(ap.Attribute) || !rfc7643.IsValidAttrName(ap.SubAttr) {
			return AttributePath{}, fmt.Errorf("rfc7644: invalid attribute path %q", raw)
		}
	} else {
		ap.Attribute = attrPart
		if !rfc7643.IsValidAttrName(ap.Attribute) {
			return AttributePath{}, fmt.Errorf("rfc7644: invalid attribute name %q", raw)
		}
	}

	if allowBracketFilter && p.peek() == '[' {
		if ap.SubAttr != "" {
			return AttributePath{}, fmt.Errorf("rfc7644: unexpected '[' after sub-attribute in path %q", raw)
		}
		p.pos++
		valFilter, err := p.parseOr(depth + 1)
		if err != nil {
			return AttributePath{}, err
		}
		p.skipWS()
		if p.peek() != ']' {
			return AttributePath{}, fmt.Errorf("rfc7644: expected ']' in path at position %d", p.pos)
		}
		p.pos++
		ap.ValueFilter = valFilter

		if p.peek() == '.' {
			p.pos++
			subStart := p.pos
			for !p.eof() {
				c := p.src[p.pos]
				if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '[' || c == ']' || c == '(' || c == ')' {
					break
				}
				p.pos++
			}
			ap.SubAttr = p.src[subStart:p.pos]
			if !rfc7643.IsValidAttrName(ap.SubAttr) {
				return AttributePath{}, fmt.Errorf("rfc7644: invalid sub-attribute name %q", ap.SubAttr)
			}
		}
	}

	return ap, nil
}

func (p *filterParser) consumeKeyword(kw string) bool {
	saved := p.pos
	p.skipWS()
	if p.pos+len(kw) > len(p.src) {
		p.pos = saved
		return false
	}
	if !strings.EqualFold(p.src[p.pos:p.pos+len(kw)], kw) {
		p.pos = saved
		return false
	}
	nextPos := p.pos + len(kw)
	if nextPos < len(p.src) {
		next := p.src[nextPos]
		if next != ' ' && next != '\t' && next != '\r' && next != '\n' && next != '(' {
			p.pos = saved
			return false
		}
	}
	p.pos = nextPos
	return true
}

func (p *filterParser) readWord() (string, error) {
	p.skipWS()
	start := p.pos
	for !p.eof() && unicode.IsLetter(rune(p.src[p.pos])) {
		p.pos++
	}
	if p.pos == start {
		return "", errors.New("expected identifier")
	}
	return p.src[start:p.pos], nil
}

func (p *filterParser) parseValue() (any, error) {
	if p.eof() {
		return nil, errors.New("rfc7644: expected comparison value")
	}
	if p.peek() == '"' {
		return p.parseQuotedString()
	}

	start := p.pos
	for !p.eof() {
		c := p.src[p.pos]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == ')' || c == ']' {
			break
		}
		p.pos++
	}
	token := p.src[start:p.pos]
	switch token {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "null":
		return nil, nil
	}
	if i, err := strconv.ParseInt(token, 10, 64); err == nil {
		return i, nil
	}
	if f, err := strconv.ParseFloat(token, 64); err == nil {
		return f, nil
	}
	return nil, fmt.Errorf("rfc7644: invalid filter value %q at position %d", token, start)
}

func (p *filterParser) parseQuotedString() (string, error) {
	start := p.pos
	p.pos++ // skip opening '"'
	var b strings.Builder
	for !p.eof() {
		c := p.src[p.pos]
		if c == '"' {
			p.pos++
			return b.String(), nil
		}
		if c == '\\' {
			p.pos++
			if p.eof() {
				return "", fmt.Errorf("rfc7644: unterminated escape sequence at position %d", start)
			}
			esc := p.src[p.pos]
			switch esc {
			case '"', '\\', '/':
				b.WriteByte(esc)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				if p.pos+4 >= len(p.src) {
					return "", fmt.Errorf("rfc7644: invalid unicode escape at position %d", p.pos)
				}
				hexDigits := p.src[p.pos+1 : p.pos+5]
				code, err := strconv.ParseUint(hexDigits, 16, 32)
				if err != nil {
					return "", fmt.Errorf("rfc7644: invalid unicode escape %q", hexDigits)
				}
				b.WriteRune(rune(code))
				p.pos += 4
			default:
				return "", fmt.Errorf("rfc7644: invalid escape character '\\%c'", esc)
			}
			p.pos++
			continue
		}
		b.WriteByte(c)
		p.pos++
	}
	return "", fmt.Errorf("rfc7644: unterminated string literal starting at position %d", start)
}
