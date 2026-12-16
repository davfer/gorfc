package patch

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/davfer/gorfc/rfc7644"
)

// EvalFilter evaluates a parsed RFC 7644 FilterExpr AST against a JSON-decoded target value
// (typically a map[string]any representing a resource or complex array item, or a primitive value
// for primitive multi-valued attributes such as `tags[value eq "beta"]`).
// Reference: RFC 7644, Section 3.4.2.2
func EvalFilter(expr rfc7644.FilterExpr, target any) (bool, error) {
	return evalFilter(expr, target, nil)
}

func evalFilter(expr rfc7644.FilterExpr, target any, schema *Schema) (bool, error) {
	if expr == nil {
		return true, nil
	}
	switch e := expr.(type) {
	case rfc7644.LogicalExpr:
		left, err := evalFilter(e.Left, target, schema)
		if err != nil {
			return false, err
		}
		switch e.Operator {
		case rfc7644.LogicalAnd:
			if !left {
				return false, nil
			}
			return evalFilter(e.Right, target, schema)
		case rfc7644.LogicalOr:
			if left {
				return true, nil
			}
			return evalFilter(e.Right, target, schema)
		default:
			return false, fmt.Errorf("patch: unsupported logical operator %q", e.Operator)
		}

	case rfc7644.NotExpr:
		res, err := evalFilter(e.Inner, target, schema)
		if err != nil {
			return false, err
		}
		return !res, nil

	case rfc7644.ValuePathExpr:
		val, exists := resolvePathValue(target, e.Path)
		if !exists || val == nil {
			return false, nil
		}
		if slice, ok := val.([]any); ok {
			for _, elem := range slice {
				matched, err := evalFilter(e.Filter, elem, schema)
				if err != nil {
					return false, err
				}
				if matched {
					return true, nil
				}
			}
			return false, nil
		}
		return evalFilter(e.Filter, val, schema)

	case rfc7644.AttrExpr:
		val, exists := resolvePathValue(target, e.Path)
		caseExact := schema != nil && schema.isPathCaseExact(e.Path)
		return evalAttrExpr(e.Operator, val, exists, e.Value, caseExact), nil

	default:
		return false, fmt.Errorf("patch: unsupported filter expression type %T", expr)
	}
}

func resolvePathValue(target any, path rfc7644.AttributePath) (any, bool) {
	if target == nil {
		return nil, false
	}

	m, isMap := target.(map[string]any)
	if !isMap {
		// Support RFC 7644 value filtering on primitive multi-valued elements via `value eq "..."`
		if path.SchemaURI == "" && strings.EqualFold(path.Attribute, "value") && path.SubAttr == "" {
			return target, true
		}
		return nil, false
	}

	container := m
	if path.SchemaURI != "" {
		extVal, ok := mapLookupCI(container, path.SchemaURI)
		if !ok {
			return nil, false
		}
		extMap, ok := extVal.(map[string]any)
		if !ok {
			return nil, false
		}
		container = extMap
	}

	val, ok := mapLookupCI(container, path.Attribute)
	if !ok {
		return nil, false
	}
	if path.SubAttr == "" {
		return val, true
	}

	// Sub-attribute lookup (supports single complex object or multi-valued slice of objects)
	if subMap, ok := val.(map[string]any); ok {
		return mapLookupCI(subMap, path.SubAttr)
	}
	if slice, ok := val.([]any); ok {
		var collected []any
		for _, item := range slice {
			if itemMap, ok := item.(map[string]any); ok {
				if sv, found := mapLookupCI(itemMap, path.SubAttr); found {
					collected = append(collected, sv)
				}
			}
		}
		if len(collected) == 0 {
			return nil, false
		}
		return collected, true
	}
	return nil, false
}

func evalAttrExpr(op string, actual any, exists bool, expected any, caseExact bool) bool {
	if op == rfc7644.OpPresent {
		return isPresent(actual, exists)
	}
	if !exists {
		return op == rfc7644.OpNotEqual && expected != nil
	}

	// Per RFC 7644 Section 3.4.2.2, if the attribute is multi-valued, the filter matches
	// if any element satisfies the comparison (or for "ne", none equals expected).
	if slice, ok := actual.([]any); ok {
		if op == rfc7644.OpNotEqual {
			for _, item := range slice {
				if compareScalar(rfc7644.OpEqual, item, expected, caseExact) {
					return false
				}
			}
			return true
		}
		for _, item := range slice {
			if compareScalar(op, item, expected, caseExact) {
				return true
			}
		}
		return false
	}

	return compareScalar(op, actual, expected, caseExact)
}

func isPresent(val any, exists bool) bool {
	if !exists || val == nil {
		return false
	}
	switch v := val.(type) {
	case string:
		return v != ""
	case []any:
		return len(v) > 0
	case map[string]any:
		return len(v) > 0
	default:
		return true
	}
}

func compareScalar(op string, actual, expected any, caseExact bool) bool {
	if expected == nil {
		switch op {
		case rfc7644.OpEqual:
			return actual == nil
		case rfc7644.OpNotEqual:
			return actual != nil
		default:
			return false
		}
	}
	if actual == nil {
		return op == rfc7644.OpNotEqual
	}

	// Boolean comparison
	if ab, okA := actual.(bool); okA {
		if eb, okE := expected.(bool); okE {
			switch op {
			case rfc7644.OpEqual:
				return ab == eb
			case rfc7644.OpNotEqual:
				return ab != eb
			default:
				return false
			}
		}
		return op == rfc7644.OpNotEqual
	}

	// Numeric comparison
	if af, okA := toFloat64(actual); okA {
		if ef, okE := toFloat64(expected); okE {
			switch op {
			case rfc7644.OpEqual:
				return af == ef
			case rfc7644.OpNotEqual:
				return af != ef
			case rfc7644.OpGreaterThan:
				return af > ef
			case rfc7644.OpGreaterThanOrEqual:
				return af >= ef
			case rfc7644.OpLessThan:
				return af < ef
			case rfc7644.OpLessThanOrEqual:
				return af <= ef
			default:
				return false
			}
		}
	}

	// String / DateTime comparison
	as, okA := actual.(string)
	es, okE := expected.(string)
	if !okA || !okE {
		return op == rfc7644.OpNotEqual
	}

	// Ordering ops attempt RFC 3339 DateTime comparison first per RFC 7644 Section 3.4.2.2
	if op == rfc7644.OpGreaterThan || op == rfc7644.OpGreaterThanOrEqual || op == rfc7644.OpLessThan || op == rfc7644.OpLessThanOrEqual {
		if at, errA := time.Parse(time.RFC3339Nano, as); errA == nil {
			if et, errE := time.Parse(time.RFC3339Nano, es); errE == nil {
				switch op {
				case rfc7644.OpGreaterThan:
					return at.After(et)
				case rfc7644.OpGreaterThanOrEqual:
					return !at.Before(et)
				case rfc7644.OpLessThan:
					return at.Before(et)
				case rfc7644.OpLessThanOrEqual:
					return !at.After(et)
				}
			}
		}
	}

	cmpA, cmpE := as, es
	if !caseExact {
		cmpA = strings.ToLower(as)
		cmpE = strings.ToLower(es)
	}

	switch op {
	case rfc7644.OpEqual:
		return cmpA == cmpE
	case rfc7644.OpNotEqual:
		return cmpA != cmpE
	case rfc7644.OpContains:
		return strings.Contains(cmpA, cmpE)
	case rfc7644.OpStartsWith:
		return strings.HasPrefix(cmpA, cmpE)
	case rfc7644.OpEndsWith:
		return strings.HasSuffix(cmpA, cmpE)
	case rfc7644.OpGreaterThan:
		return cmpA > cmpE
	case rfc7644.OpGreaterThanOrEqual:
		return cmpA >= cmpE
	case rfc7644.OpLessThan:
		return cmpA < cmpE
	case rfc7644.OpLessThanOrEqual:
		return cmpA <= cmpE
	default:
		return false
	}
}

func toFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return 0, false
		}
		return n, true
	case float32:
		f := float64(n)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return 0, false
		}
		return f, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case int32:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint64:
		return float64(n), true
	case json.Number:
		if f, err := n.Float64(); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) {
			return f, true
		}
	}
	return 0, false
}

func mapLookupCI(m map[string]any, key string) (any, bool) {
	if v, ok := m[key]; ok {
		return v, true
	}
	for k, v := range m {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

func mapKeyCI(m map[string]any, key string) (string, bool) {
	if _, ok := m[key]; ok {
		return key, true
	}
	for k := range m {
		if strings.EqualFold(k, key) {
			return k, true
		}
	}
	return "", false
}
