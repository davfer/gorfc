package patch

import (
	"fmt"
	"strings"

	"github.com/davfer/gorfc/rfc7644"
)

// OpInterceptor is invoked before an operation is applied.
// It may inspect or mutate op (e.g., normalizing op.Value or rewriting op.Path).
// Returning handled=true skips the default SCIM mutation for this operation.
// Returning a non-nil error aborts the entire PatchOp atomically.
type OpInterceptor func(op *ParsedOperation) (handled bool, err error)

// PathModifier is invoked before applying an operation that targets a matching path
// (including matching keys inside omitted-path root add/replace objects).
// It may transform op.Value or return an error to abort atomically.
type PathModifier func(op *ParsedOperation) error

type pathModifierEntry struct {
	rawPath string
	parsed  rfc7644.AttributePath
	hasPath bool
	fn      PathModifier
}

type pathHandlerEntry struct {
	rawPath string
	parsed  rfc7644.AttributePath
	hasPath bool
	fn      func(target any, op ParsedOperation) error
}

type structModifierFn func(target any, op ParsedOperation) error
type patchLifecycleFn func(target any, pp *ParsedPatch) error

// WithOpInterceptor registers an operation-level interceptor executed before each operation.
// Multiple interceptors run in registration order.
func WithOpInterceptor(fn OpInterceptor) Option {
	return func(c *applierConfig) {
		if fn != nil {
			c.opInterceptors = append(c.opInterceptors, fn)
		}
	}
}

// WithPathModifier registers a modifier executed before any operation targeting path
// (matched case-insensitively on schemaURI, attribute, and optional subAttribute, ignoring
// bracket value filters so "emails.value" matches `emails[type eq "work"].value`).
// It also triggers for matching keys inside omitted-path root add/replace objects.
func WithPathModifier(path string, fn PathModifier) Option {
	return func(c *applierConfig) {
		if fn == nil || strings.TrimSpace(path) == "" {
			return
		}
		entry := pathModifierEntry{rawPath: path, fn: fn}
		if ap, err := rfc7644.ParseAttributePath(path); err == nil {
			entry.parsed = ap
			entry.hasPath = true
		}
		c.pathModifiers = append(c.pathModifiers, entry)
	}
}

// WithPathHandler registers a typed handler that takes full ownership of applying operations
// targeting path directly onto *T (skipping the default SCIM mutation for that path).
// Registered path handlers are also permitted during schema validation even if path is a virtual
// attribute not backed by a JSON field on T (such as a write-only "password" path writing into
// a `json:"-"` PasswordHash field).
func WithPathHandler[T any](path string, fn func(target *T, op ParsedOperation) error) Option {
	return func(c *applierConfig) {
		if fn == nil || strings.TrimSpace(path) == "" {
			return
		}
		wrapped := func(target any, op ParsedOperation) error {
			typed, ok := target.(*T)
			if !ok {
				return fmt.Errorf("patch: WithPathHandler(%q) expected target *%T, got %T", path, *new(T), target)
			}
			return fn(typed, op)
		}
		entry := pathHandlerEntry{rawPath: path, fn: wrapped}
		if ap, err := rfc7644.ParseAttributePath(path); err == nil {
			entry.parsed = ap
			entry.hasPath = true
		}
		c.pathHandlers = append(c.pathHandlers, entry)
	}
}

// WithModifier registers a typed struct modifier invoked after each operation is applied
// to the isolated working copy of *T. Returning an error rolls back the entire PatchOp atomically.
func WithModifier[T any](fn func(target *T, op ParsedOperation) error) Option {
	return func(c *applierConfig) {
		if fn == nil {
			return
		}
		c.structModifiers = append(c.structModifiers, func(target any, op ParsedOperation) error {
			typed, ok := target.(*T)
			if !ok {
				return fmt.Errorf("patch: WithModifier expected target *%T, got %T", *new(T), target)
			}
			return fn(typed, op)
		})
	}
}

// WithBeforeApply registers a typed lifecycle hook invoked once on the isolated working copy
// of *T before any operation in the PatchOp runs.
func WithBeforeApply[T any](fn func(target *T, pp *ParsedPatch) error) Option {
	return func(c *applierConfig) {
		if fn == nil {
			return
		}
		c.beforeApply = append(c.beforeApply, func(target any, pp *ParsedPatch) error {
			typed, ok := target.(*T)
			if !ok {
				return fmt.Errorf("patch: WithBeforeApply expected target *%T, got %T", *new(T), target)
			}
			return fn(typed, pp)
		})
	}
}

// WithAfterApply registers a typed lifecycle hook invoked once on the mutated working copy
// of *T after all operations succeed and right before committing atomically.
// Ideal for updating meta.lastModified, bumping ETags/versions, or checking final struct invariants.
func WithAfterApply[T any](fn func(target *T, pp *ParsedPatch) error) Option {
	return func(c *applierConfig) {
		if fn == nil {
			return
		}
		c.afterApply = append(c.afterApply, func(target any, pp *ParsedPatch) error {
			typed, ok := target.(*T)
			if !ok {
				return fmt.Errorf("patch: WithAfterApply expected target *%T, got %T", *new(T), target)
			}
			return fn(typed, pp)
		})
	}
}

func pathMatches(registered, target rfc7644.AttributePath) bool {
	return strings.EqualFold(registered.SchemaURI, target.SchemaURI) &&
		strings.EqualFold(registered.Attribute, target.Attribute) &&
		strings.EqualFold(registered.SubAttr, target.SubAttr)
}
