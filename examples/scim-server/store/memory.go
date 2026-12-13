package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"example.com/scim-server/extensions"
	"github.com/davfer/gorfc/rfc7643"
	"github.com/davfer/gorfc/rfc7644"
	"github.com/davfer/gorfc/rfc9865"
	"github.com/davfer/gorfc/rfc9944"
	"github.com/davfer/gorfc/scim"
	"github.com/davfer/gorfc/scim/patch"
)

const (
	defaultPageSize = 25
	maxPageSize     = 100
)

// -----------------------------------------------------------------------------
// Shared Filtering, Pagination (Index + RFC 9865 Cursor) & Helper Utilities
// -----------------------------------------------------------------------------

func matchesFilter(resource any, filter string) (bool, error) {
	if strings.TrimSpace(filter) == "" {
		return true, nil
	}
	expr, err := rfc7644.ParseFilter(filter)
	if err != nil {
		return false, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidFilter, err.Error())
	}
	raw, err := json.Marshal(resource)
	if err != nil {
		return false, err
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return false, err
	}
	ok, err := patch.EvalFilter(expr, doc)
	if err != nil {
		return false, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidFilter, err.Error())
	}
	return ok, nil
}

// encodeCursor encodes a zero-based offset into an RFC 9865 unreserved-character opaque cursor.
func encodeCursor(offset int) string {
	return base64.RawURLEncoding.EncodeToString([]byte("off:" + strconv.Itoa(offset)))
}

func decodeCursor(cursor string) (int, error) {
	if cursor == "" {
		return 0, nil
	}
	if !rfc9865.IsValidCursor(cursor) {
		return 0, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc9865.ErrInvalidCursor, "cursor contains invalid characters")
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return 0, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc9865.ErrInvalidCursor, "invalid cursor encoding")
	}
	s := string(raw)
	if !strings.HasPrefix(s, "off:") {
		return 0, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc9865.ErrInvalidCursor, "unrecognized cursor token")
	}
	offset, err := strconv.Atoi(strings.TrimPrefix(s, "off:"))
	if err != nil || offset < 0 {
		return 0, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc9865.ErrInvalidCursor, "invalid cursor offset")
	}
	return offset, nil
}

// paginate slices matched items using either RFC 9865 cursor pagination or RFC 7644 index pagination.
func paginate[T any](items []T, q rfc9865.CursorQuery) (scim.Page[T], error) {
	total := len(items)
	count := defaultPageSize
	if q.Count != nil {
		if *q.Count < 0 {
			return scim.Page[T]{}, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc9865.ErrInvalidCount, "count must be >= 0")
		}
		count = *q.Count
		if count > maxPageSize {
			count = maxPageSize
		}
	}

	// RFC 9865 Cursor-Based Pagination
	if q.HasCursor {
		offset, err := decodeCursor(q.Cursor)
		if err != nil {
			return scim.Page[T]{}, err
		}
		if offset > total {
			return scim.Page[T]{}, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc9865.ErrInvalidCursor, "cursor out of range")
		}
		end := offset + count
		if end > total {
			end = total
		}
		page := scim.Page[T]{
			Resources:    items[offset:end],
			TotalResults: total,
		}
		if end < total && count > 0 {
			page.NextCursor = encodeCursor(end)
		}
		if offset > 0 && count > 0 {
			prev := offset - count
			if prev < 0 {
				prev = 0
			}
			page.PreviousCursor = encodeCursor(prev)
		}
		return page, nil
	}

	// RFC 7644 Section 3.4.2.4 Index-Based Pagination (1-based startIndex)
	startIndex := 1
	if q.StartIndex != nil && *q.StartIndex > 1 {
		startIndex = *q.StartIndex
	}
	offset := startIndex - 1
	if offset >= total || count == 0 {
		return scim.Page[T]{
			Resources:    []T{},
			TotalResults: total,
			StartIndex:   startIndex,
		}, nil
	}
	end := offset + count
	if end > total {
		end = total
	}
	return scim.Page[T]{
		Resources:    items[offset:end],
		TotalResults: total,
		StartIndex:   startIndex,
	}, nil
}

func randomID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + hex.EncodeToString(b[:])
}

func nextVersion(meta *rfc7643.Meta) string {
	if meta == nil || meta.Version == "" {
		return `W/"1"`
	}
	trimmed := strings.TrimPrefix(meta.Version, `W/"`)
	trimmed = strings.TrimSuffix(trimmed, `"`)
	n, err := strconv.Atoi(trimmed)
	if err != nil {
		return `W/"1"`
	}
	return fmt.Sprintf(`W/"%d"`, n+1)
}

// hashSecret creates a salted SHA-256 digest (`<saltHex>:<hashHex>`) using only the Go stdlib.
// Note: In production identity servers, prefer Argon2id or scrypt/bcrypt for password storage.
func hashSecret(plaintext string) string {
	var salt [16]byte
	_, _ = rand.Read(salt[:])
	sum := sha256.Sum256(append(salt[:], []byte(plaintext)...))
	return hex.EncodeToString(salt[:]) + ":" + hex.EncodeToString(sum[:])
}

func verifySecret(encoded, plaintext string) bool {
	parts := strings.SplitN(encoded, ":", 2)
	if len(parts) != 2 {
		return false
	}
	salt, err := hex.DecodeString(parts[0])
	if err != nil {
		return false
	}
	expected, err := hex.DecodeString(parts[1])
	if err != nil {
		return false
	}
	actual := sha256.Sum256(append(salt, []byte(plaintext)...))
	return subtle.ConstantTimeCompare(actual[:], expected) == 1
}

// -----------------------------------------------------------------------------
// MemoryUserStore (implements scim.ResourceStore[rfc7643.User])
// -----------------------------------------------------------------------------

// MemoryUserStore is a thread-safe in-memory SCIM User store implementing scim.ResourceStore[rfc7643.User].
type MemoryUserStore struct {
	mu               sync.RWMutex
	baseURL          string
	enableExtensions bool
	users            map[string]rfc7643.User
	order            []string
	passwordHashes   map[string]string
	patchSchema      *patch.Schema
}

// NewMemoryUserStore constructs a MemoryUserStore.
// When enableExtensions is false, only core RFC 7643 User attributes are accepted during PATCH;
// when true, EnterpriseUser + AcmeUserExtension and custom scim/patch modifiers/handlers are enabled.
func NewMemoryUserStore(baseURL string, enableExtensions bool) (*MemoryUserStore, error) {
	schema, err := patch.SchemaFor[rfc7643.User]()
	if err != nil {
		return nil, err
	}
	schema.SetReadOnly("id", "meta", "groups")
	if enableExtensions {
		if err := schema.RegisterExtension(extensions.SchemaAcmeUser, extensions.AcmeUserExtension{}); err != nil {
			return nil, err
		}
	}
	return &MemoryUserStore{
		baseURL:          strings.TrimRight(baseURL, "/"),
		enableExtensions: enableExtensions,
		users:            make(map[string]rfc7643.User),
		passwordHashes:   make(map[string]string),
		patchSchema:      schema,
	}, nil
}

// Create inserts a new User, enforcing userName uniqueness and stripping write-only password.
func (s *MemoryUserStore) Create(_ context.Context, u rfc7643.User) (rfc7643.User, error) {
	if strings.TrimSpace(u.UserName) == "" {
		return rfc7643.User{}, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, "userName is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	for _, existing := range s.users {
		if strings.EqualFold(existing.UserName, u.UserName) {
			return rfc7643.User{}, rfc7644.NewErrorResponse(http.StatusConflict, rfc7644.ErrUniqueness, "userName already exists")
		}
	}

	id := randomID("usr")
	now := time.Now().UTC().Format(time.RFC3339)
	u.ID = id
	if len(u.Schemas) == 0 {
		u.Schemas = []string{rfc7643.SchemaUser}
	}
	if u.Active == nil {
		active := true
		u.Active = &active
	}
	// Normalize emails to lowercase on creation as well.
	for i := range u.Emails {
		u.Emails[i].Value = strings.ToLower(strings.TrimSpace(u.Emails[i].Value))
	}
	if u.Password != "" {
		s.passwordHashes[id] = hashSecret(u.Password)
	}
	u = u.Sanitize()
	u.Meta = &rfc7643.Meta{
		ResourceType: rfc7643.ResourceTypeUser,
		Created:      now,
		LastModified: now,
		Location:     s.baseURL + rfc7644.EndpointUsers + "/" + id,
		Version:      `W/"1"`,
	}

	s.users[id] = u
	s.order = append(s.order, id)
	return u, nil
}

// Get retrieves a sanitized User by ID.
func (s *MemoryUserStore) Get(_ context.Context, id string) (rfc7643.User, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	u, ok := s.users[id]
	if !ok {
		return rfc7643.User{}, rfc7644.NewErrorResponse(http.StatusNotFound, "", "user not found")
	}
	return u.Sanitize(), nil
}

// List filters and paginates Users using index-based or RFC 9865 cursor-based pagination.
func (s *MemoryUserStore) List(_ context.Context, q rfc9865.CursorQuery) (scim.Page[rfc7643.User], error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	matched := make([]rfc7643.User, 0, len(s.order))
	for _, id := range s.order {
		u := s.users[id].Sanitize()
		ok, err := matchesFilter(u, q.Filter)
		if err != nil {
			return scim.Page[rfc7643.User]{}, err
		}
		if ok {
			matched = append(matched, u)
		}
	}
	return paginate(matched, q)
}

// Replace replaces an existing User (PUT /Users/{id}), preserving immutable metadata and sanitizing password.
func (s *MemoryUserStore) Replace(_ context.Context, id string, u rfc7643.User) (rfc7643.User, error) {
	if strings.TrimSpace(u.UserName) == "" {
		return rfc7643.User{}, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, "userName is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.users[id]
	if !ok {
		return rfc7643.User{}, rfc7644.NewErrorResponse(http.StatusNotFound, "", "user not found")
	}
	for otherID, other := range s.users {
		if otherID != id && strings.EqualFold(other.UserName, u.UserName) {
			return rfc7643.User{}, rfc7644.NewErrorResponse(http.StatusConflict, rfc7644.ErrUniqueness, "userName already exists")
		}
	}

	if u.Password != "" {
		s.passwordHashes[id] = hashSecret(u.Password)
	}
	u.ID = id
	if len(u.Schemas) == 0 {
		u.Schemas = []string{rfc7643.SchemaUser}
	}
	u = u.Sanitize()
	u.Meta = &rfc7643.Meta{
		ResourceType: rfc7643.ResourceTypeUser,
		Created:      existing.Meta.Created,
		LastModified: time.Now().UTC().Format(time.RFC3339),
		Location:     existing.Meta.Location,
		Version:      nextVersion(existing.Meta),
	}
	s.users[id] = u
	return u, nil
}

// Patch atomically applies a pre-parsed SCIM PatchOp onto the User using scim/patch
// along with path modifiers, path handlers, and lifecycle hooks.
func (s *MemoryUserStore) Patch(_ context.Context, id string, pp *patch.ParsedPatch) (rfc7643.User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	u, ok := s.users[id]
	if !ok {
		return rfc7643.User{}, rfc7644.NewErrorResponse(http.StatusNotFound, "", "user not found")
	}

	var pendingPasswordHash string

	opts := []patch.Option{
		patch.WithSchema(s.patchSchema),
		// Normalize any email value patched via "emails.value" or `emails[type eq "work"].value`.
		patch.WithPathModifier("emails.value", func(op *patch.ParsedOperation) error {
			if raw, ok := op.Value.(string); ok {
				op.Value = strings.ToLower(strings.TrimSpace(raw))
			}
			return nil
		}),
		// Intercept write-only "password" operations, hash into pendingPasswordHash, and never expose plaintext.
		patch.WithPathHandler("password", func(target *rfc7643.User, op patch.ParsedOperation) error {
			if op.Op == rfc7644.PatchOpRemove {
				return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrMutability, "password cannot be removed")
			}
			pw, ok := op.Value.(string)
			if !ok || len(pw) < 8 {
				return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, "password must be a string of at least 8 characters")
			}
			pendingPasswordHash = hashSecret(pw)
			target.Password = ""
			return nil
		}),
		// Enforce userName uniqueness & bump meta.lastModified/meta.version atomically before commit.
		patch.WithAfterApply(func(target *rfc7643.User, _ *patch.ParsedPatch) error {
			if strings.TrimSpace(target.UserName) == "" {
				return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, "userName cannot be empty")
			}
			for otherID, other := range s.users {
				if otherID != id && strings.EqualFold(other.UserName, target.UserName) {
					return rfc7644.NewErrorResponse(http.StatusConflict, rfc7644.ErrUniqueness, "userName already exists")
				}
			}
			target.Password = ""
			if target.Meta != nil {
				target.Meta.LastModified = time.Now().UTC().Format(time.RFC3339)
				target.Meta.Version = nextVersion(target.Meta)
			}
			return nil
		}),
	}

	if err := patch.ApplyParsed(&u, pp, opts...); err != nil {
		return rfc7643.User{}, err
	}
	if pendingPasswordHash != "" {
		s.passwordHashes[id] = pendingPasswordHash
	}
	u = u.Sanitize()
	s.users[id] = u
	return u, nil
}

// Delete removes a User by ID.
func (s *MemoryUserStore) Delete(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.users[id]; !ok {
		return rfc7644.NewErrorResponse(http.StatusNotFound, "", "user not found")
	}
	delete(s.users, id)
	delete(s.passwordHashes, id)
	for i, oid := range s.order {
		if oid == id {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
	return nil
}

// VerifyPassword verifies a plaintext password against the internal salted hash for user id.
func (s *MemoryUserStore) VerifyPassword(id, plaintext string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	h, ok := s.passwordHashes[id]
	if !ok {
		return false
	}
	return verifySecret(h, plaintext)
}

// -----------------------------------------------------------------------------
// MemoryGroupStore (implements scim.ResourceStore[rfc7643.Group])
// -----------------------------------------------------------------------------

// MemoryGroupStore is a thread-safe in-memory SCIM Group store implementing scim.ResourceStore[rfc7643.Group].
type MemoryGroupStore struct {
	mu          sync.RWMutex
	baseURL     string
	groups      map[string]rfc7643.Group
	order       []string
	patchSchema *patch.Schema
}

// NewMemoryGroupStore constructs a MemoryGroupStore.
func NewMemoryGroupStore(baseURL string) (*MemoryGroupStore, error) {
	schema, err := patch.SchemaFor[rfc7643.Group]()
	if err != nil {
		return nil, err
	}
	schema.SetReadOnly("id", "meta")
	return &MemoryGroupStore{
		baseURL:     strings.TrimRight(baseURL, "/"),
		groups:      make(map[string]rfc7643.Group),
		patchSchema: schema,
	}, nil
}

func (s *MemoryGroupStore) Create(_ context.Context, g rfc7643.Group) (rfc7643.Group, error) {
	if strings.TrimSpace(g.DisplayName) == "" {
		return rfc7643.Group{}, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, "displayName is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	id := randomID("grp")
	now := time.Now().UTC().Format(time.RFC3339)
	g.ID = id
	if len(g.Schemas) == 0 {
		g.Schemas = []string{rfc7643.SchemaGroup}
	}
	g.Meta = &rfc7643.Meta{
		ResourceType: rfc7643.ResourceTypeGroup,
		Created:      now,
		LastModified: now,
		Location:     s.baseURL + rfc7644.EndpointGroups + "/" + id,
		Version:      `W/"1"`,
	}
	s.groups[id] = g
	s.order = append(s.order, id)
	return g, nil
}

func (s *MemoryGroupStore) Get(_ context.Context, id string) (rfc7643.Group, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	g, ok := s.groups[id]
	if !ok {
		return rfc7643.Group{}, rfc7644.NewErrorResponse(http.StatusNotFound, "", "group not found")
	}
	return g, nil
}

func (s *MemoryGroupStore) List(_ context.Context, q rfc9865.CursorQuery) (scim.Page[rfc7643.Group], error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	matched := make([]rfc7643.Group, 0, len(s.order))
	for _, id := range s.order {
		g := s.groups[id]
		ok, err := matchesFilter(g, q.Filter)
		if err != nil {
			return scim.Page[rfc7643.Group]{}, err
		}
		if ok {
			matched = append(matched, g)
		}
	}
	return paginate(matched, q)
}

func (s *MemoryGroupStore) Replace(_ context.Context, id string, g rfc7643.Group) (rfc7643.Group, error) {
	if strings.TrimSpace(g.DisplayName) == "" {
		return rfc7643.Group{}, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, "displayName is required")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.groups[id]
	if !ok {
		return rfc7643.Group{}, rfc7644.NewErrorResponse(http.StatusNotFound, "", "group not found")
	}
	g.ID = id
	if len(g.Schemas) == 0 {
		g.Schemas = []string{rfc7643.SchemaGroup}
	}
	g.Meta = &rfc7643.Meta{
		ResourceType: rfc7643.ResourceTypeGroup,
		Created:      existing.Meta.Created,
		LastModified: time.Now().UTC().Format(time.RFC3339),
		Location:     existing.Meta.Location,
		Version:      nextVersion(existing.Meta),
	}
	s.groups[id] = g
	return g, nil
}

func (s *MemoryGroupStore) Patch(_ context.Context, id string, pp *patch.ParsedPatch) (rfc7643.Group, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	g, ok := s.groups[id]
	if !ok {
		return rfc7643.Group{}, rfc7644.NewErrorResponse(http.StatusNotFound, "", "group not found")
	}
	err := patch.ApplyParsed(&g, pp,
		patch.WithSchema(s.patchSchema),
		patch.WithAfterApply(func(target *rfc7643.Group, _ *patch.ParsedPatch) error {
			if strings.TrimSpace(target.DisplayName) == "" {
				return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, "displayName cannot be empty")
			}
			if target.Meta != nil {
				target.Meta.LastModified = time.Now().UTC().Format(time.RFC3339)
				target.Meta.Version = nextVersion(target.Meta)
			}
			return nil
		}),
	)
	if err != nil {
		return rfc7643.Group{}, err
	}
	s.groups[id] = g
	return g, nil
}

func (s *MemoryGroupStore) Delete(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.groups[id]; !ok {
		return rfc7644.NewErrorResponse(http.StatusNotFound, "", "group not found")
	}
	delete(s.groups, id)
	for i, oid := range s.order {
		if oid == id {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
	return nil
}

// -----------------------------------------------------------------------------
// MemoryDeviceStore (implements scim.ResourceStore[rfc9944.Device])
// -----------------------------------------------------------------------------

// MemoryDeviceStore is a thread-safe in-memory SCIM Device store (RFC 9944) implementing
// scim.ResourceStore[rfc9944.Device] with write-only secret sanitization (irk, bootstrapKey, fdoVoucher).
type MemoryDeviceStore struct {
	mu          sync.RWMutex
	baseURL     string
	devices     map[string]rfc9944.Device
	order       []string
	patchSchema *patch.Schema
}

// NewMemoryDeviceStore constructs a MemoryDeviceStore.
func NewMemoryDeviceStore(baseURL string) (*MemoryDeviceStore, error) {
	schema, err := patch.SchemaFor[rfc9944.Device]()
	if err != nil {
		return nil, err
	}
	schema.SetReadOnly("id", "meta", "groups")
	return &MemoryDeviceStore{
		baseURL:     strings.TrimRight(baseURL, "/"),
		devices:     make(map[string]rfc9944.Device),
		patchSchema: schema,
	}, nil
}

func (s *MemoryDeviceStore) Create(_ context.Context, d rfc9944.Device) (rfc9944.Device, error) {
	if err := d.Validate(); err != nil {
		return rfc9944.Device{}, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, err.Error())
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	id := randomID("dev")
	now := time.Now().UTC().Format(time.RFC3339)
	d.ID = id
	if len(d.Schemas) == 0 {
		d.Schemas = []string{rfc9944.SchemaDevice}
	}
	d = d.Sanitize()
	d.Meta = &rfc7643.Meta{
		ResourceType: rfc9944.ResourceTypeDevice,
		Created:      now,
		LastModified: now,
		Location:     s.baseURL + rfc9944.EndpointDevices + "/" + id,
		Version:      `W/"1"`,
	}
	s.devices[id] = d
	s.order = append(s.order, id)
	return d, nil
}

func (s *MemoryDeviceStore) Get(_ context.Context, id string) (rfc9944.Device, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	d, ok := s.devices[id]
	if !ok {
		return rfc9944.Device{}, rfc7644.NewErrorResponse(http.StatusNotFound, "", "device not found")
	}
	return d.Sanitize(), nil
}

func (s *MemoryDeviceStore) List(_ context.Context, q rfc9865.CursorQuery) (scim.Page[rfc9944.Device], error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	matched := make([]rfc9944.Device, 0, len(s.order))
	for _, id := range s.order {
		d := s.devices[id].Sanitize()
		ok, err := matchesFilter(d, q.Filter)
		if err != nil {
			return scim.Page[rfc9944.Device]{}, err
		}
		if ok {
			matched = append(matched, d)
		}
	}
	return paginate(matched, q)
}

func (s *MemoryDeviceStore) Replace(_ context.Context, id string, d rfc9944.Device) (rfc9944.Device, error) {
	if err := d.Validate(); err != nil {
		return rfc9944.Device{}, rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, err.Error())
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.devices[id]
	if !ok {
		return rfc9944.Device{}, rfc7644.NewErrorResponse(http.StatusNotFound, "", "device not found")
	}
	d.ID = id
	if len(d.Schemas) == 0 {
		d.Schemas = []string{rfc9944.SchemaDevice}
	}
	d = d.Sanitize()
	d.Meta = &rfc7643.Meta{
		ResourceType: rfc9944.ResourceTypeDevice,
		Created:      existing.Meta.Created,
		LastModified: time.Now().UTC().Format(time.RFC3339),
		Location:     existing.Meta.Location,
		Version:      nextVersion(existing.Meta),
	}
	s.devices[id] = d
	return d, nil
}

func (s *MemoryDeviceStore) Patch(_ context.Context, id string, pp *patch.ParsedPatch) (rfc9944.Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	d, ok := s.devices[id]
	if !ok {
		return rfc9944.Device{}, rfc7644.NewErrorResponse(http.StatusNotFound, "", "device not found")
	}
	err := patch.ApplyParsed(&d, pp,
		patch.WithSchema(s.patchSchema),
		patch.WithAfterApply(func(target *rfc9944.Device, _ *patch.ParsedPatch) error {
			if err := target.Validate(); err != nil {
				return rfc7644.NewErrorResponse(http.StatusBadRequest, rfc7644.ErrInvalidValue, err.Error())
			}
			*target = target.Sanitize()
			if target.Meta != nil {
				target.Meta.LastModified = time.Now().UTC().Format(time.RFC3339)
				target.Meta.Version = nextVersion(target.Meta)
			}
			return nil
		}),
	)
	if err != nil {
		return rfc9944.Device{}, err
	}
	s.devices[id] = d
	return d, nil
}

func (s *MemoryDeviceStore) Delete(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.devices[id]; !ok {
		return rfc7644.NewErrorResponse(http.StatusNotFound, "", "device not found")
	}
	delete(s.devices, id)
	for i, oid := range s.order {
		if oid == id {
			s.order = append(s.order[:i], s.order[i+1:]...)
			break
		}
	}
	return nil
}

// SeedDemoData populates sample Users, Groups, and (when deviceStore != nil) Devices.
func SeedDemoData(ctx context.Context, userStore *MemoryUserStore, groupStore *MemoryGroupStore, deviceStore *MemoryDeviceStore) error {
	active := true
	bjensen, err := userStore.Create(ctx, rfc7643.User{
		Schemas:     []string{rfc7643.SchemaUser, rfc7643.SchemaEnterpriseUser},
		ExternalID:  "701984",
		UserName:    "bjensen@example.com",
		DisplayName: "Babs Jensen",
		Name: &rfc7643.Name{
			Formatted:  "Ms. Barbara J Jensen, III",
			FamilyName: "Jensen",
			GivenName:  "Barbara",
		},
		Active: &active,
		Emails: []rfc7643.MultiValuedAttribute{
			{Value: "bjensen@example.com", Type: rfc7643.AttrTypeWork, Primary: true},
		},
		Enterprise: &rfc7643.EnterpriseUser{
			EmployeeNumber: "701984",
			Organization:   "Universal Studios",
			Department:     "Tour Operations",
		},
	})
	if err != nil {
		return err
	}

	jdoe, err := userStore.Create(ctx, rfc7643.User{
		Schemas:     []string{rfc7643.SchemaUser},
		UserName:    "jdoe@example.com",
		DisplayName: "John Doe",
		Active:      &active,
		Emails: []rfc7643.MultiValuedAttribute{
			{Value: "jdoe@example.com", Type: rfc7643.AttrTypeWork, Primary: true},
		},
	})
	if err != nil {
		return err
	}

	if groupStore != nil {
		_, err = groupStore.Create(ctx, rfc7643.Group{
			Schemas:     []string{rfc7643.SchemaGroup},
			DisplayName: "Tour Guides",
			Members: []rfc7643.Member{
				{Value: bjensen.ID, Display: bjensen.DisplayName, Type: rfc7643.MemberTypeUser},
				{Value: jdoe.ID, Display: jdoe.DisplayName, Type: rfc7643.MemberTypeUser},
			},
		})
		if err != nil {
			return err
		}
	}

	if deviceStore != nil {
		_, err = deviceStore.Create(ctx, rfc9944.Device{
			Schemas:     []string{rfc9944.SchemaDevice, rfc9944.SchemaBLE},
			DisplayName: "BLE Heart Rate Monitor",
			Active:      &active,
			BLE: &rfc9944.BLEExtension{
				DeviceMacAddress: "AA:BB:CC:11:22:33",
				VersionSupport:   []string{"5.3"},
				PairingMethods:   []string{rfc9944.SchemaPairingJustWorks},
				PairingJustWorks: &rfc9944.PairingJustWorks{},
			},
		})
		if err != nil {
			return err
		}
	}

	return nil
}
