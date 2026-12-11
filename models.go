package workspace

import (
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	mq "github.com/stfsy/go-mongodb-queries"
)

const (
	maxMetadataKeys     = 64
	maxMetadataKeyLen   = 128
	maxMetadataValueLen = 4096
	maxRoleLen          = 64
	maxWorkspaceNameLen = 256

	defaultOwnerLevel  = 300
	defaultAdminLevel  = 200
	defaultMemberLevel = 100
)

// Role defines the authorization tier of a user within a workspace.
type Role string

const (
	RoleOwner  Role = "owner"
	RoleAdmin  Role = "admin"
	RoleMember Role = "member"
)

// Level returns the numeric priority for built-in roles: Owner (3) > Admin (2) > Member (1).
// For custom roles configured via WithAdditionalRoles, use Service.RoleSatisfies.
func (r Role) Level() int {
	switch r {
	case RoleOwner:
		return 3
	case RoleAdmin:
		return 2
	case RoleMember:
		return 1
	default:
		return 0
	}
}

// IsValid reports whether r is one of the built-in workspace roles.
// For custom roles configured via WithAdditionalRoles, use Service.IsValidRole.
func (r Role) IsValid() bool {
	return r.Level() > 0
}

// Satisfies checks whether this built-in role satisfies or exceeds the required built-in role tier.
// For custom roles configured via WithAdditionalRoles, use Service.RoleSatisfies.
func (r Role) Satisfies(required Role) bool {
	if required == "" {
		return r.IsValid()
	}
	if !required.IsValid() {
		return false
	}
	return r.Level() >= required.Level()
}

type rolePolicy struct {
	levels         map[Role]int
	minManageLevel int
}

func defaultRolePolicy() rolePolicy {
	return rolePolicy{
		levels: map[Role]int{
			RoleOwner:  defaultOwnerLevel,
			RoleAdmin:  defaultAdminLevel,
			RoleMember: defaultMemberLevel,
		},
		minManageLevel: defaultAdminLevel,
	}
}

func newRolePolicy(additional map[Role]int) (rolePolicy, error) {
	p := defaultRolePolicy()
	if len(additional) == 0 {
		return p, nil
	}

	for r, lvl := range additional {
		if err := validateCustomRoleName(r); err != nil {
			return rolePolicy{}, err
		}
		if lvl <= 0 || lvl >= defaultOwnerLevel {
			return rolePolicy{}, fmt.Errorf("%w: custom role %q level %d must be between 1 and %d", ErrInvalidRole, r, lvl, defaultOwnerLevel-1)
		}
		if lvl == defaultAdminLevel || lvl == defaultMemberLevel {
			return rolePolicy{}, fmt.Errorf("%w: custom role %q level %d must not match built-in role levels (%d, %d, %d)", ErrInvalidRole, r, lvl, defaultMemberLevel, defaultAdminLevel, defaultOwnerLevel)
		}
		p.levels[r] = lvl
	}
	return p, nil
}

func validateCustomRoleName(r Role) error {
	s := string(r)
	if s == "" || strings.TrimSpace(s) != s {
		return fmt.Errorf("%w: custom role name must not be empty or contain leading/trailing whitespace", ErrInvalidRole)
	}
	if len(s) > maxRoleLen {
		return fmt.Errorf("%w: custom role %q exceeds %d bytes", ErrInvalidRole, r, maxRoleLen)
	}
	if !utf8.ValidString(s) {
		return fmt.Errorf("%w: custom role name is not valid UTF-8", ErrInvalidRole)
	}
	if strings.HasPrefix(s, "$") || strings.ContainsRune(s, '.') {
		return fmt.Errorf("%w: custom role %q must not start with '$' or contain '.'", ErrInvalidRole, r)
	}
	for _, ch := range s {
		if ch == '\x00' || unicode.IsControl(ch) {
			return fmt.Errorf("%w: custom role %q must not contain control characters", ErrInvalidRole, r)
		}
	}
	if strings.EqualFold(s, string(RoleOwner)) || strings.EqualFold(s, string(RoleAdmin)) || strings.EqualFold(s, string(RoleMember)) {
		return fmt.Errorf("%w: custom role %q cannot override or collide with built-in roles", ErrInvalidRole, r)
	}
	return nil
}

func (p rolePolicy) level(r Role) int {
	return p.levels[r]
}

func (p rolePolicy) isValid(r Role) bool {
	return p.level(r) > 0
}

func (p rolePolicy) satisfies(r, required Role) bool {
	if required == "" {
		return p.isValid(r)
	}
	if !p.isValid(required) {
		return false
	}
	return p.level(r) >= p.level(required)
}

func (p rolePolicy) canManage(actorRole Role) bool {
	return p.level(actorRole) >= p.minManageLevel
}

func (p rolePolicy) canAssignOrModify(actorRole, targetRole Role) bool {
	if !p.isValid(actorRole) || !p.isValid(targetRole) {
		return false
	}
	if actorRole == RoleOwner {
		return true
	}
	return p.canManage(actorRole) && p.level(targetRole) < p.level(actorRole)
}

// Status represents the lifecycle state of a workspace or membership.
type Status string

const (
	StatusActive    Status = "active"
	StatusSuspended Status = "suspended"
)

// IsValid reports whether s is a recognized status value.
func (s Status) IsValid() bool {
	return s == StatusActive || s == StatusSuspended
}

// Workspace represents an isolated multi-tenant organization.
type Workspace struct {
	ID        string            `bson:"_id"                json:"id"`
	Name      string            `bson:"name"               json:"name"`
	Status    Status            `bson:"status"             json:"status"`
	Version   int64             `bson:"version"            json:"-"`
	Metadata  map[string]string `bson:"metadata,omitempty" json:"metadata,omitempty"`
	Data      map[string]string `bson:"data,omitempty"     json:"data,omitempty"`
	CreatedAt time.Time         `bson:"created_at"         json:"created_at"`
	UpdatedAt time.Time         `bson:"updated_at"         json:"updated_at"`
}

// LogValue emits non-sensitive workspace identifiers when logged via log/slog.
func (w Workspace) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", w.ID),
		slog.String("status", string(w.Status)),
	)
}

// Membership connects a User to a Workspace with an assigned Role.
type Membership struct {
	ID          string    `bson:"_id"          json:"id"`
	WorkspaceID string    `bson:"workspace_id" json:"workspace_id"`
	UserID      string    `bson:"user_id"      json:"user_id"`
	Role        Role      `bson:"role"         json:"role"`
	Status      Status    `bson:"status"       json:"status"`
	Version     int64     `bson:"version"      json:"-"`
	JoinedAt    time.Time `bson:"joined_at"    json:"joined_at"`
	UpdatedAt   time.Time `bson:"updated_at"   json:"updated_at"`
}

// LogValue emits non-sensitive membership identifiers when logged via log/slog.
func (m Membership) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("id", m.ID),
		slog.String("workspace_id", m.WorkspaceID),
		slog.String("user_id", m.UserID),
		slog.String("role", string(m.Role)),
		slog.String("status", string(m.Status)),
	)
}

// WorkspaceMembershipView pairs a Workspace with the user's Membership in it.
type WorkspaceMembershipView struct {
	Workspace  *Workspace  `json:"workspace"`
	Membership *Membership `json:"membership"`
}

// CreateWorkspaceInput represents the payload to create a new workspace for an owner user.
type CreateWorkspaceInput struct {
	UserID   string
	Name     string
	Metadata map[string]string
	Data     map[string]string
}

func cloneWorkspace(w *Workspace) *Workspace {
	if w == nil {
		return nil
	}
	cp := *w
	if w.Metadata != nil {
		cp.Metadata = maps.Clone(w.Metadata)
	}
	if w.Data != nil {
		cp.Data = maps.Clone(w.Data)
	}
	return &cp
}

func cloneMembership(m *Membership) *Membership {
	if m == nil {
		return nil
	}
	cp := *m
	return &cp
}

func cloneWorkspaceContext(wc *WorkspaceContext) *WorkspaceContext {
	if wc == nil {
		return nil
	}
	return &WorkspaceContext{
		Workspace:  cloneWorkspace(wc.Workspace),
		Membership: cloneMembership(wc.Membership),
	}
}

// validateMetadata verifies that metadata keys and values are BSON-safe, valid UTF-8, and bounded.
func validateMetadata(m map[string]string) error {
	if m == nil {
		return nil
	}
	if len(m) > maxMetadataKeys {
		return fmt.Errorf("%w: metadata exceeds maximum of %d keys", ErrInvalidMetadata, maxMetadataKeys)
	}
	for k, v := range m {
		if k == "" {
			return fmt.Errorf("%w: metadata key must not be empty", ErrInvalidMetadata)
		}
		if len(k) > maxMetadataKeyLen {
			return fmt.Errorf("%w: metadata key exceeds %d bytes", ErrInvalidMetadata, maxMetadataKeyLen)
		}
		if !utf8.ValidString(k) {
			return fmt.Errorf("%w: metadata key is not valid UTF-8", ErrInvalidMetadata)
		}
		if strings.HasPrefix(k, "$") {
			return fmt.Errorf("%w: metadata key %q must not start with '$'", ErrInvalidMetadata, k)
		}
		if strings.ContainsRune(k, '.') {
			return fmt.Errorf("%w: metadata key %q must not contain '.'", ErrInvalidMetadata, k)
		}
		if strings.ContainsRune(k, '\x00') {
			return fmt.Errorf("%w: metadata key %q must not contain null byte", ErrInvalidMetadata, k)
		}
		if len(v) > maxMetadataValueLen {
			return fmt.Errorf("%w: metadata value for %q exceeds %d bytes", ErrInvalidMetadata, k, maxMetadataValueLen)
		}
		if !utf8.ValidString(v) {
			return fmt.Errorf("%w: metadata value for %q is not valid UTF-8", ErrInvalidMetadata, k)
		}
	}
	return nil
}

// validateWorkspaceName trims and validates a workspace name against length, UTF-8, and control-character rules.
func validateWorkspaceName(name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", fmt.Errorf("%w: workspace name is required", ErrInvalidInput)
	}
	if len(trimmed) > maxWorkspaceNameLen {
		return "", fmt.Errorf("%w: workspace name exceeds %d bytes", ErrInvalidInput, maxWorkspaceNameLen)
	}
	if !utf8.ValidString(trimmed) {
		return "", fmt.Errorf("%w: workspace name is not valid UTF-8", ErrInvalidInput)
	}
	for _, ch := range trimmed {
		if ch == '\x00' || unicode.IsControl(ch) {
			return "", fmt.Errorf("%w: workspace name must not contain control characters", ErrInvalidInput)
		}
	}
	return trimmed, nil
}

// validateData verifies that arbitrary workspace data keys and values are BSON-safe and valid UTF-8.
func validateData(d map[string]string) error {
	if err := mq.ValidateStringMap(d); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidData, err)
	}
	return nil
}

// validateDataPatch verifies that partial workspace data patch keys are BSON-safe and
// non-nil values are valid UTF-8.
func validateDataPatch(patch map[string]*string) error {
	for k, v := range patch {
		if err := mq.ValidateMapKey(k); err != nil {
			return fmt.Errorf("%w: map key %q: %w", ErrInvalidData, k, err)
		}
		if !utf8.ValidString(k) {
			return fmt.Errorf("%w: map key %q is not valid UTF-8", ErrInvalidData, k)
		}
		if v != nil && !utf8.ValidString(*v) {
			return fmt.Errorf("%w: map value for key %q is not valid UTF-8", ErrInvalidData, k)
		}
	}
	return nil
}
