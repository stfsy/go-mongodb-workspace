package workspace

import (
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxMetadataKeys     = 64
	maxMetadataKeyLen   = 128
	maxMetadataValueLen = 4096
)

// Role defines the authorization tier of a user within a workspace.
type Role string

const (
	RoleOwner  Role = "owner"
	RoleAdmin  Role = "admin"
	RoleMember Role = "member"
)

// Level returns the numeric priority for role comparison: Owner (3) > Admin (2) > Member (1).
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

// IsValid reports whether r is one of the defined workspace roles.
func (r Role) IsValid() bool {
	return r.Level() > 0
}

// Satisfies checks whether this role satisfies or exceeds the required role tier.
func (r Role) Satisfies(required Role) bool {
	if required == "" {
		return r.IsValid()
	}
	if !required.IsValid() {
		return false
	}
	return r.Level() >= required.Level()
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
}

func cloneWorkspace(w *Workspace) *Workspace {
	if w == nil {
		return nil
	}
	cp := *w
	if w.Metadata != nil {
		cp.Metadata = maps.Clone(w.Metadata)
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
