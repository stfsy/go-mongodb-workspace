package workspace

import (
	"context"
	"errors"
)

// Common repository and domain errors.
var (
	ErrWorkspaceNotFound      = errors.New("workspace not found")
	ErrMembershipNotFound     = errors.New("membership not found")
	ErrDuplicateKey           = errors.New("record already exists with this unique key")
	ErrConcurrentModification = errors.New("record was modified concurrently")
	ErrSoleOwnerLockout       = errors.New("cannot demote or suspend the sole active owner of a workspace")
	ErrSuspendedWorkspace     = errors.New("workspace is suspended")
	ErrSuspendedMembership    = errors.New("workspace membership is suspended")
	ErrInsufficientRole       = errors.New("insufficient workspace role")
	ErrActorNotAuthorized     = errors.New("actor is not authorized to perform this membership change")
	ErrInvalidRole            = errors.New("invalid workspace role")
	ErrInvalidInput           = errors.New("invalid input")
	ErrInvalidMetadata        = errors.New("invalid metadata")
	ErrInvalidData            = errors.New("invalid data")
)

// store declares internal persistence contracts for Workspaces and Memberships.
// It is unexported so external callers must go through Service.
type store interface {
	ensureIndexes(ctx context.Context) error

	// Workspace operations
	getWorkspaceByID(ctx context.Context, id string) (*Workspace, error)
	createWorkspace(ctx context.Context, ws *Workspace) error
	updateWorkspaceMetadata(ctx context.Context, workspaceID string, metadata map[string]string) error
	updateWorkspaceData(ctx context.Context, actorUserID, workspaceID string, data map[string]string) error
	patchWorkspaceData(ctx context.Context, actorUserID, workspaceID string, patch map[string]*string) error
	updateWorkspaceName(ctx context.Context, actorUserID, workspaceID, name string) error
	deleteWorkspace(ctx context.Context, actorUserID, workspaceID string) error

	// Membership operations
	getMembership(ctx context.Context, workspaceID, userID string) (*Membership, error)
	listUserMemberships(ctx context.Context, userID string) ([]*Membership, error)
	listWorkspaceMemberships(ctx context.Context, workspaceID string) ([]*Membership, error)
	createMembership(ctx context.Context, m *Membership) error
	createWorkspaceWithMembership(ctx context.Context, ws *Workspace, m *Membership) error
	addMembership(ctx context.Context, actorUserID, workspaceID, targetUserID string, role Role, membershipID string) (*Membership, error)
	updateMembershipRole(ctx context.Context, actorUserID, workspaceID, targetUserID string, role Role) error
	removeMembership(ctx context.Context, actorUserID, workspaceID, targetUserID string) error
}
