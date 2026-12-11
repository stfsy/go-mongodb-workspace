package workspace

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strings"
	"time"

	eventid "github.com/oneweave/event-id"
	"go.mongodb.org/mongo-driver/v2/mongo"
)

// IDGenerator produces unique prefixed identifiers for workspaces and memberships.
type IDGenerator interface {
	NewWorkspaceID() (string, error)
	NewMembershipID() (string, error)
}

type defaultIDGenerator struct{}

func (defaultIDGenerator) NewWorkspaceID() (string, error) {
	return eventid.New("ws")
}

func (defaultIDGenerator) NewMembershipID() (string, error) {
	return eventid.New("wsm")
}

// Option configures a Service instance.
type Option func(*Service)

// WithIDGenerator overrides the default UUIDv7 event-id generator.
func WithIDGenerator(gen IDGenerator) Option {
	return func(s *Service) {
		if gen != nil {
			s.ids = gen
		}
	}
}

// WithLogger sets a custom slog.Logger on the Service.
func WithLogger(logger *slog.Logger) Option {
	return func(s *Service) {
		if logger != nil {
			s.logger = logger
		}
	}
}

// WithAdditionalRoles registers custom flat roles on top of the built-in roles
// (RoleOwner: 300, RoleAdmin: 200, RoleMember: 100).
// Custom roles may share numeric levels with each other (making them interchangeable
// for authorization checks), but must have levels in [1, 299] excluding 100 and 200.
func WithAdditionalRoles(roles map[Role]int) Option {
	cloned := maps.Clone(roles)
	return func(s *Service) {
		s.additionalRoles = cloned
	}
}

// Service manages multi-tenant workspaces and memberships.
type Service struct {
	store           store
	ids             IDGenerator
	logger          *slog.Logger
	additionalRoles map[Role]int
	policy          rolePolicy
}

// NewService constructs a new Workspace Service backed by MongoDB.
func NewService(db *mongo.Database, cfg MongoConfig, opts ...Option) (*Service, error) {
	svc := newBaseService(opts...)
	policy, err := newRolePolicy(svc.additionalRoles)
	if err != nil {
		return nil, err
	}
	svc.policy = policy

	ms, err := newMongoStore(db, policy, cfg)
	if err != nil {
		return nil, err
	}
	svc.store = ms
	return svc, nil
}

func newServiceWithStore(st store, opts ...Option) (*Service, error) {
	if st == nil {
		return nil, errors.New("workspace store must not be nil")
	}

	svc := newBaseService(opts...)
	policy, err := newRolePolicy(svc.additionalRoles)
	if err != nil {
		return nil, err
	}
	svc.policy = policy
	svc.store = st
	if policySetter, ok := st.(interface{ setRolePolicy(rolePolicy) }); ok {
		policySetter.setRolePolicy(policy)
	}
	return svc, nil
}

func newBaseService(opts ...Option) *Service {
	svc := &Service{
		ids:    defaultIDGenerator{},
		logger: slog.Default(),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(svc)
		}
	}
	return svc
}

// IsValidRole reports whether r is a valid built-in or configured custom role.
func (s *Service) IsValidRole(r Role) bool {
	return s.policy.isValid(r)
}

// RoleSatisfies reports whether role satisfies or exceeds required under the Service's role policy.
func (s *Service) RoleSatisfies(role, required Role) bool {
	return s.policy.satisfies(role, required)
}

// EnsureIndexes creates required unique and lookup indexes in MongoDB.
func (s *Service) EnsureIndexes(ctx context.Context) error {
	return s.store.ensureIndexes(ctx)
}

// CreateWorkspaceForUser creates a new workspace and assigns the user as its owner.
func (s *Service) CreateWorkspaceForUser(ctx context.Context, input CreateWorkspaceInput) (*Workspace, *Membership, error) {
	userID := strings.TrimSpace(input.UserID)
	if userID == "" {
		return nil, nil, fmt.Errorf("%w: user_id is required", ErrInvalidInput)
	}
	name, err := validateWorkspaceName(input.Name)
	if err != nil {
		return nil, nil, err
	}
	if err := validateMetadata(input.Metadata); err != nil {
		return nil, nil, fmt.Errorf("create workspace metadata: %w", err)
	}
	if err := validateData(input.Data); err != nil {
		return nil, nil, fmt.Errorf("create workspace data: %w", err)
	}

	wsID, err := s.ids.NewWorkspaceID()
	if err != nil {
		return nil, nil, fmt.Errorf("generate workspace id: %w", err)
	}
	memID, err := s.ids.NewMembershipID()
	if err != nil {
		return nil, nil, fmt.Errorf("generate membership id: %w", err)
	}

	now := time.Now().UTC()
	ws := &Workspace{
		ID:        wsID,
		Name:      name,
		Status:    StatusActive,
		Version:   1,
		Metadata:  maps.Clone(input.Metadata),
		Data:      maps.Clone(input.Data),
		CreatedAt: now,
		UpdatedAt: now,
	}

	mem := &Membership{
		ID:          memID,
		WorkspaceID: wsID,
		UserID:      userID,
		Role:        RoleOwner,
		Status:      StatusActive,
		Version:     1,
		JoinedAt:    now,
		UpdatedAt:   now,
	}

	if err := s.store.createWorkspaceWithMembership(ctx, ws, mem); err != nil {
		return nil, nil, fmt.Errorf("create workspace with membership for %q: %w", wsID, err)
	}

	return cloneWorkspace(ws), cloneMembership(mem), nil
}

// ValidateMembership verifies that userID holds an active membership in workspaceID
// satisfying minRole while workspaceID is active, and returns a cloned *Membership.
func (s *Service) ValidateMembership(ctx context.Context, workspaceID, userID string, minRole Role) (*Membership, error) {
	workspaceID = strings.TrimSpace(workspaceID)
	userID = strings.TrimSpace(userID)

	if minRole != "" && !s.policy.isValid(minRole) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidRole, minRole)
	}
	if workspaceID == "" || userID == "" {
		return nil, fmt.Errorf("%w: workspace_id and user_id are required", ErrInvalidInput)
	}

	mem, err := s.store.getMembership(ctx, workspaceID, userID)
	if err != nil {
		return nil, fmt.Errorf("lookup membership: %w", err)
	}
	if mem.Status != StatusActive {
		return nil, fmt.Errorf("membership is suspended: %w", ErrSuspendedMembership)
	}
	if !s.policy.satisfies(mem.Role, minRole) {
		return nil, fmt.Errorf("membership role %q does not satisfy %q: %w", mem.Role, minRole, ErrInsufficientRole)
	}

	ws, err := s.store.getWorkspaceByID(ctx, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("lookup workspace: %w", err)
	}
	if ws.Status != StatusActive {
		return nil, fmt.Errorf("workspace %q is suspended: %w", workspaceID, ErrSuspendedWorkspace)
	}

	return cloneMembership(mem), nil
}

// IsValidMembership reports whether userID holds an active membership in workspaceID
// satisfying minRole while workspaceID is active. Unexpected store errors are returned.
func (s *Service) IsValidMembership(ctx context.Context, workspaceID, userID string, minRole Role) (bool, error) {
	_, err := s.ValidateMembership(ctx, workspaceID, userID, minRole)
	if err != nil {
		if errors.Is(err, ErrMembershipNotFound) ||
			errors.Is(err, ErrSuspendedMembership) ||
			errors.Is(err, ErrInsufficientRole) ||
			errors.Is(err, ErrWorkspaceNotFound) ||
			errors.Is(err, ErrSuspendedWorkspace) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// ListUserWorkspaces returns all active workspaces and memberships belonging to userID.
func (s *Service) ListUserWorkspaces(ctx context.Context, userID string) ([]*WorkspaceMembershipView, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, fmt.Errorf("%w: user_id is required", ErrInvalidInput)
	}

	memberships, err := s.store.listUserMemberships(ctx, userID)
	if err != nil {
		return nil, fmt.Errorf("list user memberships: %w", err)
	}

	views := make([]*WorkspaceMembershipView, 0, len(memberships))
	for _, m := range memberships {
		if m.Status != StatusActive {
			continue
		}
		ws, err := s.store.getWorkspaceByID(ctx, m.WorkspaceID)
		if err != nil {
			if errors.Is(err, ErrWorkspaceNotFound) {
				continue
			}
			return nil, fmt.Errorf("lookup workspace %q: %w", m.WorkspaceID, err)
		}
		if ws.Status != StatusActive {
			continue
		}
		views = append(views, &WorkspaceMembershipView{
			Workspace:  cloneWorkspace(ws),
			Membership: cloneMembership(m),
		})
	}
	return views, nil
}

// ListWorkspaceMemberships returns all memberships in workspaceID after verifying
// that actorUserID is an active member of that active workspace.
func (s *Service) ListWorkspaceMemberships(ctx context.Context, actorUserID, workspaceID string) ([]*Membership, error) {
	actorUserID = strings.TrimSpace(actorUserID)
	workspaceID = strings.TrimSpace(workspaceID)
	if actorUserID == "" || workspaceID == "" {
		return nil, fmt.Errorf("%w: actor_user_id and workspace_id are required", ErrInvalidInput)
	}

	ok, err := s.IsValidMembership(ctx, workspaceID, actorUserID, "")
	if err != nil {
		return nil, fmt.Errorf("validate actor membership: %w", err)
	}
	if !ok {
		return nil, fmt.Errorf("actor %q is not an active member of workspace %q: %w", actorUserID, workspaceID, ErrActorNotAuthorized)
	}

	memberships, err := s.store.listWorkspaceMemberships(ctx, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("list workspace memberships: %w", err)
	}

	out := make([]*Membership, 0, len(memberships))
	for _, m := range memberships {
		out = append(out, cloneMembership(m))
	}
	return out, nil
}

// AddMembership adds targetUserID to workspaceID with the requested role after verifying
// actorUserID's authorization and workspace status atomically in the store.
func (s *Service) AddMembership(ctx context.Context, actorUserID, workspaceID, targetUserID string, role Role) (*Membership, error) {
	actorUserID = strings.TrimSpace(actorUserID)
	workspaceID = strings.TrimSpace(workspaceID)
	targetUserID = strings.TrimSpace(targetUserID)

	if !s.policy.isValid(role) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidRole, role)
	}
	if actorUserID == "" || workspaceID == "" || targetUserID == "" {
		return nil, fmt.Errorf("%w: actor_user_id, workspace_id, and target_user_id are required", ErrInvalidInput)
	}

	memID, err := s.ids.NewMembershipID()
	if err != nil {
		return nil, fmt.Errorf("generate membership id: %w", err)
	}

	mem, err := s.store.addMembership(ctx, actorUserID, workspaceID, targetUserID, role, memID)
	if err != nil {
		return nil, fmt.Errorf("add membership: %w", err)
	}
	return cloneMembership(mem), nil
}

// UpdateMembershipRole updates targetUserID's role in workspaceID after verifying
// actorUserID's authorization, target active status, and sole-owner lockout atomically in the store.
func (s *Service) UpdateMembershipRole(ctx context.Context, actorUserID, workspaceID, targetUserID string, newRole Role) error {
	actorUserID = strings.TrimSpace(actorUserID)
	workspaceID = strings.TrimSpace(workspaceID)
	targetUserID = strings.TrimSpace(targetUserID)

	if !s.policy.isValid(newRole) {
		return fmt.Errorf("%w: %q", ErrInvalidRole, newRole)
	}
	if actorUserID == "" || workspaceID == "" || targetUserID == "" {
		return fmt.Errorf("%w: actor_user_id, workspace_id, and target_user_id are required", ErrInvalidInput)
	}

	if err := s.store.updateMembershipRole(ctx, actorUserID, workspaceID, targetUserID, newRole); err != nil {
		return fmt.Errorf("update membership role: %w", err)
	}
	return nil
}

// RemoveMembership removes targetUserID from workspaceID after verifying actor authorization
// and sole-owner lockout atomically in the store.
func (s *Service) RemoveMembership(ctx context.Context, actorUserID, workspaceID, targetUserID string) error {
	actorUserID = strings.TrimSpace(actorUserID)
	workspaceID = strings.TrimSpace(workspaceID)
	targetUserID = strings.TrimSpace(targetUserID)

	if actorUserID == "" || workspaceID == "" || targetUserID == "" {
		return fmt.Errorf("%w: actor_user_id, workspace_id, and target_user_id are required", ErrInvalidInput)
	}

	if err := s.store.removeMembership(ctx, actorUserID, workspaceID, targetUserID); err != nil {
		return fmt.Errorf("remove membership: %w", err)
	}
	return nil
}

// GetWorkspaceByID retrieves a workspace by ID.
func (s *Service) GetWorkspaceByID(ctx context.Context, id string) (*Workspace, error) {
	id = strings.TrimSpace(id)
	if id == "" {
		return nil, fmt.Errorf("%w: workspace_id is required", ErrInvalidInput)
	}
	ws, err := s.store.getWorkspaceByID(ctx, id)
	if err != nil {
		return nil, err
	}
	return cloneWorkspace(ws), nil
}

// UpdateWorkspaceMetadata updates application-specific metadata on an active workspace.
func (s *Service) UpdateWorkspaceMetadata(ctx context.Context, workspaceID string, metadata map[string]string) error {
	workspaceID = strings.TrimSpace(workspaceID)
	if workspaceID == "" {
		return fmt.Errorf("%w: workspace_id is required", ErrInvalidInput)
	}
	if err := validateMetadata(metadata); err != nil {
		return fmt.Errorf("update workspace metadata: %w", err)
	}
	return s.store.updateWorkspaceMetadata(ctx, workspaceID, metadata)
}

// UpdateWorkspaceData updates arbitrary non-metadata key-value data on an active
// workspace after verifying that actorUserID holds an active management role
// (RoleAdmin or RoleOwner).
func (s *Service) UpdateWorkspaceData(ctx context.Context, actorUserID, workspaceID string, data map[string]string) error {
	actorUserID = strings.TrimSpace(actorUserID)
	workspaceID = strings.TrimSpace(workspaceID)
	if actorUserID == "" || workspaceID == "" {
		return fmt.Errorf("%w: actor_user_id and workspace_id are required", ErrInvalidInput)
	}
	if err := validateData(data); err != nil {
		return fmt.Errorf("update workspace data: %w", err)
	}
	if err := s.store.updateWorkspaceData(ctx, actorUserID, workspaceID, data); err != nil {
		return fmt.Errorf("update workspace data: %w", err)
	}
	return nil
}

// PatchWorkspaceData partially updates arbitrary non-metadata key-value data on an
// active workspace after verifying that actorUserID holds an active management role
// (RoleAdmin or RoleOwner). Non-nil values set data.<key>; nil values unset data.<key>.
// An empty patch still enforces authorization and workspace status, then returns without mutating.
func (s *Service) PatchWorkspaceData(ctx context.Context, actorUserID, workspaceID string, patch map[string]*string) error {
	actorUserID = strings.TrimSpace(actorUserID)
	workspaceID = strings.TrimSpace(workspaceID)
	if actorUserID == "" || workspaceID == "" {
		return fmt.Errorf("%w: actor_user_id and workspace_id are required", ErrInvalidInput)
	}
	if err := validateDataPatch(patch); err != nil {
		return fmt.Errorf("patch workspace data: %w", err)
	}
	if err := s.store.patchWorkspaceData(ctx, actorUserID, workspaceID, patch); err != nil {
		return fmt.Errorf("patch workspace data: %w", err)
	}
	return nil
}

// UpdateWorkspaceName updates the name of an active workspace after verifying that
// actorUserID holds an active management role (RoleAdmin or RoleOwner).
func (s *Service) UpdateWorkspaceName(ctx context.Context, actorUserID, workspaceID, name string) error {
	actorUserID = strings.TrimSpace(actorUserID)
	workspaceID = strings.TrimSpace(workspaceID)
	if actorUserID == "" || workspaceID == "" {
		return fmt.Errorf("%w: actor_user_id and workspace_id are required", ErrInvalidInput)
	}
	trimmedName, err := validateWorkspaceName(name)
	if err != nil {
		return err
	}
	if err := s.store.updateWorkspaceName(ctx, actorUserID, workspaceID, trimmedName); err != nil {
		return fmt.Errorf("update workspace name: %w", err)
	}
	return nil
}

// DeleteWorkspace permanently deletes workspaceID and all of its memberships
// for GDPR/data-privacy erasure after verifying that actorUserID holds an
// active RoleOwner membership. Suspended workspaces may also be deleted by an
// active owner.
func (s *Service) DeleteWorkspace(ctx context.Context, actorUserID, workspaceID string) error {
	actorUserID = strings.TrimSpace(actorUserID)
	workspaceID = strings.TrimSpace(workspaceID)

	if actorUserID == "" || workspaceID == "" {
		return fmt.Errorf("%w: actor_user_id and workspace_id are required", ErrInvalidInput)
	}

	if err := s.store.deleteWorkspace(ctx, actorUserID, workspaceID); err != nil {
		return fmt.Errorf("delete workspace: %w", err)
	}
	return nil
}
