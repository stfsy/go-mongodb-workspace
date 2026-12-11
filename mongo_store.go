package workspace

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	mq "github.com/stfsy/go-mongodb-queries"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

const (
	defaultWorkspacesCollection  = "workspaces"
	defaultMembershipsCollection = "workspace_memberships"
	maxMembershipListLimit       = 500
	rollbackTimeout              = 5 * time.Second
)

// MongoConfig holds collection naming and transaction behavior customizations.
type MongoConfig struct {
	WorkspacesCollection  string
	MembershipsCollection string
	// DisableTransactions opts out of MongoDB multi-document transactions (e.g. for standalone
	// local MongoDB instances). Defaults to false (transactions enabled).
	DisableTransactions bool
}

// mongoStore implements the store interface backed by the official MongoDB Go driver v2.
type mongoStore struct {
	db                  *mongo.Database
	workspaces          *mongo.Collection
	memberships         *mongo.Collection
	disableTransactions bool
	policy              rolePolicy
}

// newMongoStore instantiates a mongoStore using the provided database, rolePolicy, and optional config.
func newMongoStore(db *mongo.Database, policy rolePolicy, cfg ...MongoConfig) (*mongoStore, error) {
	if db == nil {
		return nil, errors.New("mongo database must not be nil")
	}
	if len(policy.levels) == 0 {
		policy = defaultRolePolicy()
	}

	workspacesName := defaultWorkspacesCollection
	membershipsName := defaultMembershipsCollection
	var disableTx bool

	if len(cfg) > 0 {
		if cfg[0].WorkspacesCollection != "" {
			trimmed := strings.TrimSpace(cfg[0].WorkspacesCollection)
			if trimmed == "" || trimmed != cfg[0].WorkspacesCollection {
				return nil, errors.New("workspaces collection name must not be empty or have leading/trailing whitespace")
			}
			workspacesName = trimmed
		}
		if cfg[0].MembershipsCollection != "" {
			trimmed := strings.TrimSpace(cfg[0].MembershipsCollection)
			if trimmed == "" || trimmed != cfg[0].MembershipsCollection {
				return nil, errors.New("memberships collection name must not be empty or have leading/trailing whitespace")
			}
			membershipsName = trimmed
		}
		disableTx = cfg[0].DisableTransactions
	}

	return &mongoStore{
		db:                  db,
		workspaces:          db.Collection(workspacesName),
		memberships:         db.Collection(membershipsName),
		disableTransactions: disableTx,
		policy:              policy,
	}, nil
}

// ensureIndexes creates required unique and lookup indexes across memberships.
func (s *mongoStore) ensureIndexes(ctx context.Context) error {
	wsUserKey, err := mq.NewSort().Asc("workspace_id").Asc("user_id").Build()
	if err != nil {
		return fmt.Errorf("build memberships workspace_user index: %w", err)
	}
	userIDKey, err := mq.SortAsc("user_id").Build()
	if err != nil {
		return fmt.Errorf("build memberships user_id index: %w", err)
	}
	memIndexes := []mongo.IndexModel{
		{Keys: wsUserKey, Options: options.Index().SetUnique(true)},
		{Keys: userIDKey},
	}
	if _, err := s.memberships.Indexes().CreateMany(ctx, memIndexes); err != nil {
		return fmt.Errorf("create memberships indexes: %w", err)
	}

	return nil
}

func (s *mongoStore) getWorkspaceByID(ctx context.Context, id string) (*Workspace, error) {
	filter, err := mq.Eq("_id", id).Build()
	if err != nil {
		return nil, fmt.Errorf("build workspace id filter: %w", err)
	}

	var ws Workspace
	err = s.workspaces.FindOne(ctx, filter).Decode(&ws)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, ErrWorkspaceNotFound
		}
		return nil, fmt.Errorf("find workspace by id: %w", err)
	}
	return cloneWorkspace(&ws), nil
}

func (s *mongoStore) createWorkspace(ctx context.Context, ws *Workspace) error {
	if ws == nil {
		return fmt.Errorf("%w: workspace must not be nil", ErrInvalidInput)
	}
	if strings.TrimSpace(ws.ID) == "" || strings.TrimSpace(ws.Name) == "" {
		return fmt.Errorf("%w: workspace id and name are required", ErrInvalidInput)
	}
	if !ws.Status.IsValid() {
		return fmt.Errorf("%w: invalid workspace status %q", ErrInvalidInput, ws.Status)
	}
	if err := validateMetadata(ws.Metadata); err != nil {
		return fmt.Errorf("create workspace: %w", err)
	}
	if err := validateData(ws.Data); err != nil {
		return fmt.Errorf("create workspace: %w", err)
	}

	stored := cloneWorkspace(ws)
	if stored.Version <= 0 {
		stored.Version = 1
	}
	_, err := s.workspaces.InsertOne(ctx, stored)
	if err != nil {
		if mongo.IsDuplicateKeyError(err) {
			return ErrDuplicateKey
		}
		return fmt.Errorf("insert workspace: %w", err)
	}
	return nil
}

func (s *mongoStore) updateWorkspaceMetadata(ctx context.Context, workspaceID string, metadata map[string]string) error {
	if err := validateMetadata(metadata); err != nil {
		return fmt.Errorf("update workspace metadata: %w", err)
	}

	ws, err := s.getWorkspaceByID(ctx, workspaceID)
	if err != nil {
		return err
	}
	if ws.Status != StatusActive {
		return fmt.Errorf("workspace %q is suspended: %w", workspaceID, ErrSuspendedWorkspace)
	}

	filter, err := mq.And(
		mq.Eq("_id", workspaceID),
		mq.Eq("status", StatusActive),
	).Build()
	if err != nil {
		return fmt.Errorf("build workspace filter: %w", err)
	}

	update, err := mq.NewUpdate().
		Set("updated_at", time.Now().UTC()).
		SetOrUnsetStringMap("metadata", maps.Clone(metadata)).
		Build()
	if err != nil {
		return fmt.Errorf("build workspace metadata update: %w", err)
	}

	res, err := s.workspaces.UpdateOne(ctx, filter, update)
	if err != nil {
		return fmt.Errorf("update workspace metadata: %w", err)
	}
	if res.MatchedCount == 0 {
		return ErrSuspendedWorkspace
	}
	return nil
}

func (s *mongoStore) updateWorkspaceData(ctx context.Context, actorUserID, workspaceID string, data map[string]string) error {
	if err := validateData(data); err != nil {
		return fmt.Errorf("update workspace data: %w", err)
	}

	return s.runInTx(ctx, func(sc context.Context) error {
		return s.updateWorkspaceDataInCtx(sc, actorUserID, workspaceID, data)
	})
}

func (s *mongoStore) updateWorkspaceDataInCtx(ctx context.Context, actorUserID, workspaceID string, data map[string]string) error {
	ws, err := s.authorizeWorkspaceManage(ctx, actorUserID, workspaceID)
	if err != nil {
		return err
	}

	builder := mq.NewUpdate().SetOrUnsetStringMap("data", maps.Clone(data))
	return s.applyWorkspaceCASUpdate(ctx, ws, builder, "update workspace data")
}

func (s *mongoStore) patchWorkspaceData(ctx context.Context, actorUserID, workspaceID string, patch map[string]*string) error {
	if err := validateDataPatch(patch); err != nil {
		return fmt.Errorf("patch workspace data: %w", err)
	}

	return s.runInTx(ctx, func(sc context.Context) error {
		return s.patchWorkspaceDataInCtx(sc, actorUserID, workspaceID, patch)
	})
}

func (s *mongoStore) patchWorkspaceDataInCtx(ctx context.Context, actorUserID, workspaceID string, patch map[string]*string) error {
	ws, err := s.authorizeWorkspaceManage(ctx, actorUserID, workspaceID)
	if err != nil {
		return err
	}
	if len(patch) == 0 {
		return nil
	}

	builder := mq.NewUpdate()
	for _, k := range slices.Sorted(maps.Keys(patch)) {
		field := "data." + k
		if patch[k] == nil {
			builder.Unset(field)
		} else {
			builder.Set(field, *patch[k])
		}
	}

	return s.applyWorkspaceCASUpdate(ctx, ws, builder, "patch workspace data")
}

func (s *mongoStore) updateWorkspaceName(ctx context.Context, actorUserID, workspaceID, name string) error {
	trimmedName, err := validateWorkspaceName(name)
	if err != nil {
		return err
	}

	return s.runInTx(ctx, func(sc context.Context) error {
		return s.updateWorkspaceNameInCtx(sc, actorUserID, workspaceID, trimmedName)
	})
}

func (s *mongoStore) updateWorkspaceNameInCtx(ctx context.Context, actorUserID, workspaceID, name string) error {
	ws, err := s.authorizeWorkspaceManage(ctx, actorUserID, workspaceID)
	if err != nil {
		return err
	}

	builder := mq.NewUpdate().Set("name", name)
	return s.applyWorkspaceCASUpdate(ctx, ws, builder, "update workspace name")
}

func (s *mongoStore) authorizeWorkspaceManage(ctx context.Context, actorUserID, workspaceID string) (*Workspace, error) {
	// Verify membership and role before workspace lookup to prevent workspace-existence/status probing.
	actorMem, err := s.getMembership(ctx, workspaceID, actorUserID)
	if err != nil {
		return nil, fmt.Errorf("lookup actor membership: %w", err)
	}
	if actorMem.Status != StatusActive {
		return nil, fmt.Errorf("actor membership is suspended: %w", ErrSuspendedMembership)
	}
	if !s.policy.canManage(actorMem.Role) {
		return nil, fmt.Errorf("actor role %q is below minimum management role: %w", actorMem.Role, ErrInsufficientRole)
	}

	ws, err := s.getWorkspaceByID(ctx, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("lookup workspace: %w", err)
	}
	if ws.Status != StatusActive {
		return nil, fmt.Errorf("workspace %q is suspended: %w", workspaceID, ErrSuspendedWorkspace)
	}
	return ws, nil
}

func (s *mongoStore) applyWorkspaceCASUpdate(ctx context.Context, ws *Workspace, builder *mq.Update, op string) error {
	filter, err := mq.And(
		mq.Eq("_id", ws.ID),
		mq.Eq("status", StatusActive),
		mq.Eq("version", ws.Version),
	).Build()
	if err != nil {
		return fmt.Errorf("build %s cas filter: %w", op, err)
	}

	update, err := builder.
		Set("version", ws.Version+1).
		Set("updated_at", time.Now().UTC()).
		Build()
	if err != nil {
		return fmt.Errorf("build %s update: %w", op, err)
	}

	res, err := s.workspaces.UpdateOne(ctx, filter, update)
	if err != nil {
		return fmt.Errorf("%s: %w", op, err)
	}
	if res.MatchedCount == 0 {
		return ErrConcurrentModification
	}
	return nil
}

func (s *mongoStore) deleteWorkspace(ctx context.Context, actorUserID, workspaceID string) error {
	return s.runInTx(ctx, func(sc context.Context) error {
		return s.deleteWorkspaceInCtx(sc, actorUserID, workspaceID)
	})
}

func (s *mongoStore) deleteWorkspaceInCtx(ctx context.Context, actorUserID, workspaceID string) error {
	ws, err := s.getWorkspaceByID(ctx, workspaceID)
	if err != nil {
		return fmt.Errorf("lookup workspace: %w", err)
	}

	actorMem, err := s.getMembership(ctx, workspaceID, actorUserID)
	if err != nil {
		return fmt.Errorf("lookup actor membership: %w", err)
	}
	if actorMem.Status != StatusActive {
		return fmt.Errorf("actor membership is suspended: %w", ErrSuspendedMembership)
	}
	if actorMem.Role != RoleOwner {
		return fmt.Errorf("actor role %q cannot delete workspace: %w", actorMem.Role, ErrInsufficientRole)
	}

	wsFilter, err := mq.And(
		mq.Eq("_id", ws.ID),
		mq.Eq("version", ws.Version),
	).Build()
	if err != nil {
		return fmt.Errorf("build workspace delete cas filter: %w", err)
	}

	res, err := s.workspaces.DeleteOne(ctx, wsFilter)
	if err != nil {
		return fmt.Errorf("delete workspace: %w", err)
	}
	if res.DeletedCount == 0 {
		return ErrConcurrentModification
	}

	memFilter, err := mq.Eq("workspace_id", workspaceID).Build()
	if err != nil {
		return fmt.Errorf("build workspace memberships delete filter: %w", err)
	}
	if _, err := s.memberships.DeleteMany(ctx, memFilter); err != nil {
		return fmt.Errorf("delete workspace memberships: %w", err)
	}
	return nil
}

func (s *mongoStore) getMembership(ctx context.Context, workspaceID, userID string) (*Membership, error) {
	filter, err := mq.And(
		mq.Eq("workspace_id", workspaceID),
		mq.Eq("user_id", userID),
	).Build()
	if err != nil {
		return nil, fmt.Errorf("build membership filter: %w", err)
	}

	var m Membership
	err = s.memberships.FindOne(ctx, filter).Decode(&m)
	if err != nil {
		if errors.Is(err, mongo.ErrNoDocuments) {
			return nil, ErrMembershipNotFound
		}
		return nil, fmt.Errorf("find membership: %w", err)
	}
	return cloneMembership(&m), nil
}

func (s *mongoStore) listUserMemberships(ctx context.Context, userID string) ([]*Membership, error) {
	filter, err := mq.Eq("user_id", userID).Build()
	if err != nil {
		return nil, fmt.Errorf("build list user memberships filter: %w", err)
	}
	return s.findMemberships(ctx, filter)
}

func (s *mongoStore) listWorkspaceMemberships(ctx context.Context, workspaceID string) ([]*Membership, error) {
	filter, err := mq.Eq("workspace_id", workspaceID).Build()
	if err != nil {
		return nil, fmt.Errorf("build list workspace memberships filter: %w", err)
	}
	return s.findMemberships(ctx, filter)
}

func (s *mongoStore) findMemberships(ctx context.Context, filter any) ([]*Membership, error) {
	sortKey, err := mq.SortAsc("_id").Build()
	if err != nil {
		return nil, fmt.Errorf("build membership sort: %w", err)
	}
	opts := options.Find().SetSort(sortKey).SetLimit(maxMembershipListLimit)
	cursor, err := s.memberships.Find(ctx, filter, opts)
	if err != nil {
		return nil, fmt.Errorf("find memberships: %w", err)
	}
	defer func() {
		_ = cursor.Close(ctx)
	}()

	var raw []*Membership
	if err := cursor.All(ctx, &raw); err != nil {
		return nil, fmt.Errorf("decode memberships: %w", err)
	}

	out := make([]*Membership, 0, len(raw))
	for _, m := range raw {
		out = append(out, cloneMembership(m))
	}
	return out, nil
}

func (s *mongoStore) createMembership(ctx context.Context, m *Membership) error {
	if m == nil {
		return fmt.Errorf("%w: membership must not be nil", ErrInvalidInput)
	}
	if strings.TrimSpace(m.ID) == "" || strings.TrimSpace(m.WorkspaceID) == "" || strings.TrimSpace(m.UserID) == "" {
		return fmt.Errorf("%w: membership id, workspace_id, and user_id are required", ErrInvalidInput)
	}
	if !s.policy.isValid(m.Role) {
		return fmt.Errorf("%w: %q", ErrInvalidRole, m.Role)
	}
	if !m.Status.IsValid() {
		return fmt.Errorf("%w: invalid membership status %q", ErrInvalidInput, m.Status)
	}

	stored := cloneMembership(m)
	if stored.Version <= 0 {
		stored.Version = 1
	}
	_, err := s.memberships.InsertOne(ctx, stored)
	if err != nil {
		if mongo.IsDuplicateKeyError(err) {
			return ErrDuplicateKey
		}
		return fmt.Errorf("insert membership: %w", err)
	}
	return nil
}

func (s *mongoStore) createWorkspaceWithMembership(ctx context.Context, ws *Workspace, m *Membership) error {
	if s.disableTransactions {
		return s.createWorkspaceSequentialWithRollback(ctx, ws, m)
	}

	return s.runInTx(ctx, func(sc context.Context) error {
		if err := s.createWorkspace(sc, ws); err != nil {
			return err
		}
		if err := s.createMembership(sc, m); err != nil {
			return err
		}
		return nil
	})
}

func (s *mongoStore) createWorkspaceSequentialWithRollback(ctx context.Context, ws *Workspace, m *Membership) error {
	if err := s.createWorkspace(ctx, ws); err != nil {
		return fmt.Errorf("create workspace: %w", err)
	}
	if err := s.createMembership(ctx, m); err != nil {
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
		defer cancel()
		if wsFilter, fErr := mq.Eq("_id", ws.ID).Build(); fErr == nil {
			_, _ = s.workspaces.DeleteOne(rbCtx, wsFilter)
		}
		return fmt.Errorf("create membership: %w", err)
	}
	return nil
}

func (s *mongoStore) updateMembershipRole(ctx context.Context, actorUserID, workspaceID, targetUserID string, role Role) error {
	if !s.policy.isValid(role) {
		return fmt.Errorf("%w: %q", ErrInvalidRole, role)
	}

	return s.runInTx(ctx, func(sc context.Context) error {
		return s.updateMembershipRoleInCtx(sc, actorUserID, workspaceID, targetUserID, role)
	})
}

func (s *mongoStore) updateMembershipRoleInCtx(ctx context.Context, actorUserID, workspaceID, targetUserID string, role Role) error {
	ws, err := s.getWorkspaceByID(ctx, workspaceID)
	if err != nil {
		return fmt.Errorf("lookup workspace: %w", err)
	}
	if ws.Status != StatusActive {
		return fmt.Errorf("workspace %q is suspended: %w", workspaceID, ErrSuspendedWorkspace)
	}

	actorMem, err := s.getMembership(ctx, workspaceID, actorUserID)
	if err != nil {
		return fmt.Errorf("lookup actor membership: %w", err)
	}
	if actorMem.Status != StatusActive {
		return fmt.Errorf("actor membership is suspended: %w", ErrSuspendedMembership)
	}
	if !s.policy.canManage(actorMem.Role) {
		return fmt.Errorf("actor role %q is below minimum management role: %w", actorMem.Role, ErrInsufficientRole)
	}

	current, err := s.getMembership(ctx, workspaceID, targetUserID)
	if err != nil {
		return fmt.Errorf("lookup target membership: %w", err)
	}
	if current.Status != StatusActive {
		return fmt.Errorf("target membership is suspended: %w", ErrSuspendedMembership)
	}

	if !s.policy.canAssignOrModify(actorMem.Role, role) || !s.policy.canAssignOrModify(actorMem.Role, current.Role) {
		return fmt.Errorf("actor role %q cannot modify %q to %q: %w", actorMem.Role, current.Role, role, ErrActorNotAuthorized)
	}

	if current.Role == RoleOwner && role != RoleOwner {
		ownerCountFilter, err := mq.And(
			mq.Eq("workspace_id", workspaceID),
			mq.Eq("role", RoleOwner),
			mq.Eq("status", StatusActive),
			mq.Ne("user_id", targetUserID),
		).Build()
		if err != nil {
			return fmt.Errorf("build owner count filter: %w", err)
		}
		count, err := s.memberships.CountDocuments(ctx, ownerCountFilter)
		if err != nil {
			return fmt.Errorf("count remaining active owners: %w", err)
		}
		if count == 0 {
			return ErrSoleOwnerLockout
		}
	}

	// Bump Workspace.Version before mutating Membership to serialize concurrent mutations
	// and prevent write-skew races across disjoint membership documents.
	if err := s.bumpWorkspaceVersion(ctx, ws); err != nil {
		return err
	}

	casFilter, err := mq.And(
		mq.Eq("_id", current.ID),
		mq.Eq("status", StatusActive),
		mq.Eq("version", current.Version),
	).Build()
	if err != nil {
		return fmt.Errorf("build membership cas filter: %w", err)
	}

	update, err := mq.NewUpdate().
		Set("role", role).
		Set("version", current.Version+1).
		Set("updated_at", time.Now().UTC()).
		Build()
	if err != nil {
		return fmt.Errorf("build membership role update: %w", err)
	}

	res, err := s.memberships.UpdateOne(ctx, casFilter, update)
	if err != nil {
		return fmt.Errorf("update membership role: %w", err)
	}
	if res.MatchedCount == 0 {
		return ErrConcurrentModification
	}
	return nil
}

func (s *mongoStore) addMembership(ctx context.Context, actorUserID, workspaceID, targetUserID string, role Role, membershipID string) (*Membership, error) {
	if !s.policy.isValid(role) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidRole, role)
	}

	var created *Membership
	err := s.runInTx(ctx, func(sc context.Context) error {
		m, err := s.addMembershipInCtx(sc, actorUserID, workspaceID, targetUserID, role, membershipID)
		if err != nil {
			return err
		}
		created = m
		return nil
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

func (s *mongoStore) addMembershipInCtx(ctx context.Context, actorUserID, workspaceID, targetUserID string, role Role, membershipID string) (*Membership, error) {
	ws, err := s.getWorkspaceByID(ctx, workspaceID)
	if err != nil {
		return nil, fmt.Errorf("lookup workspace: %w", err)
	}
	if ws.Status != StatusActive {
		return nil, fmt.Errorf("workspace %q is suspended: %w", workspaceID, ErrSuspendedWorkspace)
	}

	actorMem, err := s.getMembership(ctx, workspaceID, actorUserID)
	if err != nil {
		return nil, fmt.Errorf("lookup actor membership: %w", err)
	}
	if actorMem.Status != StatusActive {
		return nil, fmt.Errorf("actor membership is suspended: %w", ErrSuspendedMembership)
	}
	if !s.policy.canManage(actorMem.Role) {
		return nil, fmt.Errorf("actor role %q is below minimum management role: %w", actorMem.Role, ErrInsufficientRole)
	}
	if !s.policy.canAssignOrModify(actorMem.Role, role) {
		return nil, fmt.Errorf("actor role %q cannot assign role %q: %w", actorMem.Role, role, ErrActorNotAuthorized)
	}

	if err := s.bumpWorkspaceVersion(ctx, ws); err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	mem := &Membership{
		ID:          membershipID,
		WorkspaceID: workspaceID,
		UserID:      targetUserID,
		Role:        role,
		Status:      StatusActive,
		Version:     1,
		JoinedAt:    now,
		UpdatedAt:   now,
	}
	if err := s.createMembership(ctx, mem); err != nil {
		return nil, err
	}
	return cloneMembership(mem), nil
}

func (s *mongoStore) removeMembership(ctx context.Context, actorUserID, workspaceID, targetUserID string) error {
	return s.runInTx(ctx, func(sc context.Context) error {
		return s.removeMembershipInCtx(sc, actorUserID, workspaceID, targetUserID)
	})
}

func (s *mongoStore) removeMembershipInCtx(ctx context.Context, actorUserID, workspaceID, targetUserID string) error {
	ws, err := s.getWorkspaceByID(ctx, workspaceID)
	if err != nil {
		return fmt.Errorf("lookup workspace: %w", err)
	}
	if ws.Status != StatusActive {
		return fmt.Errorf("workspace %q is suspended: %w", workspaceID, ErrSuspendedWorkspace)
	}

	actorMem, err := s.getMembership(ctx, workspaceID, actorUserID)
	if err != nil {
		return fmt.Errorf("lookup actor membership: %w", err)
	}
	if actorMem.Status != StatusActive {
		return fmt.Errorf("actor membership is suspended: %w", ErrSuspendedMembership)
	}

	targetMem, err := s.getMembership(ctx, workspaceID, targetUserID)
	if err != nil {
		return fmt.Errorf("lookup target membership: %w", err)
	}

	if actorUserID != targetUserID {
		if !s.policy.canManage(actorMem.Role) {
			return fmt.Errorf("actor role %q is below minimum management role: %w", actorMem.Role, ErrInsufficientRole)
		}
		if !s.policy.canAssignOrModify(actorMem.Role, targetMem.Role) {
			return fmt.Errorf("actor role %q cannot remove role %q: %w", actorMem.Role, targetMem.Role, ErrActorNotAuthorized)
		}
	}

	if targetMem.Role == RoleOwner && targetMem.Status == StatusActive {
		ownerCountFilter, err := mq.And(
			mq.Eq("workspace_id", workspaceID),
			mq.Eq("role", RoleOwner),
			mq.Eq("status", StatusActive),
			mq.Ne("user_id", targetUserID),
		).Build()
		if err != nil {
			return fmt.Errorf("build owner count filter: %w", err)
		}
		count, err := s.memberships.CountDocuments(ctx, ownerCountFilter)
		if err != nil {
			return fmt.Errorf("count remaining active owners: %w", err)
		}
		if count == 0 {
			return ErrSoleOwnerLockout
		}
	}

	if err := s.bumpWorkspaceVersion(ctx, ws); err != nil {
		return err
	}

	casFilter, err := mq.And(
		mq.Eq("_id", targetMem.ID),
		mq.Eq("version", targetMem.Version),
	).Build()
	if err != nil {
		return fmt.Errorf("build membership delete cas filter: %w", err)
	}

	res, err := s.memberships.DeleteOne(ctx, casFilter)
	if err != nil {
		return fmt.Errorf("delete membership: %w", err)
	}
	if res.DeletedCount == 0 {
		return ErrConcurrentModification
	}
	return nil
}

func (s *mongoStore) bumpWorkspaceVersion(ctx context.Context, ws *Workspace) error {
	filter, err := mq.And(
		mq.Eq("_id", ws.ID),
		mq.Eq("status", StatusActive),
		mq.Eq("version", ws.Version),
	).Build()
	if err != nil {
		return fmt.Errorf("build workspace version cas filter: %w", err)
	}

	update, err := mq.NewUpdate().
		Set("version", ws.Version+1).
		Set("updated_at", time.Now().UTC()).
		Build()
	if err != nil {
		return fmt.Errorf("build workspace version cas update: %w", err)
	}

	res, err := s.workspaces.UpdateOne(ctx, filter, update)
	if err != nil {
		return fmt.Errorf("bump workspace version: %w", err)
	}
	if res.MatchedCount == 0 {
		return ErrConcurrentModification
	}
	return nil
}

func (s *mongoStore) runInTx(ctx context.Context, fn func(ctx context.Context) error) error {
	if s.disableTransactions {
		return fn(ctx)
	}

	session, err := s.db.Client().StartSession()
	if err != nil {
		return fmt.Errorf("start mongodb session: %w", err)
	}
	defer session.EndSession(ctx)

	_, txErr := session.WithTransaction(ctx, func(sc context.Context) (any, error) {
		return nil, fn(sc)
	})
	return txErr
}
