package workspace

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	mq "github.com/stfsy/go-mongodb-queries"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

func getTestMongoDatabase(t *testing.T) (*mongo.Database, func()) {
	t.Helper()

	uri := strings.TrimSpace(os.Getenv("MONGODB_URI"))
	if uri == "" {
		t.Skip("skipping MongoDB tests: MONGODB_URI is not configured")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	client, err := mongo.Connect(options.Client().ApplyURI(uri))
	require.NoError(t, err, "connect to test MongoDB")

	err = client.Ping(ctx, nil)
	require.NoError(t, err, "ping test MongoDB")

	dbName := fmt.Sprintf("test_workspace_%d", time.Now().UnixNano())
	db := client.Database(dbName)

	cleanup := func() {
		dropCtx, dropCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer dropCancel()
		assert.NoError(t, db.Drop(dropCtx), "drop test database")
		assert.NoError(t, client.Disconnect(dropCtx), "disconnect from test MongoDB")
	}

	return db, cleanup
}

func TestNewMongoStore_Validation(t *testing.T) {
	st, err := newMongoStore(nil, defaultRolePolicy())
	assert.ErrorContains(t, err, "database must not be nil")
	assert.Nil(t, st)

	client, err := mongo.Connect(options.Client().ApplyURI("mongodb://127.0.0.1:27017"))
	require.NoError(t, err)
	defer func() {
		_ = client.Disconnect(context.Background())
	}()

	_, err = newMongoStore(client.Database("test_db"), defaultRolePolicy(), MongoConfig{WorkspacesCollection: " workspaces "})
	assert.Error(t, err)

	_, err = newMongoStore(client.Database("test_db"), defaultRolePolicy(), MongoConfig{MembershipsCollection: " memberships "})
	assert.Error(t, err)

	customStore, err := newMongoStore(client.Database("test_db"), rolePolicy{}, MongoConfig{
		WorkspacesCollection:  "custom_ws",
		MembershipsCollection: "custom_mem",
	})
	require.NoError(t, err)
	assert.Equal(t, "custom_ws", customStore.workspaces.Name())
	assert.Equal(t, "custom_mem", customStore.memberships.Name())
}

func TestMongoStore_LifecycleAndIndexes(t *testing.T) {
	db, cleanup := getTestMongoDatabase(t)
	defer cleanup()

	ctx := context.Background()
	st, err := newMongoStore(db, defaultRolePolicy(), MongoConfig{DisableTransactions: true})
	require.NoError(t, err)
	require.NoError(t, st.ensureIndexes(ctx))

	// LOW-2: Direct store validation rejects invalid workspace/membership fields.
	assert.ErrorIs(t, st.createWorkspace(ctx, nil), ErrInvalidInput)
	assert.ErrorIs(t, st.createWorkspace(ctx, &Workspace{ID: "", Name: "x", Status: StatusActive}), ErrInvalidInput)
	assert.ErrorIs(t, st.createWorkspace(ctx, &Workspace{ID: "ws_x", Name: "x", Status: Status("bad")}), ErrInvalidInput)
	assert.ErrorIs(t, st.createWorkspace(ctx, &Workspace{ID: "ws_x", Name: "x", Status: StatusActive, Metadata: map[string]string{"$bad": "1"}}), ErrInvalidMetadata)

	assert.ErrorIs(t, st.createMembership(ctx, nil), ErrInvalidInput)
	assert.ErrorIs(t, st.createMembership(ctx, &Membership{ID: "", WorkspaceID: "ws_1", UserID: "usr_1", Role: RoleMember, Status: StatusActive}), ErrInvalidInput)
	assert.ErrorIs(t, st.createMembership(ctx, &Membership{ID: "wsm_1", WorkspaceID: "ws_1", UserID: "usr_1", Role: Role("bad"), Status: StatusActive}), ErrInvalidRole)
	assert.ErrorIs(t, st.createMembership(ctx, &Membership{ID: "wsm_1", WorkspaceID: "ws_1", UserID: "usr_1", Role: RoleMember, Status: Status("bad")}), ErrInvalidInput)

	svc, err := NewService(db, MongoConfig{DisableTransactions: true})
	require.NoError(t, err)
	require.NoError(t, svc.EnsureIndexes(ctx))

	// Create workspace + owner membership.
	ws, mem, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID:   "usr_mongo_1",
		Name:     "Mongo Org",
		Metadata: map[string]string{"plan": "team"},
	})
	require.NoError(t, err)
	assert.Equal(t, RoleOwner, mem.Role)
	assert.Equal(t, int64(1), mem.Version)

	// Duplicate workspace ID and sequential rollback when membership fails.
	assert.ErrorIs(t, st.createWorkspace(ctx, ws), ErrDuplicateKey)
	assert.ErrorIs(t, st.createWorkspaceWithMembership(ctx, ws, mem), ErrDuplicateKey)

	badWs := &Workspace{ID: "ws_rb", Name: "Rollback", Status: StatusActive, Version: 1}
	badMem := &Membership{ID: "", WorkspaceID: "ws_rb", UserID: "usr_rb", Role: RoleOwner, Status: StatusActive}
	assert.Error(t, st.createWorkspaceWithMembership(ctx, badWs, badMem))
	_, err = st.getWorkspaceByID(ctx, "ws_rb")
	assert.ErrorIs(t, err, ErrWorkspaceNotFound)

	// Verify sole-owner lockout via Service.
	err = svc.UpdateMembershipRole(ctx, "usr_mongo_1", ws.ID, "usr_mongo_1", RoleAdmin)
	assert.ErrorIs(t, err, ErrSoleOwnerLockout)

	// Verify AddMembership, ListWorkspaceMemberships, ListUserWorkspaces, UpdateMembershipRole, and RemoveMembership.
	added, err := svc.AddMembership(ctx, "usr_mongo_1", ws.ID, "usr_mongo_2", RoleMember)
	require.NoError(t, err)
	assert.Equal(t, RoleMember, added.Role)

	// Duplicate add fails with ErrDuplicateKey.
	_, err = svc.AddMembership(ctx, "usr_mongo_1", ws.ID, "usr_mongo_2", RoleMember)
	assert.ErrorIs(t, err, ErrDuplicateKey)

	// Owner promotes usr_mongo_2 to Admin, then demotes back to Member.
	require.NoError(t, svc.UpdateMembershipRole(ctx, "usr_mongo_1", ws.ID, "usr_mongo_2", RoleAdmin))
	require.NoError(t, svc.UpdateMembershipRole(ctx, "usr_mongo_1", ws.ID, "usr_mongo_2", RoleMember))

	// ListWorkspaceMemberships & ListUserWorkspaces exercise findMemberships.
	wsMembers, err := svc.ListWorkspaceMemberships(ctx, "usr_mongo_1", ws.ID)
	require.NoError(t, err)
	assert.Len(t, wsMembers, 2)

	userWorkspaces, err := svc.ListUserWorkspaces(ctx, "usr_mongo_2")
	require.NoError(t, err)
	assert.Len(t, userWorkspaces, 1)

	// Non-owner cannot remove owner or add owner; member cannot remove others.
	_, err = svc.AddMembership(ctx, "usr_mongo_2", ws.ID, "usr_mongo_3", RoleMember)
	assert.ErrorIs(t, err, ErrInsufficientRole)
	err = svc.RemoveMembership(ctx, "usr_mongo_2", ws.ID, "usr_mongo_1")
	assert.ErrorIs(t, err, ErrInsufficientRole)

	// Missing workspace, missing actor, suspended actor, missing target, suspended target, and admin->owner errors.
	assert.ErrorIs(t, st.updateMembershipRole(ctx, "usr_mongo_1", ws.ID, "usr_mongo_1", Role("bad")), ErrInvalidRole)
	assert.ErrorIs(t, st.updateMembershipRole(ctx, "usr_mongo_1", "ws_missing", "usr_mongo_1", RoleMember), ErrWorkspaceNotFound)
	assert.ErrorIs(t, st.updateMembershipRole(ctx, "usr_missing", ws.ID, "usr_mongo_1", RoleMember), ErrMembershipNotFound)
	assert.ErrorIs(t, st.updateMembershipRole(ctx, "usr_mongo_1", ws.ID, "usr_missing", RoleMember), ErrMembershipNotFound)

	_, err = st.addMembership(ctx, "usr_mongo_1", ws.ID, "usr_x", Role("bad"), "wsm_x")
	assert.ErrorIs(t, err, ErrInvalidRole)
	_, err = st.addMembership(ctx, "usr_mongo_1", "ws_missing", "usr_x", RoleMember, "wsm_x")
	assert.ErrorIs(t, err, ErrWorkspaceNotFound)
	_, err = st.addMembership(ctx, "usr_missing", ws.ID, "usr_x", RoleMember, "wsm_x")
	assert.ErrorIs(t, err, ErrMembershipNotFound)
	_, err = st.addMembership(ctx, "usr_mongo_1", ws.ID, "usr_x", RoleMember, "wsm_x")
	require.NoError(t, err)
	require.NoError(t, svc.UpdateMembershipRole(ctx, "usr_mongo_1", ws.ID, "usr_x", RoleAdmin))
	_, err = svc.AddMembership(ctx, "usr_x", ws.ID, "usr_y", RoleOwner)
	assert.ErrorIs(t, err, ErrActorNotAuthorized)
	err = svc.UpdateMembershipRole(ctx, "usr_x", ws.ID, "usr_mongo_1", RoleMember)
	assert.ErrorIs(t, err, ErrActorNotAuthorized)
	err = svc.RemoveMembership(ctx, "usr_x", ws.ID, "usr_mongo_1")
	assert.ErrorIs(t, err, ErrActorNotAuthorized)
	require.NoError(t, svc.RemoveMembership(ctx, "usr_x", ws.ID, "usr_x"))

	assert.ErrorIs(t, st.removeMembership(ctx, "usr_mongo_1", "ws_missing", "usr_mongo_1"), ErrWorkspaceNotFound)
	assert.ErrorIs(t, st.removeMembership(ctx, "usr_missing", ws.ID, "usr_mongo_1"), ErrMembershipNotFound)
	assert.ErrorIs(t, st.removeMembership(ctx, "usr_mongo_1", ws.ID, "usr_missing"), ErrMembershipNotFound)

	// Suspended actor & suspended target checks in MongoStore.
	suspMemFilter, err := mq.And(mq.Eq("workspace_id", ws.ID), mq.Eq("user_id", "usr_mongo_2")).Build()
	require.NoError(t, err)
	suspMemUpd, err := mq.NewUpdate().Set("status", StatusSuspended).Build()
	require.NoError(t, err)
	_, err = st.memberships.UpdateOne(ctx, suspMemFilter, suspMemUpd)
	require.NoError(t, err)

	_, err = st.addMembership(ctx, "usr_mongo_2", ws.ID, "usr_z", RoleMember, "wsm_z")
	assert.ErrorIs(t, err, ErrSuspendedMembership)
	assert.ErrorIs(t, st.updateMembershipRole(ctx, "usr_mongo_2", ws.ID, "usr_mongo_1", RoleMember), ErrSuspendedMembership)
	assert.ErrorIs(t, st.updateMembershipRole(ctx, "usr_mongo_1", ws.ID, "usr_mongo_2", RoleAdmin), ErrSuspendedMembership)
	assert.ErrorIs(t, st.removeMembership(ctx, "usr_mongo_2", ws.ID, "usr_mongo_1"), ErrSuspendedMembership)

	require.NoError(t, svc.RemoveMembership(ctx, "usr_mongo_1", ws.ID, "usr_mongo_2"))

	// Sole owner cannot remove themselves.
	err = svc.RemoveMembership(ctx, "usr_mongo_1", ws.ID, "usr_mongo_1")
	assert.ErrorIs(t, err, ErrSoleOwnerLockout)

	// Verify metadata update, unset, and invalid/not-found errors.
	assert.ErrorIs(t, st.updateWorkspaceMetadata(ctx, ws.ID, map[string]string{"$bad": "1"}), ErrInvalidMetadata)
	assert.ErrorIs(t, st.updateWorkspaceMetadata(ctx, "ws_nonexistent", map[string]string{"k": "v"}), ErrWorkspaceNotFound)

	require.NoError(t, svc.UpdateWorkspaceMetadata(ctx, ws.ID, map[string]string{"plan": "enterprise"}))
	gotWs, err := svc.GetWorkspaceByID(ctx, ws.ID)
	require.NoError(t, err)
	assert.Equal(t, "enterprise", gotWs.Metadata["plan"])

	require.NoError(t, svc.UpdateWorkspaceMetadata(ctx, ws.ID, nil))
	gotWs, err = svc.GetWorkspaceByID(ctx, ws.ID)
	require.NoError(t, err)
	assert.Nil(t, gotWs.Metadata)

	// Verify bumpWorkspaceVersion detects stale version (ErrConcurrentModification).
	staleWs := cloneWorkspace(gotWs)
	staleWs.Version = 999
	assert.ErrorIs(t, st.bumpWorkspaceVersion(ctx, staleWs), ErrConcurrentModification)

	// Verify suspended workspace blocks all mutations in MongoStore.
	suspFilter, err := mq.Eq("_id", ws.ID).Build()
	require.NoError(t, err)
	suspUpd, err := mq.NewUpdate().Set("status", StatusSuspended).Build()
	require.NoError(t, err)
	_, err = st.workspaces.UpdateOne(ctx, suspFilter, suspUpd)
	require.NoError(t, err)

	_, err = svc.AddMembership(ctx, "usr_mongo_1", ws.ID, "usr_x", RoleMember)
	assert.ErrorIs(t, err, ErrSuspendedWorkspace)
	err = svc.UpdateMembershipRole(ctx, "usr_mongo_1", ws.ID, "usr_mongo_1", RoleAdmin)
	assert.ErrorIs(t, err, ErrSuspendedWorkspace)
	err = svc.RemoveMembership(ctx, "usr_mongo_1", ws.ID, "usr_mongo_1")
	assert.ErrorIs(t, err, ErrSuspendedWorkspace)
	err = svc.UpdateWorkspaceMetadata(ctx, ws.ID, map[string]string{"k": "v"})
	assert.ErrorIs(t, err, ErrSuspendedWorkspace)

	// Verify DisableTransactions: false fails on standalone MongoDB without silent fallback.
	txSvc, err := NewService(db, MongoConfig{DisableTransactions: false})
	require.NoError(t, err)
	_, _, err = txSvc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{UserID: "usr_tx", Name: "Tx Org"})
	assert.Error(t, err)
}

func TestMongoStore_DeleteWorkspace(t *testing.T) {
	db, cleanup := getTestMongoDatabase(t)
	defer cleanup()

	ctx := context.Background()
	st, err := newMongoStore(db, defaultRolePolicy(), MongoConfig{DisableTransactions: true})
	require.NoError(t, err)
	require.NoError(t, st.ensureIndexes(ctx))

	svc, err := NewService(db, MongoConfig{DisableTransactions: true})
	require.NoError(t, err)

	wsTarget, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID:   "usr_owner",
		Name:     "Mongo Delete Target",
		Metadata: map[string]string{"gdpr": "erasure"},
	})
	require.NoError(t, err)
	_, err = svc.AddMembership(ctx, "usr_owner", wsTarget.ID, "usr_admin", RoleAdmin)
	require.NoError(t, err)
	_, err = svc.AddMembership(ctx, "usr_owner", wsTarget.ID, "usr_member", RoleMember)
	require.NoError(t, err)
	_, err = svc.AddMembership(ctx, "usr_owner", wsTarget.ID, "usr_susp_owner", RoleOwner)
	require.NoError(t, err)

	suspFilter, err := mq.And(mq.Eq("workspace_id", wsTarget.ID), mq.Eq("user_id", "usr_susp_owner")).Build()
	require.NoError(t, err)
	suspUpd, err := mq.NewUpdate().Set("status", StatusSuspended).Build()
	require.NoError(t, err)
	_, err = st.memberships.UpdateOne(ctx, suspFilter, suspUpd)
	require.NoError(t, err)

	wsKeep, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID: "usr_owner",
		Name:   "Mongo Keep",
	})
	require.NoError(t, err)

	// Authorization & not-found checks.
	assert.ErrorIs(t, svc.DeleteWorkspace(ctx, "usr_owner", "ws_missing"), ErrWorkspaceNotFound)
	assert.ErrorIs(t, svc.DeleteWorkspace(ctx, "usr_outsider", wsTarget.ID), ErrMembershipNotFound)
	assert.ErrorIs(t, svc.DeleteWorkspace(ctx, "usr_susp_owner", wsTarget.ID), ErrSuspendedMembership)
	assert.ErrorIs(t, svc.DeleteWorkspace(ctx, "usr_admin", wsTarget.ID), ErrInsufficientRole)
	assert.ErrorIs(t, svc.DeleteWorkspace(ctx, "usr_member", wsTarget.ID), ErrInsufficientRole)

	// Active owner deletes active workspace and all its memberships.
	require.NoError(t, svc.DeleteWorkspace(ctx, "usr_owner", wsTarget.ID))

	_, err = svc.GetWorkspaceByID(ctx, wsTarget.ID)
	assert.ErrorIs(t, err, ErrWorkspaceNotFound)
	remaining, err := st.listWorkspaceMemberships(ctx, wsTarget.ID)
	require.NoError(t, err)
	assert.Empty(t, remaining)

	// Unrelated workspace remains intact.
	kept, err := svc.GetWorkspaceByID(ctx, wsKeep.ID)
	require.NoError(t, err)
	assert.Equal(t, wsKeep.ID, kept.ID)

	// Active owner can also delete a suspended workspace (GDPR erasure).
	wsSuspFilter, err := mq.Eq("_id", wsKeep.ID).Build()
	require.NoError(t, err)
	wsSuspUpd, err := mq.NewUpdate().Set("status", StatusSuspended).Build()
	require.NoError(t, err)
	_, err = st.workspaces.UpdateOne(ctx, wsSuspFilter, wsSuspUpd)
	require.NoError(t, err)

	require.NoError(t, svc.DeleteWorkspace(ctx, "usr_owner", wsKeep.ID))
	_, err = svc.GetWorkspaceByID(ctx, wsKeep.ID)
	assert.ErrorIs(t, err, ErrWorkspaceNotFound)
}

func TestMongoStore_WorkspaceData(t *testing.T) {
	db, cleanup := getTestMongoDatabase(t)
	defer cleanup()

	ctx := context.Background()
	st, err := newMongoStore(db, defaultRolePolicy(), MongoConfig{DisableTransactions: true})
	require.NoError(t, err)
	require.NoError(t, st.ensureIndexes(ctx))

	svc, err := NewService(db, MongoConfig{DisableTransactions: true})
	require.NoError(t, err)

	assert.ErrorIs(t, st.createWorkspace(ctx, &Workspace{
		ID:     "ws_bad_data",
		Name:   "Bad Data",
		Status: StatusActive,
		Data:   map[string]string{"$bad": "1"},
	}), ErrInvalidData)

	ws, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID: "usr_owner",
		Name:   "Mongo Data Org",
		Data:   map[string]string{"region": "eu-central"},
	})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"region": "eu-central"}, ws.Data)

	_, err = svc.AddMembership(ctx, "usr_owner", ws.ID, "usr_admin", RoleAdmin)
	require.NoError(t, err)
	_, err = svc.AddMembership(ctx, "usr_owner", ws.ID, "usr_member", RoleMember)
	require.NoError(t, err)

	assert.ErrorIs(t, svc.UpdateWorkspaceData(ctx, "usr_member", ws.ID, map[string]string{"k": "v"}), ErrInsufficientRole)
	assert.ErrorIs(t, svc.UpdateWorkspaceData(ctx, "usr_outsider", ws.ID, map[string]string{"k": "v"}), ErrMembershipNotFound)
	assert.ErrorIs(t, svc.UpdateWorkspaceData(ctx, "usr_owner", "ws_missing", map[string]string{"k": "v"}), ErrMembershipNotFound)
	assert.ErrorIs(t, svc.UpdateWorkspaceData(ctx, "usr_owner", ws.ID, map[string]string{"bad.key": "v"}), ErrInvalidData)

	require.NoError(t, svc.UpdateWorkspaceData(ctx, "usr_admin", ws.ID, map[string]string{"region": "us-east", "tier": "pro"}))
	got, err := svc.GetWorkspaceByID(ctx, ws.ID)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"region": "us-east", "tier": "pro"}, got.Data)

	require.NoError(t, svc.UpdateWorkspaceData(ctx, "usr_owner", ws.ID, nil))
	got, err = svc.GetWorkspaceByID(ctx, ws.ID)
	require.NoError(t, err)
	assert.Nil(t, got.Data)

	suspFilter, err := mq.Eq("_id", ws.ID).Build()
	require.NoError(t, err)
	suspUpd, err := mq.NewUpdate().Set("status", StatusSuspended).Build()
	require.NoError(t, err)
	_, err = st.workspaces.UpdateOne(ctx, suspFilter, suspUpd)
	require.NoError(t, err)

	assert.ErrorIs(t, svc.UpdateWorkspaceData(ctx, "usr_owner", ws.ID, map[string]string{"k": "v"}), ErrSuspendedWorkspace)
}

func TestMongoStore_PatchDataNameAndValidateMembership(t *testing.T) {
	db, cleanup := getTestMongoDatabase(t)
	defer cleanup()

	ctx := context.Background()
	svc, err := NewService(db, MongoConfig{DisableTransactions: true})
	require.NoError(t, err)
	require.NoError(t, svc.EnsureIndexes(ctx))

	ws, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID: "usr_owner",
		Name:   "Initial Name",
		Data:   map[string]string{"keep": "1", "drop": "2", "edit": "old"},
	})
	require.NoError(t, err)

	_, err = svc.AddMembership(ctx, "usr_owner", ws.ID, "usr_admin", RoleAdmin)
	require.NoError(t, err)
	_, err = svc.AddMembership(ctx, "usr_owner", ws.ID, "usr_member", RoleMember)
	require.NoError(t, err)

	// PatchWorkspaceData sets and unsets individual keys without replacing the map.
	newVal := "new"
	addedVal := "4"
	require.NoError(t, svc.PatchWorkspaceData(ctx, "usr_admin", ws.ID, map[string]*string{
		"edit":  &newVal,
		"added": &addedVal,
		"drop":  nil,
	}))
	got, err := svc.GetWorkspaceByID(ctx, ws.ID)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"keep": "1", "edit": "new", "added": "4"}, got.Data)

	// UpdateWorkspaceName updates name with RBAC enforcement.
	assert.ErrorIs(t, svc.UpdateWorkspaceName(ctx, "usr_member", ws.ID, "Blocked"), ErrInsufficientRole)
	require.NoError(t, svc.UpdateWorkspaceName(ctx, "usr_admin", ws.ID, "Updated Name"))
	got, err = svc.GetWorkspaceByID(ctx, ws.ID)
	require.NoError(t, err)
	assert.Equal(t, "Updated Name", got.Name)

	// ValidateMembership returns membership with role without scanning all user workspaces.
	mem, err := svc.ValidateMembership(ctx, ws.ID, "usr_admin", RoleAdmin)
	require.NoError(t, err)
	assert.Equal(t, RoleAdmin, mem.Role)
	_, err = svc.ValidateMembership(ctx, ws.ID, "usr_member", RoleAdmin)
	assert.ErrorIs(t, err, ErrInsufficientRole)
}
