package workspace

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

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
}

func TestMongoStore_LifecycleAndIndexes(t *testing.T) {
	db, cleanup := getTestMongoDatabase(t)
	defer cleanup()

	ctx := context.Background()
	st, err := newMongoStore(db, defaultRolePolicy(), MongoConfig{DisableTransactions: true})
	require.NoError(t, err)
	require.NoError(t, st.ensureIndexes(ctx))

	// LOW-2: Direct store validation rejects invalid workspace/membership fields.
	assert.ErrorIs(t, st.createWorkspace(ctx, &Workspace{ID: "", Name: "x", Status: StatusActive}), ErrInvalidInput)
	assert.ErrorIs(t, st.createMembership(ctx, &Membership{ID: "wsm_1", WorkspaceID: "ws_1", UserID: "usr_1", Role: Role("bad"), Status: StatusActive}), ErrInvalidRole)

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

	// Verify sole-owner lockout via Service.
	err = svc.UpdateMembershipRole(ctx, "usr_mongo_1", ws.ID, "usr_mongo_1", RoleAdmin)
	assert.ErrorIs(t, err, ErrSoleOwnerLockout)

	// Verify AddMembership and RemoveMembership.
	added, err := svc.AddMembership(ctx, "usr_mongo_1", ws.ID, "usr_mongo_2", RoleMember)
	require.NoError(t, err)
	assert.Equal(t, RoleMember, added.Role)
	require.NoError(t, svc.RemoveMembership(ctx, "usr_mongo_1", ws.ID, "usr_mongo_2"))

	// Verify metadata update and unset.
	require.NoError(t, svc.UpdateWorkspaceMetadata(ctx, ws.ID, map[string]string{"plan": "enterprise"}))
	gotWs, err := svc.GetWorkspaceByID(ctx, ws.ID)
	require.NoError(t, err)
	assert.Equal(t, "enterprise", gotWs.Metadata["plan"])

	require.NoError(t, svc.UpdateWorkspaceMetadata(ctx, ws.ID, nil))
	gotWs, err = svc.GetWorkspaceByID(ctx, ws.ID)
	require.NoError(t, err)
	assert.Nil(t, gotWs.Metadata)
}
