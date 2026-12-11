package workspace

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type memoryStore struct {
	mu               sync.RWMutex
	workspaces       map[string]*Workspace
	memberships      map[string]*Membership // key: workspaceID + ":" + userID
	failNextCreateMB bool
	policy           rolePolicy
}

func newMemoryStore() *memoryStore {
	return &memoryStore{
		workspaces:  make(map[string]*Workspace),
		memberships: make(map[string]*Membership),
		policy:      defaultRolePolicy(),
	}
}

func (m *memoryStore) setRolePolicy(p rolePolicy) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policy = p
}

func memKey(workspaceID, userID string) string {
	return workspaceID + ":" + userID
}

func (m *memoryStore) ensureIndexes(_ context.Context) error {
	return nil
}

func (m *memoryStore) getWorkspaceByID(_ context.Context, id string) (*Workspace, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	ws, ok := m.workspaces[id]
	if !ok {
		return nil, ErrWorkspaceNotFound
	}
	return cloneWorkspace(ws), nil
}

func (m *memoryStore) createWorkspace(_ context.Context, ws *Workspace) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ws == nil || strings.TrimSpace(ws.ID) == "" || strings.TrimSpace(ws.Name) == "" || !ws.Status.IsValid() {
		return ErrInvalidInput
	}
	if err := validateMetadata(ws.Metadata); err != nil {
		return err
	}
	if err := validateData(ws.Data); err != nil {
		return err
	}
	if _, exists := m.workspaces[ws.ID]; exists {
		return ErrDuplicateKey
	}
	cp := cloneWorkspace(ws)
	if cp.Version <= 0 {
		cp.Version = 1
	}
	m.workspaces[ws.ID] = cp
	return nil
}

func (m *memoryStore) updateWorkspaceMetadata(_ context.Context, workspaceID string, metadata map[string]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := validateMetadata(metadata); err != nil {
		return err
	}
	ws, ok := m.workspaces[workspaceID]
	if !ok {
		return ErrWorkspaceNotFound
	}
	if ws.Status != StatusActive {
		return ErrSuspendedWorkspace
	}
	ws.Metadata = maps.Clone(metadata)
	ws.UpdatedAt = time.Now().UTC()
	return nil
}

func (m *memoryStore) authorizeWorkspaceManageLocked(actorUserID, workspaceID string) (*Workspace, error) {
	actorMem, ok := m.memberships[memKey(workspaceID, actorUserID)]
	if !ok {
		return nil, ErrMembershipNotFound
	}
	if actorMem.Status != StatusActive {
		return nil, ErrSuspendedMembership
	}
	if !m.policy.canManage(actorMem.Role) {
		return nil, ErrInsufficientRole
	}
	ws, ok := m.workspaces[workspaceID]
	if !ok {
		return nil, ErrWorkspaceNotFound
	}
	if ws.Status != StatusActive {
		return nil, ErrSuspendedWorkspace
	}
	return ws, nil
}

func (m *memoryStore) updateWorkspaceData(_ context.Context, actorUserID, workspaceID string, data map[string]string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := validateData(data); err != nil {
		return err
	}
	ws, err := m.authorizeWorkspaceManageLocked(actorUserID, workspaceID)
	if err != nil {
		return err
	}
	ws.Data = maps.Clone(data)
	ws.Version++
	ws.UpdatedAt = time.Now().UTC()
	return nil
}

func (m *memoryStore) patchWorkspaceData(_ context.Context, actorUserID, workspaceID string, patch map[string]*string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := validateDataPatch(patch); err != nil {
		return err
	}
	ws, err := m.authorizeWorkspaceManageLocked(actorUserID, workspaceID)
	if err != nil {
		return err
	}
	if len(patch) == 0 {
		return nil
	}
	if ws.Data == nil {
		ws.Data = make(map[string]string)
	}
	for k, v := range patch {
		if v == nil {
			delete(ws.Data, k)
		} else {
			ws.Data[k] = *v
		}
	}
	ws.Version++
	ws.UpdatedAt = time.Now().UTC()
	return nil
}

func (m *memoryStore) updateWorkspaceName(_ context.Context, actorUserID, workspaceID, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	trimmedName, err := validateWorkspaceName(name)
	if err != nil {
		return err
	}
	ws, err := m.authorizeWorkspaceManageLocked(actorUserID, workspaceID)
	if err != nil {
		return err
	}
	ws.Name = trimmedName
	ws.Version++
	ws.UpdatedAt = time.Now().UTC()
	return nil
}

func (m *memoryStore) getMembership(_ context.Context, workspaceID, userID string) (*Membership, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	mem, ok := m.memberships[memKey(workspaceID, userID)]
	if !ok {
		return nil, ErrMembershipNotFound
	}
	return cloneMembership(mem), nil
}

func (m *memoryStore) listUserMemberships(_ context.Context, userID string) ([]*Membership, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*Membership
	for _, mem := range m.memberships {
		if mem.UserID == userID {
			out = append(out, cloneMembership(mem))
		}
	}
	return out, nil
}

func (m *memoryStore) listWorkspaceMemberships(_ context.Context, workspaceID string) ([]*Membership, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*Membership
	for _, mem := range m.memberships {
		if mem.WorkspaceID == workspaceID {
			out = append(out, cloneMembership(mem))
		}
	}
	return out, nil
}

func (m *memoryStore) createMembership(_ context.Context, mem *Membership) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failNextCreateMB {
		m.failNextCreateMB = false
		return errors.New("injected membership error")
	}
	if !m.policy.isValid(mem.Role) {
		return ErrInvalidRole
	}
	key := memKey(mem.WorkspaceID, mem.UserID)
	if _, exists := m.memberships[key]; exists {
		return ErrDuplicateKey
	}
	cp := cloneMembership(mem)
	if cp.Version <= 0 {
		cp.Version = 1
	}
	m.memberships[key] = cp
	return nil
}

func (m *memoryStore) createWorkspaceWithMembership(ctx context.Context, ws *Workspace, mem *Membership) error {
	if err := m.createWorkspace(ctx, ws); err != nil {
		return err
	}
	if err := m.createMembership(ctx, mem); err != nil {
		m.mu.Lock()
		delete(m.workspaces, ws.ID)
		m.mu.Unlock()
		return err
	}
	return nil
}

func (m *memoryStore) updateMembershipRole(_ context.Context, actorUserID, workspaceID, targetUserID string, role Role) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.policy.isValid(role) {
		return ErrInvalidRole
	}

	ws, ok := m.workspaces[workspaceID]
	if !ok {
		return ErrWorkspaceNotFound
	}
	if ws.Status != StatusActive {
		return ErrSuspendedWorkspace
	}

	actorMem, ok := m.memberships[memKey(workspaceID, actorUserID)]
	if !ok {
		return ErrMembershipNotFound
	}
	if actorMem.Status != StatusActive {
		return ErrSuspendedMembership
	}
	if !m.policy.canManage(actorMem.Role) {
		return ErrInsufficientRole
	}

	targetMem, ok := m.memberships[memKey(workspaceID, targetUserID)]
	if !ok {
		return ErrMembershipNotFound
	}
	if targetMem.Status != StatusActive {
		return ErrSuspendedMembership
	}
	if !m.policy.canAssignOrModify(actorMem.Role, role) || !m.policy.canAssignOrModify(actorMem.Role, targetMem.Role) {
		return ErrActorNotAuthorized
	}

	if targetMem.Role == RoleOwner && role != RoleOwner {
		otherOwners := 0
		for _, other := range m.memberships {
			if other.WorkspaceID == workspaceID && other.Role == RoleOwner && other.Status == StatusActive && other.UserID != targetUserID {
				otherOwners++
			}
		}
		if otherOwners == 0 {
			return ErrSoleOwnerLockout
		}
	}

	ws.Version++
	targetMem.Role = role
	targetMem.Version++
	targetMem.UpdatedAt = time.Now().UTC()
	return nil
}

func (m *memoryStore) addMembership(_ context.Context, actorUserID, workspaceID, targetUserID string, role Role, membershipID string) (*Membership, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.policy.isValid(role) {
		return nil, ErrInvalidRole
	}
	actorMem, ok := m.memberships[memKey(workspaceID, actorUserID)]
	if !ok {
		return nil, ErrMembershipNotFound
	}
	if actorMem.Status != StatusActive {
		return nil, ErrSuspendedMembership
	}
	if !m.policy.canManage(actorMem.Role) {
		return nil, ErrInsufficientRole
	}
	if !m.policy.canAssignOrModify(actorMem.Role, role) {
		return nil, ErrActorNotAuthorized
	}
	ws, ok := m.workspaces[workspaceID]
	if !ok {
		return nil, ErrWorkspaceNotFound
	}
	if ws.Status != StatusActive {
		return nil, ErrSuspendedWorkspace
	}
	key := memKey(workspaceID, targetUserID)
	if _, exists := m.memberships[key]; exists {
		return nil, ErrDuplicateKey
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
	ws.Version++
	m.memberships[key] = cloneMembership(mem)
	return cloneMembership(mem), nil
}

func (m *memoryStore) removeMembership(_ context.Context, actorUserID, workspaceID, targetUserID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ws, ok := m.workspaces[workspaceID]
	if !ok {
		return ErrWorkspaceNotFound
	}
	if ws.Status != StatusActive {
		return ErrSuspendedWorkspace
	}
	actorMem, ok := m.memberships[memKey(workspaceID, actorUserID)]
	if !ok {
		return ErrMembershipNotFound
	}
	if actorMem.Status != StatusActive {
		return ErrSuspendedMembership
	}
	key := memKey(workspaceID, targetUserID)
	targetMem, ok := m.memberships[key]
	if !ok {
		return ErrMembershipNotFound
	}
	if actorUserID != targetUserID {
		if !m.policy.canManage(actorMem.Role) {
			return ErrInsufficientRole
		}
		if !m.policy.canAssignOrModify(actorMem.Role, targetMem.Role) {
			return ErrActorNotAuthorized
		}
	}
	if targetMem.Role == RoleOwner && targetMem.Status == StatusActive {
		otherOwners := 0
		for _, other := range m.memberships {
			if other.WorkspaceID == workspaceID && other.Role == RoleOwner && other.Status == StatusActive && other.UserID != targetUserID {
				otherOwners++
			}
		}
		if otherOwners == 0 {
			return ErrSoleOwnerLockout
		}
	}
	ws.Version++
	delete(m.memberships, key)
	return nil
}

func (m *memoryStore) deleteWorkspace(_ context.Context, actorUserID, workspaceID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.workspaces[workspaceID]; !ok {
		return ErrWorkspaceNotFound
	}
	actorMem, ok := m.memberships[memKey(workspaceID, actorUserID)]
	if !ok {
		return ErrMembershipNotFound
	}
	if actorMem.Status != StatusActive {
		return ErrSuspendedMembership
	}
	if actorMem.Role != RoleOwner {
		return ErrInsufficientRole
	}

	delete(m.workspaces, workspaceID)
	for k, mem := range m.memberships {
		if mem.WorkspaceID == workspaceID {
			delete(m.memberships, k)
		}
	}
	return nil
}

func newTestService(t *testing.T) (*Service, *memoryStore) {
	t.Helper()
	st := newMemoryStore()
	svc, err := newServiceWithStore(st)
	require.NoError(t, err)
	return svc, st
}

func TestNewService_RequiresDB(t *testing.T) {
	svc, err := NewService(nil, MongoConfig{})
	assert.Error(t, err)
	assert.Nil(t, svc)

	svc, err = newServiceWithStore(nil)
	assert.Error(t, err)
	assert.Nil(t, svc)
}

func TestRoleHierarchy(t *testing.T) {
	assert.True(t, RoleOwner.Satisfies(RoleOwner))
	assert.True(t, RoleOwner.Satisfies(RoleAdmin))
	assert.True(t, RoleOwner.Satisfies(RoleMember))
	assert.True(t, RoleAdmin.Satisfies(RoleAdmin))
	assert.True(t, RoleAdmin.Satisfies(RoleMember))
	assert.False(t, RoleAdmin.Satisfies(RoleOwner))
	assert.True(t, RoleMember.Satisfies(RoleMember))
	assert.False(t, RoleMember.Satisfies(RoleAdmin))
	assert.False(t, RoleMember.Satisfies(Role("unknown")))
	assert.True(t, RoleMember.Satisfies(""))
	// LOW-1: invalid or empty stored role must not satisfy ""
	assert.False(t, Role("").Satisfies(""))
	assert.False(t, Role("unknown").Satisfies(""))
}

func TestCreateWorkspaceForUser_MetadataValidationAndRollback(t *testing.T) {
	svc, store := newTestService(t)
	ctx := context.Background()

	// MEDIUM-1: $ prefix, dot, null byte, empty key, and > maxMetadataKeys rejected.
	_, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID:   "usr_1",
		Name:     "Acme",
		Metadata: map[string]string{"$set": "bad"},
	})
	assert.ErrorIs(t, err, ErrInvalidMetadata)

	_, _, err = svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID:   "usr_1",
		Name:     "Acme",
		Metadata: map[string]string{"a.b": "bad"},
	})
	assert.ErrorIs(t, err, ErrInvalidMetadata)

	_, _, err = svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID:   "usr_1",
		Name:     "Acme",
		Metadata: map[string]string{"a\x00b": "bad"},
	})
	assert.ErrorIs(t, err, ErrInvalidMetadata)

	tooMany := make(map[string]string, maxMetadataKeys+1)
	for i := 0; i <= maxMetadataKeys; i++ {
		tooMany[fmt.Sprintf("k%d", i)] = "v"
	}
	_, _, err = svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID:   "usr_1",
		Name:     "Acme",
		Metadata: tooMany,
	})
	assert.ErrorIs(t, err, ErrInvalidMetadata)

	// MEDIUM-3: Key > 128 bytes, value > 4096 bytes, invalid UTF-8 rejected.
	_, _, err = svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID:   "usr_1",
		Name:     "Acme",
		Metadata: map[string]string{strings.Repeat("k", maxMetadataKeyLen+1): "v"},
	})
	assert.ErrorIs(t, err, ErrInvalidMetadata)

	_, _, err = svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID:   "usr_1",
		Name:     "Acme",
		Metadata: map[string]string{"k": strings.Repeat("v", maxMetadataValueLen+1)},
	})
	assert.ErrorIs(t, err, ErrInvalidMetadata)

	_, _, err = svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID:   "usr_1",
		Name:     "Acme",
		Metadata: map[string]string{"k": "\xff\xfe"},
	})
	assert.ErrorIs(t, err, ErrInvalidMetadata)

	// MEDIUM-2: If membership creation fails, workspace is rolled back.
	store.mu.Lock()
	store.failNextCreateMB = true
	store.mu.Unlock()

	_, _, err = svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID: "usr_1",
		Name:   "Rollback Org",
	})
	require.Error(t, err)
	assert.Empty(t, store.workspaces)
}

func TestCreateAndIsValidMembership(t *testing.T) {
	svc, store := newTestService(t)
	ctx := context.Background()

	ws1, mem1, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID:   "usr_alice",
		Name:     "Acme Studio",
		Metadata: map[string]string{"region": "eu"},
	})
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(ws1.ID, "ws_"))
	assert.Equal(t, RoleOwner, mem1.Role)
	assert.Equal(t, int64(1), mem1.Version)
	assert.Equal(t, "eu", ws1.Metadata["region"])

	ws2, mem2, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID: "usr_alice",
		Name:   "Second Org",
	})
	require.NoError(t, err)
	assert.Equal(t, RoleOwner, mem2.Role)

	valid, err := svc.IsValidMembership(ctx, ws2.ID, "usr_alice", RoleMember)
	require.NoError(t, err)
	assert.True(t, valid)

	valid, err = svc.IsValidMembership(ctx, ws2.ID, "usr_outsider", RoleMember)
	require.NoError(t, err)
	assert.False(t, valid)

	views, err := svc.ListUserWorkspaces(ctx, "usr_alice")
	require.NoError(t, err)
	assert.Len(t, views, 2)

	// Suspended workspace returns false.
	store.mu.Lock()
	store.workspaces[ws2.ID].Status = StatusSuspended
	store.mu.Unlock()

	valid, err = svc.IsValidMembership(ctx, ws2.ID, "usr_alice", RoleMember)
	require.NoError(t, err)
	assert.False(t, valid)
}

func TestUpdateMembershipRole_AuthorizationAndSoleOwnerLockout(t *testing.T) {
	svc, store := newTestService(t)
	ctx := context.Background()

	ws, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID: "usr_owner",
		Name:   "Owner Org",
	})
	require.NoError(t, err)
	wsID := ws.ID

	// Sole owner cannot demote themselves.
	err = svc.UpdateMembershipRole(ctx, "usr_owner", wsID, "usr_owner", RoleAdmin)
	assert.ErrorIs(t, err, ErrSoleOwnerLockout)

	// Add an admin, a member, a plain member, and a suspended member.
	require.NoError(t, store.createMembership(ctx, &Membership{ID: "wsm_admin", WorkspaceID: wsID, UserID: "usr_admin", Role: RoleAdmin, Status: StatusActive}))
	require.NoError(t, store.createMembership(ctx, &Membership{ID: "wsm_member", WorkspaceID: wsID, UserID: "usr_member", Role: RoleMember, Status: StatusActive}))
	require.NoError(t, store.createMembership(ctx, &Membership{ID: "wsm_plain", WorkspaceID: wsID, UserID: "usr_plain", Role: RoleMember, Status: StatusActive}))
	require.NoError(t, store.createMembership(ctx, &Membership{ID: "wsm_susp", WorkspaceID: wsID, UserID: "usr_susp", Role: RoleMember, Status: StatusSuspended}))

	// Admin cannot promote member to owner or demote an owner.
	err = svc.UpdateMembershipRole(ctx, "usr_admin", wsID, "usr_member", RoleOwner)
	assert.ErrorIs(t, err, ErrActorNotAuthorized)

	err = svc.UpdateMembershipRole(ctx, "usr_admin", wsID, "usr_owner", RoleMember)
	assert.ErrorIs(t, err, ErrActorNotAuthorized)

	// HIGH-1: Suspended target membership cannot be mutated.
	err = svc.UpdateMembershipRole(ctx, "usr_owner", wsID, "usr_susp", RoleAdmin)
	assert.ErrorIs(t, err, ErrSuspendedMembership)

	// Admin cannot promote member to admin (same level as actor); Owner can.
	err = svc.UpdateMembershipRole(ctx, "usr_admin", wsID, "usr_member", RoleAdmin)
	assert.ErrorIs(t, err, ErrActorNotAuthorized)

	err = svc.UpdateMembershipRole(ctx, "usr_owner", wsID, "usr_member", RoleAdmin)
	require.NoError(t, err)

	// Plain member cannot update roles.
	err = svc.UpdateMembershipRole(ctx, "usr_plain", wsID, "usr_admin", RoleMember)
	assert.ErrorIs(t, err, ErrInsufficientRole)
}

func TestAddAndRemoveMembership(t *testing.T) {
	svc, store := newTestService(t)
	ctx := context.Background()

	ws, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID: "usr_owner",
		Name:   "Team Org",
	})
	require.NoError(t, err)
	wsID := ws.ID

	// Owner can add an admin, a second owner, and a member.
	adminMem, err := svc.AddMembership(ctx, "usr_owner", wsID, "usr_admin", RoleAdmin)
	require.NoError(t, err)
	assert.Equal(t, RoleAdmin, adminMem.Role)
	assert.True(t, strings.HasPrefix(adminMem.ID, "wsm_"))

	_, err = svc.AddMembership(ctx, "usr_owner", wsID, "usr_owner2", RoleOwner)
	require.NoError(t, err)

	// Admin can add a member, but cannot add an owner.
	_, err = svc.AddMembership(ctx, "usr_admin", wsID, "usr_member", RoleMember)
	require.NoError(t, err)

	_, err = svc.AddMembership(ctx, "usr_admin", wsID, "usr_bad_owner", RoleOwner)
	assert.ErrorIs(t, err, ErrActorNotAuthorized)

	// Duplicate membership fails.
	_, err = svc.AddMembership(ctx, "usr_owner", wsID, "usr_member", RoleMember)
	assert.ErrorIs(t, err, ErrDuplicateKey)

	// Member cannot add or remove others.
	_, err = svc.AddMembership(ctx, "usr_member", wsID, "usr_other", RoleMember)
	assert.ErrorIs(t, err, ErrInsufficientRole)

	err = svc.RemoveMembership(ctx, "usr_member", wsID, "usr_admin")
	assert.ErrorIs(t, err, ErrInsufficientRole)

	// Admin cannot remove an owner.
	err = svc.RemoveMembership(ctx, "usr_admin", wsID, "usr_owner2")
	assert.ErrorIs(t, err, ErrActorNotAuthorized)

	// Member can remove themselves.
	require.NoError(t, svc.RemoveMembership(ctx, "usr_member", wsID, "usr_member"))

	// Active member/owner can list workspace memberships; outsider cannot.
	list, err := svc.ListWorkspaceMemberships(ctx, "usr_owner", wsID)
	require.NoError(t, err)
	assert.Len(t, list, 3)

	_, err = svc.ListWorkspaceMemberships(ctx, "usr_outsider", wsID)
	assert.ErrorIs(t, err, ErrActorNotAuthorized)

	// Owner can remove second owner, leaving sole owner; sole owner cannot be removed.
	require.NoError(t, svc.RemoveMembership(ctx, "usr_owner", wsID, "usr_owner2"))
	err = svc.RemoveMembership(ctx, "usr_owner", wsID, "usr_owner")
	assert.ErrorIs(t, err, ErrSoleOwnerLockout)

	// Suspended workspace rejects AddMembership, UpdateMembershipRole, RemoveMembership, and UpdateWorkspaceMetadata.
	store.mu.Lock()
	store.workspaces[wsID].Status = StatusSuspended
	store.mu.Unlock()

	_, err = svc.AddMembership(ctx, "usr_owner", wsID, "usr_new", RoleMember)
	assert.ErrorIs(t, err, ErrSuspendedWorkspace)

	err = svc.UpdateMembershipRole(ctx, "usr_owner", wsID, "usr_admin", RoleMember)
	assert.ErrorIs(t, err, ErrSuspendedWorkspace)

	err = svc.RemoveMembership(ctx, "usr_owner", wsID, "usr_admin")
	assert.ErrorIs(t, err, ErrSuspendedWorkspace)

	err = svc.UpdateWorkspaceMetadata(ctx, wsID, map[string]string{"k": "v"})
	assert.ErrorIs(t, err, ErrSuspendedWorkspace)
}

func TestService_IDTrimmingAndValidation(t *testing.T) {
	svc, _ := newTestService(t)
	ctx := context.Background()

	ws, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID: " usr_owner ",
		Name:   "Trimmed Org",
	})
	require.NoError(t, err)

	// LOW-1: Padded IDs are trimmed before store lookup/persistence.
	mem, err := svc.AddMembership(ctx, " usr_owner ", " "+ws.ID+" ", " usr_bob ", RoleMember)
	require.NoError(t, err)
	assert.Equal(t, "usr_bob", mem.UserID)

	valid, err := svc.IsValidMembership(ctx, " "+ws.ID+" ", " usr_bob ", RoleMember)
	require.NoError(t, err)
	assert.True(t, valid)

	gotWs, err := svc.GetWorkspaceByID(ctx, " "+ws.ID+" ")
	require.NoError(t, err)
	assert.Equal(t, ws.ID, gotWs.ID)

	_, err = svc.GetWorkspaceByID(ctx, "   ")
	assert.ErrorIs(t, err, ErrInvalidInput)
}

func TestCustomFlatRoles(t *testing.T) {
	// 1. Startup validation rejects invalid custom role definitions.
	invalidConfigs := []map[Role]int{
		{"": 50},
		{" viewer": 50},
		{Role(strings.Repeat("r", maxRoleLen+1)): 50},
		{"\xff\xfe": 50},
		{"bad\nrow": 50},
		{"bad\x00role": 50},
		{"$bad": 50},
		{"bad.role": 50},
		{RoleOwner: 250},
		{RoleAdmin: 250},
		{RoleMember: 50},
		{"Owner": 250},
		{"ADMIN": 150},
		{"viewer": 0},
		{"viewer": -10},
		{"superowner": 300},
		{"superowner": 400},
		{"same_as_member": 100},
		{"same_as_admin": 200},
	}
	for _, cfg := range invalidConfigs {
		_, err := newServiceWithStore(newMemoryStore(), WithAdditionalRoles(cfg))
		assert.ErrorIs(t, err, ErrInvalidRole, "expected ErrInvalidRole for %v", cfg)
	}

	// 2. Valid custom roles (including shared custom levels) work end-to-end.
	st := newMemoryStore()
	svc, err := newServiceWithStore(st, WithAdditionalRoles(map[Role]int{
		"viewer":    50,
		"editor":    150,
		"billing":   150, // shared custom level with editor
		"moderator": 250,
	}))
	require.NoError(t, err)

	assert.True(t, svc.IsValidRole("viewer"))
	assert.True(t, svc.IsValidRole(RoleOwner))
	assert.False(t, svc.IsValidRole("unknown"))
	assert.True(t, svc.RoleSatisfies("editor", "billing"))
	assert.True(t, svc.RoleSatisfies("moderator", RoleAdmin))
	assert.False(t, svc.RoleSatisfies("viewer", RoleMember))

	ctx := context.Background()
	ws, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID: "usr_owner",
		Name:   "Custom Roles Org",
	})
	require.NoError(t, err)

	_, err = svc.AddMembership(ctx, "usr_owner", ws.ID, "usr_mod", "moderator")
	require.NoError(t, err)
	_, err = svc.AddMembership(ctx, "usr_owner", ws.ID, "usr_admin", RoleAdmin)
	require.NoError(t, err)
	_, err = svc.AddMembership(ctx, "usr_admin", ws.ID, "usr_editor", "editor")
	require.NoError(t, err)
	_, err = svc.AddMembership(ctx, "usr_admin", ws.ID, "usr_viewer", "viewer")
	require.NoError(t, err)

	// 3. Privilege escalation checks:
	// - editor (150) cannot manage memberships.
	_, err = svc.AddMembership(ctx, "usr_editor", ws.ID, "usr_other", "viewer")
	assert.ErrorIs(t, err, ErrInsufficientRole)

	// - Admin (200) cannot assign, modify, or remove moderator (250) or peer Admin (200).
	_, err = svc.AddMembership(ctx, "usr_admin", ws.ID, "usr_other", "moderator")
	assert.ErrorIs(t, err, ErrActorNotAuthorized)

	err = svc.UpdateMembershipRole(ctx, "usr_admin", ws.ID, "usr_mod", "viewer")
	assert.ErrorIs(t, err, ErrActorNotAuthorized)

	err = svc.RemoveMembership(ctx, "usr_admin", ws.ID, "usr_mod")
	assert.ErrorIs(t, err, ErrActorNotAuthorized)

	_, err = svc.AddMembership(ctx, "usr_admin", ws.ID, "usr_admin2", RoleAdmin)
	assert.ErrorIs(t, err, ErrActorNotAuthorized)

	// - Moderator (250) can manage Admin (200) and below, but not Owner (300).
	err = svc.UpdateMembershipRole(ctx, "usr_mod", ws.ID, "usr_admin", "editor")
	require.NoError(t, err)

	_, err = svc.AddMembership(ctx, "usr_mod", ws.ID, "usr_bad_owner", RoleOwner)
	assert.ErrorIs(t, err, ErrActorNotAuthorized)

	// 4. Sub-member role ("viewer": 50) can list workspace memberships.
	members, err := svc.ListWorkspaceMemberships(ctx, "usr_viewer", ws.ID)
	require.NoError(t, err)
	assert.Len(t, members, 5)

	// 5. RequireWorkspace enforces custom roles.
	type ctxIdentityKey struct{}
	mw, err := svc.RequireWorkspace("editor", MiddlewareConfig{
		IdentityResolver: func(c context.Context) (string, string, error) {
			ids, _ := c.Value(ctxIdentityKey{}).([2]string)
			return ids[0], ids[1], nil
		},
	})
	require.NoError(t, err)

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// viewer (50) < editor (150) -> 403
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/edit", nil).WithContext(context.WithValue(ctx, ctxIdentityKey{}, [2]string{"usr_viewer", ws.ID}))
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code)

	// editor (150) >= editor (150) -> 200
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/edit", nil).WithContext(context.WithValue(ctx, ctxIdentityKey{}, [2]string{"usr_editor", ws.ID}))
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
}

type failingIDGen struct {
	failWS  bool
	failMem bool
}

func (f failingIDGen) NewWorkspaceID() (string, error) {
	if f.failWS {
		return "", errors.New("ws id gen failed")
	}
	return "ws_custom_1", nil
}

func (f failingIDGen) NewMembershipID() (string, error) {
	if f.failMem {
		return "", errors.New("mem id gen failed")
	}
	return "wsm_custom_1", nil
}

func TestModelsAndContext_EdgeCases(t *testing.T) {
	assert.Nil(t, cloneWorkspace(nil))
	assert.Nil(t, cloneMembership(nil))
	assert.Nil(t, cloneWorkspaceContext(nil))

	assert.True(t, StatusActive.IsValid())
	assert.True(t, StatusSuspended.IsValid())
	assert.False(t, Status("other").IsValid())

	p := defaultRolePolicy()
	assert.True(t, p.satisfies(RoleMember, ""))
	assert.False(t, p.satisfies(Role("bad"), ""))
	assert.False(t, p.satisfies(RoleOwner, Role("bad")))
	assert.False(t, p.canAssignOrModify(Role("bad"), RoleMember))

	assert.ErrorIs(t, validateMetadata(map[string]string{"": "v"}), ErrInvalidMetadata)

	// LogValue on Workspace and Membership.
	var buf strings.Builder
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	ws := Workspace{ID: "ws_log", Name: "Secret Name", Status: StatusActive}
	mem := Membership{ID: "wsm_log", WorkspaceID: "ws_log", UserID: "usr_log", Role: RoleOwner, Status: StatusActive}
	logger.Info("audit", "ws", ws, "mem", mem)
	logged := buf.String()
	assert.Contains(t, logged, "ws_log")
	assert.NotContains(t, logged, "Secret Name")
	assert.Contains(t, logged, "wsm_log")

	// WithContext(nil) and FromContext on empty context.
	ctx := WithContext(context.Background(), nil)
	got, ok := FromContext(ctx)
	assert.False(t, ok)
	assert.Nil(t, got)
}

func TestService_OptionsAndEdgeCases(t *testing.T) {
	ctx := context.Background()
	st := newMemoryStore()
	var logBuf strings.Builder
	logger := slog.New(slog.NewTextHandler(&logBuf, nil))

	svc, err := newServiceWithStore(st, WithIDGenerator(failingIDGen{}), WithLogger(logger))
	require.NoError(t, err)

	ws, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{UserID: "usr_1", Name: "Custom ID Org"})
	require.NoError(t, err)
	assert.Equal(t, "ws_custom_1", ws.ID)
	require.NoError(t, svc.EnsureIndexes(ctx))

	// ID generator errors.
	svcFailWS, _ := newServiceWithStore(st, WithIDGenerator(failingIDGen{failWS: true}))
	_, _, err = svcFailWS.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{UserID: "usr_1", Name: "Fail"})
	assert.Error(t, err)

	svcFailMem, _ := newServiceWithStore(st, WithIDGenerator(failingIDGen{failMem: true}))
	_, _, err = svcFailMem.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{UserID: "usr_1", Name: "Fail"})
	assert.Error(t, err)

	_, err = svcFailMem.AddMembership(ctx, "usr_1", ws.ID, "usr_2", RoleMember)
	assert.Error(t, err)

	// Input validation errors across Service methods.
	_, _, err = svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{UserID: "", Name: "X"})
	assert.ErrorIs(t, err, ErrInvalidInput)
	_, _, err = svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{UserID: "usr_1", Name: ""})
	assert.ErrorIs(t, err, ErrInvalidInput)

	_, err = svc.IsValidMembership(ctx, ws.ID, "usr_1", Role("bad"))
	assert.ErrorIs(t, err, ErrInvalidRole)
	_, err = svc.IsValidMembership(ctx, "", "usr_1", RoleMember)
	assert.ErrorIs(t, err, ErrInvalidInput)

	_, err = svc.ListUserWorkspaces(ctx, "")
	assert.ErrorIs(t, err, ErrInvalidInput)
	_, err = svc.ListWorkspaceMemberships(ctx, "", ws.ID)
	assert.ErrorIs(t, err, ErrInvalidInput)

	_, err = svc.AddMembership(ctx, "usr_1", ws.ID, "usr_2", Role("bad"))
	assert.ErrorIs(t, err, ErrInvalidRole)
	_, err = svc.AddMembership(ctx, "", ws.ID, "usr_2", RoleMember)
	assert.ErrorIs(t, err, ErrInvalidInput)

	err = svc.UpdateMembershipRole(ctx, "usr_1", ws.ID, "usr_1", Role("bad"))
	assert.ErrorIs(t, err, ErrInvalidRole)
	err = svc.UpdateMembershipRole(ctx, "", ws.ID, "usr_1", RoleMember)
	assert.ErrorIs(t, err, ErrInvalidInput)

	err = svc.RemoveMembership(ctx, "", ws.ID, "usr_1")
	assert.ErrorIs(t, err, ErrInvalidInput)

	_, err = svc.GetWorkspaceByID(ctx, "ws_missing")
	assert.ErrorIs(t, err, ErrWorkspaceNotFound)

	err = svc.UpdateWorkspaceMetadata(ctx, "", nil)
	assert.ErrorIs(t, err, ErrInvalidInput)
	err = svc.UpdateWorkspaceMetadata(ctx, ws.ID, map[string]string{"$bad": "1"})
	assert.ErrorIs(t, err, ErrInvalidMetadata)

	// IsValidMembership with suspended membership & insufficient role & missing workspace.
	require.NoError(t, st.createMembership(ctx, &Membership{ID: "wsm_s", WorkspaceID: ws.ID, UserID: "usr_susp", Role: RoleMember, Status: StatusSuspended}))
	ok, err := svc.IsValidMembership(ctx, ws.ID, "usr_susp", RoleMember)
	require.NoError(t, err)
	assert.False(t, ok)

	ok, err = svc.IsValidMembership(ctx, ws.ID, "usr_1", RoleOwner)
	require.NoError(t, err)
	assert.True(t, ok)

	require.NoError(t, st.createMembership(ctx, &Membership{ID: "wsm_m", WorkspaceID: ws.ID, UserID: "usr_m", Role: RoleMember, Status: StatusActive}))
	ok, err = svc.IsValidMembership(ctx, ws.ID, "usr_m", RoleAdmin)
	require.NoError(t, err)
	assert.False(t, ok)

	// ListUserWorkspaces skips suspended/missing workspaces and suspended memberships.
	require.NoError(t, st.createMembership(ctx, &Membership{ID: "wsm_orphan", WorkspaceID: "ws_gone", UserID: "usr_1", Role: RoleMember, Status: StatusActive}))
	views, err := svc.ListUserWorkspaces(ctx, "usr_1")
	require.NoError(t, err)
	assert.Len(t, views, 1)

	st.mu.Lock()
	st.workspaces[ws.ID].Status = StatusSuspended
	st.mu.Unlock()
	views, err = svc.ListUserWorkspaces(ctx, "usr_1")
	require.NoError(t, err)
	assert.Empty(t, views)
}

func TestMiddleware_AdditionalBranches(t *testing.T) {
	svc, st := newTestService(t)
	ctx := context.Background()

	// defaultSessionIdentityResolver without session in context.
	_, _, err := defaultSessionIdentityResolver(ctx)
	assert.Error(t, err)

	// Too many configs / invalid minRole.
	_, err = svc.RequireWorkspace(RoleMember, MiddlewareConfig{}, MiddlewareConfig{})
	assert.Error(t, err)
	_, err = svc.RequireWorkspace(Role("bad"))
	assert.ErrorIs(t, err, ErrInvalidRole)

	// isCanonicalRequestPath edge cases.
	assert.False(t, isCanonicalRequestPath("", ""))
	assert.False(t, isCanonicalRequestPath("no-slash", ""))
	assert.True(t, isCanonicalRequestPath("/", ""))
	assert.False(t, isCanonicalRequestPath("//", ""))
	assert.False(t, isCanonicalRequestPath("/a\\b", ""))
	assert.False(t, isCanonicalRequestPath("/a\x00b", ""))
	assert.False(t, isCanonicalRequestPath("/a//b", ""))
	assert.False(t, isCanonicalRequestPath("/./a", ""))
	assert.True(t, isPathExcluded("/public", "", []string{"/public/*"}))
	assert.False(t, isPathExcluded("/other", "", []string{"", "/public/*"}))

	ws, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{UserID: "usr_owner", Name: "MW Edge"})
	require.NoError(t, err)
	require.NoError(t, st.createMembership(ctx, &Membership{ID: "wsm_s", WorkspaceID: ws.ID, UserID: "usr_susp", Role: RoleMember, Status: StatusSuspended}))

	type ctxIdentityKey struct{}
	var customErrStatus int
	mw, err := svc.RequireWorkspace(RoleMember, MiddlewareConfig{
		IdentityResolver: func(c context.Context) (string, string, error) {
			ids, _ := c.Value(ctxIdentityKey{}).([2]string)
			return ids[0], ids[1], nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, status int, _ error) {
			customErrStatus = status
			w.WriteHeader(status)
		},
	})
	require.NoError(t, err)
	h := mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))

	// Suspended membership -> 403 via custom ErrorHandler.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api", nil).WithContext(context.WithValue(ctx, ctxIdentityKey{}, [2]string{"usr_susp", ws.ID})))
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Equal(t, http.StatusForbidden, customErrStatus)

	// Suspended workspace -> 403.
	st.mu.Lock()
	st.workspaces[ws.ID].Status = StatusSuspended
	st.mu.Unlock()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api", nil).WithContext(context.WithValue(ctx, ctxIdentityKey{}, [2]string{"usr_owner", ws.ID})))
	assert.Equal(t, http.StatusForbidden, rec.Code)

	// Missing workspace with valid membership -> 403.
	st.mu.Lock()
	delete(st.workspaces, ws.ID)
	st.mu.Unlock()
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api", nil).WithContext(context.WithValue(ctx, ctxIdentityKey{}, [2]string{"usr_owner", ws.ID})))
	assert.Equal(t, http.StatusForbidden, rec.Code)

	// IsValidMembership with missing workspace -> (false, nil).
	ok, err := svc.IsValidMembership(ctx, ws.ID, "usr_owner", RoleMember)
	require.NoError(t, err)
	assert.False(t, ok)
}

func TestContextCloningIsolation(t *testing.T) {
	wc := &WorkspaceContext{
		Workspace:  &Workspace{ID: "ws_1", Metadata: map[string]string{"tier": "free"}},
		Membership: &Membership{ID: "wsm_1", UserID: "usr_1", Role: RoleOwner},
	}

	ctx := WithContext(context.Background(), wc)
	wc.Workspace.Metadata["tier"] = "mutated"

	extracted, ok := FromContext(ctx)
	require.True(t, ok)
	assert.Equal(t, "free", extracted.Workspace.Metadata["tier"])

	extracted.Workspace.Metadata["tier"] = "tampered"
	extracted2, ok := FromContext(ctx)
	require.True(t, ok)
	assert.Equal(t, "free", extracted2.Workspace.Metadata["tier"])
}

func TestRequireWorkspace_ExcludedPathsValidation(t *testing.T) {
	svc, _ := newTestService(t)

	invalidPatterns := []string{
		"",
		" /health",
		"health",
		"/health?foo=bar",
		"/health#frag",
		"/*",
		"/public/../*",
		"/./*",
		"/public/*/items",
	}
	for _, pat := range invalidPatterns {
		mw, err := svc.RequireWorkspace(RoleMember, MiddlewareConfig{ExcludedPaths: []string{pat}})
		assert.Error(t, err, "expected error for excluded path %q", pat)
		assert.Nil(t, mw)
	}
}

func TestRequireWorkspace_Middleware(t *testing.T) {
	svc, store := newTestService(t)
	ctx := context.Background()

	ws, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID: "usr_owner",
		Name:   "MW Org",
	})
	require.NoError(t, err)

	require.NoError(t, store.createMembership(ctx, &Membership{
		ID: "wsm_mem", WorkspaceID: ws.ID, UserID: "usr_mem", Role: RoleMember, Status: StatusActive,
	}))

	type ctxIdentityKey struct{}
	withIdentity := func(uid, wsID string) func(http.Handler) http.Handler {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				c := context.WithValue(r.Context(), ctxIdentityKey{}, [2]string{uid, wsID})
				next.ServeHTTP(w, r.WithContext(c))
			})
		}
	}
	resolver := func(c context.Context) (string, string, error) {
		ids, ok := c.Value(ctxIdentityKey{}).([2]string)
		if !ok || ids[0] == "" {
			return "", "", errors.New("no user")
		}
		if ids[1] == "" {
			return ids[0], "", errors.New("no workspace")
		}
		return ids[0], ids[1], nil
	}

	mw, err := svc.RequireWorkspace(RoleAdmin, MiddlewareConfig{
		IdentityResolver: resolver,
		ExcludedPaths:    []string{"/health", "/public/*"},
	})
	require.NoError(t, err)

	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, ok := FromContext(r.Context())
		if !ok {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("excluded"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(map[string]string{"ws": got.Workspace.ID, "role": string(got.Membership.Role)})
	}))

	// 1. Excluded path bypasses workspace check.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, "excluded", rec.Body.String())

	// 2. Path traversal and encoded RawPath attempts must NOT bypass auth.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/public/../secret", nil)
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/public/foo", nil)
	req.URL.RawPath = "/public/%2e%2e/secret"
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	// 3. Unauthenticated request -> 401.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/items", nil)
	handler.ServeHTTP(rec, req)
	assert.Equal(t, http.StatusUnauthorized, rec.Code)

	// 4. Missing workspace -> 403.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/items", nil)
	withIdentity("usr_owner", "")(handler).ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code)

	// 5. Insufficient role (Member < Admin) -> 403.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/items", nil)
	withIdentity("usr_mem", ws.ID)(handler).ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code)

	// 6. LOW-1: Non-member targeting non-existent or existing workspace both return uniform 403.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/items", nil)
	withIdentity("usr_outsider", "ws_does_not_exist")(handler).ServeHTTP(rec, req)
	assert.Equal(t, http.StatusForbidden, rec.Code)

	// 7. LOW-1: Whitespace-padded IDs from custom resolver are trimmed and accepted.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodGet, "/api/items", nil)
	withIdentity(" usr_owner ", " "+ws.ID+" ")(handler).ServeHTTP(rec, req)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Contains(t, rec.Body.String(), ws.ID)
}

func TestService_DeleteWorkspace(t *testing.T) {
	ctx := context.Background()

	t.Run("input validation", func(t *testing.T) {
		svc, _ := newTestService(t)
		assert.ErrorIs(t, svc.DeleteWorkspace(ctx, "", "ws_1"), ErrInvalidInput)
		assert.ErrorIs(t, svc.DeleteWorkspace(ctx, "   ", "ws_1"), ErrInvalidInput)
		assert.ErrorIs(t, svc.DeleteWorkspace(ctx, "usr_1", ""), ErrInvalidInput)
		assert.ErrorIs(t, svc.DeleteWorkspace(ctx, "usr_1", "   "), ErrInvalidInput)
	})

	t.Run("not found and authorization checks", func(t *testing.T) {
		svc, st := newTestService(t)
		roleModerator := Role("moderator")
		svcCustom, err := newServiceWithStore(st, WithAdditionalRoles(map[Role]int{roleModerator: 250}))
		require.NoError(t, err)

		ws, _, err := svcCustom.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
			UserID: "usr_owner",
			Name:   "Alpha",
		})
		require.NoError(t, err)

		_, err = svcCustom.AddMembership(ctx, "usr_owner", ws.ID, "usr_admin", RoleAdmin)
		require.NoError(t, err)
		_, err = svcCustom.AddMembership(ctx, "usr_owner", ws.ID, "usr_member", RoleMember)
		require.NoError(t, err)
		_, err = svcCustom.AddMembership(ctx, "usr_owner", ws.ID, "usr_mod", roleModerator)
		require.NoError(t, err)
		_, err = svcCustom.AddMembership(ctx, "usr_owner", ws.ID, "usr_susp_owner", RoleOwner)
		require.NoError(t, err)

		st.mu.Lock()
		st.memberships[memKey(ws.ID, "usr_susp_owner")].Status = StatusSuspended
		st.mu.Unlock()

		assert.ErrorIs(t, svcCustom.DeleteWorkspace(ctx, "usr_owner", "ws_missing"), ErrWorkspaceNotFound)
		assert.ErrorIs(t, svcCustom.DeleteWorkspace(ctx, "usr_outsider", ws.ID), ErrMembershipNotFound)
		assert.ErrorIs(t, svcCustom.DeleteWorkspace(ctx, "usr_susp_owner", ws.ID), ErrSuspendedMembership)
		assert.ErrorIs(t, svcCustom.DeleteWorkspace(ctx, "usr_member", ws.ID), ErrInsufficientRole)
		assert.ErrorIs(t, svcCustom.DeleteWorkspace(ctx, "usr_admin", ws.ID), ErrInsufficientRole)
		assert.ErrorIs(t, svcCustom.DeleteWorkspace(ctx, "usr_mod", ws.ID), ErrInsufficientRole)

		// Workspace and memberships remain intact after rejected attempts.
		got, err := svc.GetWorkspaceByID(ctx, ws.ID)
		require.NoError(t, err)
		assert.Equal(t, ws.ID, got.ID)
	})

	t.Run("hard-deletes workspace and all memberships while isolating other workspaces", func(t *testing.T) {
		svc, st := newTestService(t)

		wsTarget, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
			UserID:   "usr_owner",
			Name:     "Erase Me",
			Metadata: map[string]string{"gdpr": "erasure"},
		})
		require.NoError(t, err)
		_, err = svc.AddMembership(ctx, "usr_owner", wsTarget.ID, "usr_member", RoleMember)
		require.NoError(t, err)

		wsOther, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
			UserID: "usr_owner",
			Name:   "Keep Me",
		})
		require.NoError(t, err)
		_, err = svc.AddMembership(ctx, "usr_owner", wsOther.ID, "usr_member", RoleMember)
		require.NoError(t, err)

		// Whitespace-trimmed IDs succeed even for sole/multi-member erasure.
		require.NoError(t, svc.DeleteWorkspace(ctx, " usr_owner ", " "+wsTarget.ID+" "))

		_, err = svc.GetWorkspaceByID(ctx, wsTarget.ID)
		assert.ErrorIs(t, err, ErrWorkspaceNotFound)

		valid, err := svc.IsValidMembership(ctx, wsTarget.ID, "usr_owner", RoleMember)
		require.NoError(t, err)
		assert.False(t, valid)

		valid, err = svc.IsValidMembership(ctx, wsTarget.ID, "usr_member", RoleMember)
		require.NoError(t, err)
		assert.False(t, valid)

		ownerWorkspaces, err := svc.ListUserWorkspaces(ctx, "usr_owner")
		require.NoError(t, err)
		require.Len(t, ownerWorkspaces, 1)
		assert.Equal(t, wsOther.ID, ownerWorkspaces[0].Workspace.ID)

		memberWorkspaces, err := svc.ListUserWorkspaces(ctx, "usr_member")
		require.NoError(t, err)
		require.Len(t, memberWorkspaces, 1)
		assert.Equal(t, wsOther.ID, memberWorkspaces[0].Workspace.ID)

		remaining, err := st.listWorkspaceMemberships(ctx, wsTarget.ID)
		require.NoError(t, err)
		assert.Empty(t, remaining)
	})

	t.Run("allows active owner to delete suspended workspace", func(t *testing.T) {
		svc, st := newTestService(t)
		ws, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
			UserID: "usr_owner",
			Name:   "Suspended Org",
		})
		require.NoError(t, err)

		st.mu.Lock()
		st.workspaces[ws.ID].Status = StatusSuspended
		st.mu.Unlock()

		require.NoError(t, svc.DeleteWorkspace(ctx, "usr_owner", ws.ID))

		_, err = svc.GetWorkspaceByID(ctx, ws.ID)
		assert.ErrorIs(t, err, ErrWorkspaceNotFound)
	})
}

func TestService_WorkspaceData(t *testing.T) {
	ctx := context.Background()

	t.Run("create with arbitrary data and clone isolation", func(t *testing.T) {
		svc, _ := newTestService(t)

		largeValue := strings.Repeat("x", maxMetadataValueLen+128)
		inputData := make(map[string]string, maxMetadataKeys+10)
		for i := range maxMetadataKeys + 10 {
			inputData[fmt.Sprintf("key_%d", i)] = "val"
		}
		inputData["large"] = largeValue

		ws, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
			UserID: "usr_owner",
			Name:   "Data Org",
			Data:   inputData,
		})
		require.NoError(t, err)
		assert.Equal(t, largeValue, ws.Data["large"])
		assert.Len(t, ws.Data, maxMetadataKeys+11)

		// Mutating caller input or returned workspace does not affect stored state.
		inputData["large"] = "mutated_input"
		ws.Data["large"] = "mutated_returned"

		got, err := svc.GetWorkspaceByID(ctx, ws.ID)
		require.NoError(t, err)
		assert.Equal(t, largeValue, got.Data["large"])
	})

	t.Run("rejects invalid data keys and invalid UTF-8", func(t *testing.T) {
		svc, _ := newTestService(t)
		ws, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
			UserID: "usr_owner",
			Name:   "Valid Org",
		})
		require.NoError(t, err)

		invalidMaps := []map[string]string{
			{"": "empty"},
			{"$set": "operator"},
			{"nested.key": "dot"},
			{"null\x00byte": "ctrl"},
			{"\xff": "bad_utf8_key"},
			{"ok": "\xff"},
		}
		for _, bad := range invalidMaps {
			_, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
				UserID: "usr_owner",
				Name:   "Bad Org",
				Data:   bad,
			})
			assert.ErrorIs(t, err, ErrInvalidData)

			err = svc.UpdateWorkspaceData(ctx, "usr_owner", ws.ID, bad)
			assert.ErrorIs(t, err, ErrInvalidData)
		}
	})

	t.Run("input validation, RBAC, status checks, and unset", func(t *testing.T) {
		svc, st := newTestService(t)
		ws, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
			UserID: "usr_owner",
			Name:   "RBAC Data Org",
		})
		require.NoError(t, err)

		_, err = svc.AddMembership(ctx, "usr_owner", ws.ID, "usr_admin", RoleAdmin)
		require.NoError(t, err)
		_, err = svc.AddMembership(ctx, "usr_owner", ws.ID, "usr_member", RoleMember)
		require.NoError(t, err)
		_, err = svc.AddMembership(ctx, "usr_owner", ws.ID, "usr_susp_admin", RoleAdmin)
		require.NoError(t, err)

		st.mu.Lock()
		st.memberships[memKey(ws.ID, "usr_susp_admin")].Status = StatusSuspended
		st.mu.Unlock()

		assert.ErrorIs(t, svc.UpdateWorkspaceData(ctx, "", ws.ID, map[string]string{"a": "1"}), ErrInvalidInput)
		assert.ErrorIs(t, svc.UpdateWorkspaceData(ctx, "usr_owner", "   ", map[string]string{"a": "1"}), ErrInvalidInput)
		assert.ErrorIs(t, svc.UpdateWorkspaceData(ctx, "usr_owner", "ws_missing", map[string]string{"a": "1"}), ErrMembershipNotFound)
		assert.ErrorIs(t, svc.UpdateWorkspaceData(ctx, "usr_outsider", ws.ID, map[string]string{"a": "1"}), ErrMembershipNotFound)
		assert.ErrorIs(t, svc.UpdateWorkspaceData(ctx, "usr_susp_admin", ws.ID, map[string]string{"a": "1"}), ErrSuspendedMembership)
		assert.ErrorIs(t, svc.UpdateWorkspaceData(ctx, "usr_member", ws.ID, map[string]string{"a": "1"}), ErrInsufficientRole)

		// Admin and Owner can update data.
		require.NoError(t, svc.UpdateWorkspaceData(ctx, " usr_admin ", " "+ws.ID+" ", map[string]string{"theme": "dark"}))
		got, err := svc.GetWorkspaceByID(ctx, ws.ID)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"theme": "dark"}, got.Data)

		// Nil data clears Data.
		require.NoError(t, svc.UpdateWorkspaceData(ctx, "usr_owner", ws.ID, nil))
		got, err = svc.GetWorkspaceByID(ctx, ws.ID)
		require.NoError(t, err)
		assert.Nil(t, got.Data)

		// Suspended workspace rejects UpdateWorkspaceData.
		st.mu.Lock()
		st.workspaces[ws.ID].Status = StatusSuspended
		st.mu.Unlock()
		assert.ErrorIs(t, svc.UpdateWorkspaceData(ctx, "usr_owner", ws.ID, map[string]string{"theme": "light"}), ErrSuspendedWorkspace)
	})
}

func strPtr(s string) *string {
	return &s
}

func TestService_PatchWorkspaceData(t *testing.T) {
	ctx := context.Background()

	t.Run("partial set and unset preserves untouched keys", func(t *testing.T) {
		svc, _ := newTestService(t)
		ws, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
			UserID: "usr_owner",
			Name:   "Patch Org",
			Data:   map[string]string{"keep": "yes", "change": "old", "remove": "bye"},
		})
		require.NoError(t, err)

		err = svc.PatchWorkspaceData(ctx, "usr_owner", ws.ID, map[string]*string{
			"change": strPtr("new"),
			"added":  strPtr("fresh"),
			"remove": nil,
		})
		require.NoError(t, err)

		got, err := svc.GetWorkspaceByID(ctx, ws.ID)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{
			"keep":   "yes",
			"change": "new",
			"added":  "fresh",
		}, got.Data)
		assert.Equal(t, int64(2), got.Version)
	})

	t.Run("empty or nil patch is a no-op after input validation", func(t *testing.T) {
		svc, _ := newTestService(t)
		ws, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
			UserID: "usr_owner",
			Name:   "Noop Org",
			Data:   map[string]string{"keep": "yes"},
		})
		require.NoError(t, err)

		require.NoError(t, svc.PatchWorkspaceData(ctx, "usr_owner", ws.ID, nil))
		require.NoError(t, svc.PatchWorkspaceData(ctx, "usr_owner", ws.ID, map[string]*string{}))

		got, err := svc.GetWorkspaceByID(ctx, ws.ID)
		require.NoError(t, err)
		assert.Equal(t, int64(1), got.Version)
		assert.Equal(t, map[string]string{"keep": "yes"}, got.Data)
	})

	t.Run("rejects invalid keys and invalid UTF-8", func(t *testing.T) {
		svc, _ := newTestService(t)
		ws, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
			UserID: "usr_owner",
			Name:   "Invalid Patch Org",
		})
		require.NoError(t, err)

		invalidPatches := []map[string]*string{
			{"": strPtr("empty")},
			{"$set": strPtr("operator")},
			{"nested.key": nil},
			{"null\x00byte": strPtr("ctrl")},
			{"\xff": strPtr("bad_utf8_key")},
			{"ok": strPtr("\xff")},
		}
		for _, bad := range invalidPatches {
			err = svc.PatchWorkspaceData(ctx, "usr_owner", ws.ID, bad)
			assert.ErrorIs(t, err, ErrInvalidData)
		}
	})

	t.Run("input validation, RBAC, and status checks", func(t *testing.T) {
		svc, st := newTestService(t)
		ws, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
			UserID: "usr_owner",
			Name:   "RBAC Patch Org",
		})
		require.NoError(t, err)

		_, err = svc.AddMembership(ctx, "usr_owner", ws.ID, "usr_admin", RoleAdmin)
		require.NoError(t, err)
		_, err = svc.AddMembership(ctx, "usr_owner", ws.ID, "usr_member", RoleMember)
		require.NoError(t, err)
		_, err = svc.AddMembership(ctx, "usr_owner", ws.ID, "usr_susp_admin", RoleAdmin)
		require.NoError(t, err)

		st.mu.Lock()
		st.memberships[memKey(ws.ID, "usr_susp_admin")].Status = StatusSuspended
		st.mu.Unlock()

		patch := map[string]*string{"a": strPtr("1")}
		assert.ErrorIs(t, svc.PatchWorkspaceData(ctx, "", ws.ID, patch), ErrInvalidInput)
		assert.ErrorIs(t, svc.PatchWorkspaceData(ctx, "usr_owner", "   ", patch), ErrInvalidInput)
		assert.ErrorIs(t, svc.PatchWorkspaceData(ctx, "usr_owner", "ws_missing", patch), ErrMembershipNotFound)
		assert.ErrorIs(t, svc.PatchWorkspaceData(ctx, "usr_outsider", ws.ID, patch), ErrMembershipNotFound)
		assert.ErrorIs(t, svc.PatchWorkspaceData(ctx, "usr_member", ws.ID, map[string]*string{}), ErrInsufficientRole)
		assert.ErrorIs(t, svc.PatchWorkspaceData(ctx, "usr_susp_admin", ws.ID, patch), ErrSuspendedMembership)
		assert.ErrorIs(t, svc.PatchWorkspaceData(ctx, "usr_member", ws.ID, patch), ErrInsufficientRole)

		require.NoError(t, svc.PatchWorkspaceData(ctx, " usr_admin ", " "+ws.ID+" ", patch))
		got, err := svc.GetWorkspaceByID(ctx, ws.ID)
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"a": "1"}, got.Data)

		st.mu.Lock()
		st.workspaces[ws.ID].Status = StatusSuspended
		st.mu.Unlock()
		assert.ErrorIs(t, svc.PatchWorkspaceData(ctx, "usr_owner", ws.ID, patch), ErrSuspendedWorkspace)
	})
}

func TestService_UpdateWorkspaceName(t *testing.T) {
	ctx := context.Background()

	svc, st := newTestService(t)
	ws, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID: "usr_owner",
		Name:   "Original Name",
	})
	require.NoError(t, err)

	_, err = svc.AddMembership(ctx, "usr_owner", ws.ID, "usr_admin", RoleAdmin)
	require.NoError(t, err)
	_, err = svc.AddMembership(ctx, "usr_owner", ws.ID, "usr_member", RoleMember)
	require.NoError(t, err)
	_, err = svc.AddMembership(ctx, "usr_owner", ws.ID, "usr_susp_admin", RoleAdmin)
	require.NoError(t, err)

	st.mu.Lock()
	st.memberships[memKey(ws.ID, "usr_susp_admin")].Status = StatusSuspended
	st.mu.Unlock()

	assert.ErrorIs(t, svc.UpdateWorkspaceName(ctx, "", ws.ID, "New Name"), ErrInvalidInput)
	assert.ErrorIs(t, svc.UpdateWorkspaceName(ctx, "usr_owner", "   ", "New Name"), ErrInvalidInput)
	assert.ErrorIs(t, svc.UpdateWorkspaceName(ctx, "usr_owner", ws.ID, "   "), ErrInvalidInput)
	assert.ErrorIs(t, svc.UpdateWorkspaceName(ctx, "usr_owner", ws.ID, "\xff"), ErrInvalidInput)
	assert.ErrorIs(t, svc.UpdateWorkspaceName(ctx, "usr_owner", ws.ID, "Bad\x00Name"), ErrInvalidInput)
	assert.ErrorIs(t, svc.UpdateWorkspaceName(ctx, "usr_owner", ws.ID, "Bad\nName"), ErrInvalidInput)
	assert.ErrorIs(t, svc.UpdateWorkspaceName(ctx, "usr_owner", ws.ID, strings.Repeat("a", maxWorkspaceNameLen+1)), ErrInvalidInput)
	assert.ErrorIs(t, svc.UpdateWorkspaceName(ctx, "usr_owner", "ws_missing", "New Name"), ErrMembershipNotFound)
	assert.ErrorIs(t, svc.UpdateWorkspaceName(ctx, "usr_outsider", ws.ID, "New Name"), ErrMembershipNotFound)
	assert.ErrorIs(t, svc.UpdateWorkspaceName(ctx, "usr_susp_admin", ws.ID, "New Name"), ErrSuspendedMembership)
	assert.ErrorIs(t, svc.UpdateWorkspaceName(ctx, "usr_member", ws.ID, "New Name"), ErrInsufficientRole)

	require.NoError(t, svc.UpdateWorkspaceName(ctx, " usr_admin ", " "+ws.ID+" ", "  Renamed Org  "))
	got, err := svc.GetWorkspaceByID(ctx, ws.ID)
	require.NoError(t, err)
	assert.Equal(t, "Renamed Org", got.Name)
	assert.Equal(t, int64(5), got.Version)

	st.mu.Lock()
	st.workspaces[ws.ID].Status = StatusSuspended
	st.mu.Unlock()
	assert.ErrorIs(t, svc.UpdateWorkspaceName(ctx, "usr_owner", ws.ID, "Another Name"), ErrSuspendedWorkspace)
}

func TestService_ValidateMembership(t *testing.T) {
	ctx := context.Background()

	st := newMemoryStore()
	svc, err := newServiceWithStore(st, WithAdditionalRoles(map[Role]int{
		Role("editor"): 150,
	}))
	require.NoError(t, err)
	ws, _, err := svc.CreateWorkspaceForUser(ctx, CreateWorkspaceInput{
		UserID: "usr_owner",
		Name:   "Validate Org",
	})
	require.NoError(t, err)

	_, err = svc.AddMembership(ctx, "usr_owner", ws.ID, "usr_editor", Role("editor"))
	require.NoError(t, err)
	_, err = svc.AddMembership(ctx, "usr_owner", ws.ID, "usr_susp", RoleMember)
	require.NoError(t, err)

	st.mu.Lock()
	st.memberships[memKey(ws.ID, "usr_susp")].Status = StatusSuspended
	st.mu.Unlock()

	// Validation errors
	_, err = svc.ValidateMembership(ctx, ws.ID, "usr_owner", Role("unknown"))
	assert.ErrorIs(t, err, ErrInvalidRole)
	_, err = svc.ValidateMembership(ctx, "", "usr_owner", RoleMember)
	assert.ErrorIs(t, err, ErrInvalidInput)
	_, err = svc.ValidateMembership(ctx, ws.ID, "   ", RoleMember)
	assert.ErrorIs(t, err, ErrInvalidInput)

	// Membership & role errors
	_, err = svc.ValidateMembership(ctx, ws.ID, "usr_missing", "")
	assert.ErrorIs(t, err, ErrMembershipNotFound)
	_, err = svc.ValidateMembership(ctx, ws.ID, "usr_susp", "")
	assert.ErrorIs(t, err, ErrSuspendedMembership)
	_, err = svc.ValidateMembership(ctx, ws.ID, "usr_editor", RoleAdmin)
	assert.ErrorIs(t, err, ErrInsufficientRole)

	// Success with empty minRole and custom role, plus clone isolation
	mem, err := svc.ValidateMembership(ctx, " "+ws.ID+" ", " usr_editor ", RoleMember)
	require.NoError(t, err)
	assert.Equal(t, Role("editor"), mem.Role)
	assert.Equal(t, ws.ID, mem.WorkspaceID)
	assert.Equal(t, "usr_editor", mem.UserID)

	mem.Role = RoleOwner
	memAgain, err := svc.ValidateMembership(ctx, ws.ID, "usr_editor", "")
	require.NoError(t, err)
	assert.Equal(t, Role("editor"), memAgain.Role)

	// Workspace missing / suspended
	st.mu.Lock()
	st.workspaces[ws.ID].Status = StatusSuspended
	st.mu.Unlock()
	_, err = svc.ValidateMembership(ctx, ws.ID, "usr_owner", RoleMember)
	assert.ErrorIs(t, err, ErrSuspendedWorkspace)

	st.mu.Lock()
	delete(st.workspaces, ws.ID)
	st.mu.Unlock()
	_, err = svc.ValidateMembership(ctx, ws.ID, "usr_owner", RoleMember)
	assert.ErrorIs(t, err, ErrWorkspaceNotFound)
}
