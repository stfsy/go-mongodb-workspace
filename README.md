# Go MongoDB Workspace

A decoupled, domain-agnostic Go package for multi-tenant workspace isolation and membership RBAC backed by MongoDB and [`github.com/stfsy/go-mongodb-session`](https://github.com/stfsy/go-mongodb-session).

---

## 1. Architectural Tenets

1. **Session-Backed Tenant Isolation (No Header Spoofing)**:
   - `RequireWorkspace(minRole)` resolves `userID` and `workspaceID` strictly from the authenticated `go-mongodb-session` request context (`session.UserIDFromContext`, `session.WorkspaceIDFromContext`) by default, eliminating header-based tenant spoofing.
   - Verifies active `Workspace`, active `Membership`, and `Membership.Role.Satisfies(minRole)` before injecting a cloned `*WorkspaceContext` via `WithContext`.

2. **Hierarchical RBAC & Sole-Owner Protection**:
   - Built-in roles use levels `RoleOwner` (`300`) > `RoleAdmin` (`200`) > `RoleMember` (`100`).
   - Additional custom flat roles can be registered via `WithAdditionalRoles(map[Role]int{...})` with levels in `[1, 299]` excluding `100` and `200` (equal-level custom roles are interchangeable for authorization checks).
   - `RoleAdmin` (`200`) is the minimum role required to manage memberships, non-owners can only assign/modify/remove roles strictly below their own level, and `RoleOwner` is protected by `ErrSoleOwnerLockout`.

3. **Workspace & Membership Lifecycle**:
   - `CreateWorkspaceForUser` creates a `Workspace` and assigns the caller as `RoleOwner`, keeping user/authentication management outside this module.
   - `UpdateWorkspaceData` allows an active `RoleAdmin` or `RoleOwner` to update arbitrary non-metadata `Data` (`map[string]string`) on an active workspace (or pass `nil` to unset it).
   - `DeleteWorkspace` permanently hard-deletes a workspace and all of its memberships for GDPR/data-privacy erasure; it requires an active `RoleOwner` and is permitted even when the workspace is `StatusSuspended`.

4. **Mutation Isolation & BSON-Safe Metadata / Data**:
   - `Workspace`, `Membership`, `Metadata`, and `Data` maps are deep-cloned across store, service, and context boundaries.
   - `Metadata` keys are bounded and validated (`ErrInvalidMetadata`), while `Data` keys are validated via `go-mongodb-queries` (`mq.ValidateMapKey`, rejecting empty keys, `.`, leading `$`, and control characters) plus UTF-8 checks (`ErrInvalidData`) without `Metadata`'s key-count or value-size limits.

5. **Sanitized Middleware Responses**:
   - Rejects requests with sanitized RFC-style JSON problem details (no internal error leakage) while logging full causes via `log/slog`.
   - `ExcludedPaths` rejects path-traversal sequences (`.`, `..`, `//`, `\`, `%2e`, `%2f`, `%5c`, `%00`).

---

## 2. Package Structure

```text
go-mongodb-workspace/
├── go.mod
├── doc.go
├── README.md
├── models.go             # Workspace, Membership, Role, Status, cloning & metadata/data validation
├── store.go              # Unexported store interface and exported sentinel errors
├── mongo_store.go        # Unexported MongoDB v2 store implementation using go-mongodb-queries
├── mongo_store_test.go   # Integration tests for MongoStore against local MongoDB
├── service.go            # Lifecycle, RBAC, and social provisioning service
├── context.go            # WithContext / FromContext helpers for WorkspaceContext
├── middleware.go         # net/http RequireWorkspace middleware
└── workspace_test.go     # Hermetic unit tests for service, RBAC, context isolation, and middleware
```

---

## 3. Running Tests

```bash
# Unit tests (MongoDB tests skip if MONGODB_URI is unset)
go test -cover -timeout 30s ./...

# Full suite with MongoDB
MONGODB_URI="mongodb://127.0.0.1:27017" ./test.sh
```
