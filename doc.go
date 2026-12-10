// Package workspace provides multi-tenant workspace isolation, membership RBAC,
// and user/workspace lifecycle management backed by MongoDB and github.com/stfsy/go-mongodb-session.
//
// It resolves the authenticated user and active workspace from the request context
// (populated by session.Service.RequireSession), enforces active status and role
// hierarchy invariants, and injects a cloned WorkspaceContext into the request context.
package workspace
