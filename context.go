package workspace

import "context"

type contextKey struct {
	name string
}

var workspaceContextKey = &contextKey{name: "workspace_context"}

// WorkspaceContext encapsulates the active workspace and verified membership.
type WorkspaceContext struct {
	Workspace  *Workspace
	Membership *Membership
}

// WithContext injects a cloned WorkspaceContext into the provided context.Context.
func WithContext(ctx context.Context, wc *WorkspaceContext) context.Context {
	if wc == nil {
		return context.WithValue(ctx, workspaceContextKey, (*WorkspaceContext)(nil))
	}
	return context.WithValue(ctx, workspaceContextKey, cloneWorkspaceContext(wc))
}

// FromContext extracts a cloned WorkspaceContext from the context if present.
func FromContext(ctx context.Context) (*WorkspaceContext, bool) {
	wc, ok := ctx.Value(workspaceContextKey).(*WorkspaceContext)
	if !ok || wc == nil {
		return nil, false
	}
	return cloneWorkspaceContext(wc), true
}
