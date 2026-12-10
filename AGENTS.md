# go-mongodb-workspace

## Validation commands

Run the tests and linter after every code change. The module uses Go 1.26 and is a single `workspace` package at the repository root.

- Build: `go build ./...`
- Full test script: `./test.sh`
- Direct equivalent: `go test -cover -timeout 30s ./...`
- Lint: `./lint.sh` (or `golangci-lint run`)

MongoDB integration tests create and drop a unique database; when running `go test` directly without `MONGODB_URI`, those tests skip while the hermetic service, RBAC, and middleware tests still run.

For Go edits, follow `.github/instructions/go.instructions.md`: use `gofmt`/`goimports`, preserve parent contexts, and write explicit, wrapped errors.

## Architecture

- `Service` is the sole public lifecycle boundary coordinating multi-tenant `Workspace` and `Membership` operations.
- `store` and `mongoStore` are unexported so external callers cannot bypass `Service` validation or RBAC.
- `RequireWorkspace(minRole)` integrates with `github.com/stfsy/go-mongodb-session` (`session.UserIDFromContext`, `session.WorkspaceIDFromContext`) to enforce active workspace/membership status and role hierarchy, injecting a cloned `*WorkspaceContext` via `WithContext`.
- `mongoStore` is the internal `store` implementation. It creates unique/lookup indexes and builds all MongoDB filters, updates, sorts, and index keys through `github.com/stfsy/go-mongodb-queries`.
- Store, service, and context boundaries are mutation-isolation boundaries (`cloneWorkspace`, `cloneMembership`, `cloneMetadata`).
- Metadata keys are validated recursively (`validateMetadata`) to reject empty keys, `$` prefixes, `.`, and null bytes.
