# Security Findings & Remediation Log (`FINDINGS.md`)

This document records the security findings identified during the security reviews of `github.com/stfsy/go-mongodb-workspace` and their remediations.

---

## Summary of Remediated Findings

| Finding ID | Vulnerability / Finding | Severity | Status | Primary Files | Remediation Summary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **HIGH-1** | TOCTOU Race, Write-Skew & Standalone Sole-Owner Lockout Race in Membership Mutations | **HIGH** | `remediated` | `models.go`, `store.go`, `mongo_store.go`, `service.go` | Moved actor auth, target `StatusActive`, and sole-owner checks inside `MongoStore` transactions with `Membership.Version` CAS, and added `Workspace.Version` CAS bumped before membership writes to prevent disjoint-write write-skew. |
| **HIGH-2** | `ExcludedPaths` Pre-Clean Check Allows Global Auth Bypass via Uncleaned Wildcards | **HIGH** | `remediated` | `middleware.go` | Ported `validateExcludedPath` and `isCanonicalRequestPath` (`Path` + `RawPath`) from `go-mongodb-session`; `RequireWorkspace` returns `(middleware, error)` and rejects uncleaned/wildcard-root patterns upfront. |
| **MEDIUM-1** | Over-Broad `isTransactionUnsupportedError` Fallback & Metadata Validation Gaps | **MEDIUM** | `remediated` | `models.go`, `mongo_store.go` | Replaced error-string sniffing with explicit `MongoConfig.DisableTransactions` (default `false`, fail-closed). Restricted `Workspace.Metadata` to flat `map[string]string` with `maxMetadataKeys = 64`, `maxMetadataKeyLen = 128`, `maxMetadataValueLen = 4096`, UTF-8 checks, and `$`/`.`/`\x00` key rejection. |
| **MEDIUM-2** | Non-Atomic `CreateWorkspaceForUser` & Missing `Workspace.Status` Checks on Mutations | **MEDIUM** | `remediated` | `store.go`, `mongo_store.go`, `service.go` | Added `CreateWorkspaceWithMembership` (transactions or `context.WithoutCancel` compensating rollback); enforced `Workspace.Status == StatusActive` in `AddMembership`, `UpdateMembershipRole`, `RemoveMembership`, and `UpdateWorkspaceMetadata`. |
| **MEDIUM-3** | Unpaginated `findMemberships` | **MEDIUM** | `remediated` | `mongo_store.go` | Added deterministic `_id` sort and `SetLimit(maxMembershipListLimit)` (`500`) to `findMemberships`. |
| **LOW-1** | `Role.Satisfies("")` Accepting Invalid Roles, Workspace-Existence Oracle, & Untrimmed IDs | **LOW** | `remediated` | `models.go`, `middleware.go`, `service.go` | `Role.Satisfies("")` requires `r.IsValid()`; `RequireWorkspace` trims resolver IDs and verifies `GetMembership` before `GetWorkspaceByID` returning uniform `403`; `Service` trims and validates all IDs consistently. |
| **LOW-2** | Incomplete `Metadata` Cloning & Missing Direct `MongoStore` Field Validation | **LOW** | `remediated` | `models.go`, `mongo_store.go` | Replaced recursive cloning with `maps.Clone`; added required-field and enum validation in `MongoStore.CreateWorkspace` and `CreateMembership`. |
| **INFO-2** | Missing `Membership.LogValue()` & Deterministic Sort | **INFO** | `remediated` | `models.go`, `mongo_store.go` | Added `Membership.LogValue()` and `SetSort` on `_id` in `findMemberships`. |

---

## Notes / Scope Boundaries

- **INFO-1 (Unscoped `Service` Helpers)**: `Service.GetWorkspaceByID` and `Service.UpdateWorkspaceMetadata` do not take an `actorUserID`; callers must protect routes with `RequireWorkspace` or call `IsValidMembership` before invoking them.
