package workspace

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"path"
	"strings"

	session "github.com/stfsy/go-mongodb-session/v2"
)

// IdentityResolver extracts authenticated user ID and active workspace ID from request context.
type IdentityResolver func(ctx context.Context) (userID, workspaceID string, err error)

// ErrorHandler allows callers to customize HTTP error rendering on middleware rejections.
type ErrorHandler func(w http.ResponseWriter, r *http.Request, status int, err error)

// MiddlewareConfig configures RequireWorkspace behavior.
type MiddlewareConfig struct {
	// IdentityResolver extracts userID and workspaceID from request context.
	// When nil, defaults to reading go-mongodb-session context values.
	IdentityResolver IdentityResolver
	// ExcludedPaths lists exact paths or "/*" subtree prefixes that bypass workspace checks.
	ExcludedPaths []string
	// ErrorHandler overrides the default sanitized JSON error response.
	ErrorHandler ErrorHandler
	// Logger overrides the service logger for middleware security warnings.
	Logger *slog.Logger
}

type problemDetail struct {
	Status int    `json:"status"`
	Title  string `json:"title"`
	Detail string `json:"detail,omitempty"`
}

func defaultSessionIdentityResolver(ctx context.Context) (string, string, error) {
	userID := strings.TrimSpace(session.UserIDFromContext(ctx))
	if userID == "" {
		return "", "", errors.New("unauthenticated: no active user in session context")
	}
	workspaceID := strings.TrimSpace(session.WorkspaceIDFromContext(ctx))
	if workspaceID == "" {
		return userID, "", errors.New("forbidden: no active workspace in session context")
	}
	return userID, workspaceID, nil
}

// RequireWorkspace returns an HTTP middleware verifying that the authenticated user
// holds an active membership in the active workspace satisfying minRole, and injects
// a cloned *WorkspaceContext into the request context.
func (s *Service) RequireWorkspace(minRole Role, cfg ...MiddlewareConfig) (func(http.Handler) http.Handler, error) {
	if len(cfg) > 1 {
		return nil, errors.New("require workspace accepts at most one middleware configuration")
	}
	if minRole != "" && !s.policy.isValid(minRole) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidRole, minRole)
	}

	var conf MiddlewareConfig
	if len(cfg) > 0 {
		conf = cfg[0]
	}

	for i, excludedPath := range conf.ExcludedPaths {
		if err := validateExcludedPath(excludedPath); err != nil {
			return nil, fmt.Errorf("validate excluded path %d: %w", i, err)
		}
	}

	resolver := conf.IdentityResolver
	if resolver == nil {
		resolver = defaultSessionIdentityResolver
	}

	logger := conf.Logger
	if logger == nil {
		logger = s.logger
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if isPathExcluded(r.URL.Path, r.URL.RawPath, conf.ExcludedPaths) {
				next.ServeHTTP(w, r)
				return
			}

			ctx := r.Context()
			rawUserID, rawWorkspaceID, err := resolver(ctx)
			userID := strings.TrimSpace(rawUserID)
			workspaceID := strings.TrimSpace(rawWorkspaceID)
			if err != nil || userID == "" || workspaceID == "" {
				if userID == "" {
					s.reject(w, r, http.StatusUnauthorized, "Unauthorized", "authentication required", err, conf.ErrorHandler, logger)
					return
				}
				s.reject(w, r, http.StatusForbidden, "Forbidden", "workspace context required", err, conf.ErrorHandler, logger)
				return
			}

			// Verify membership before workspace lookup to prevent workspace-existence/status probing.
			mem, err := s.store.getMembership(ctx, workspaceID, userID)
			if err != nil {
				if errors.Is(err, ErrMembershipNotFound) {
					s.reject(w, r, http.StatusForbidden, "Forbidden", "workspace access denied", err, conf.ErrorHandler, logger)
					return
				}
				s.reject(w, r, http.StatusInternalServerError, "Internal Server Error", "unable to verify membership", err, conf.ErrorHandler, logger)
				return
			}
			if mem.Status != StatusActive {
				s.reject(w, r, http.StatusForbidden, "Forbidden", "workspace membership is inactive", ErrSuspendedMembership, conf.ErrorHandler, logger)
				return
			}
			if !s.policy.satisfies(mem.Role, minRole) {
				s.reject(w, r, http.StatusForbidden, "Forbidden", "insufficient workspace permissions", ErrInsufficientRole, conf.ErrorHandler, logger)
				return
			}

			ws, err := s.store.getWorkspaceByID(ctx, workspaceID)
			if err != nil {
				if errors.Is(err, ErrWorkspaceNotFound) {
					s.reject(w, r, http.StatusForbidden, "Forbidden", "workspace access denied", err, conf.ErrorHandler, logger)
					return
				}
				s.reject(w, r, http.StatusInternalServerError, "Internal Server Error", "unable to verify workspace", err, conf.ErrorHandler, logger)
				return
			}
			if ws.Status != StatusActive {
				s.reject(w, r, http.StatusForbidden, "Forbidden", "workspace is inactive", ErrSuspendedWorkspace, conf.ErrorHandler, logger)
				return
			}

			wc := &WorkspaceContext{
				Workspace:  cloneWorkspace(ws),
				Membership: cloneMembership(mem),
			}
			next.ServeHTTP(w, r.WithContext(WithContext(ctx, wc)))
		})
	}, nil
}

func (s *Service) reject(
	w http.ResponseWriter,
	r *http.Request,
	status int,
	title string,
	safeDetail string,
	cause error,
	handler ErrorHandler,
	logger *slog.Logger,
) {
	logger.Warn("workspace middleware rejected request",
		"status", status,
		"method", r.Method,
		"path", r.URL.Path,
		"error", cause,
	)

	if handler != nil {
		handler(w, r, status, cause)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(problemDetail{
		Status: status,
		Title:  title,
		Detail: safeDetail,
	})
}

func isPathExcluded(requestPath, rawPath string, excludedPaths []string) bool {
	if len(excludedPaths) == 0 || !isCanonicalRequestPath(requestPath, rawPath) {
		return false
	}

	for _, excludedPath := range excludedPaths {
		pattern := strings.TrimSpace(excludedPath)
		switch {
		case pattern == "":
			continue
		case strings.HasSuffix(pattern, "/*"):
			base := strings.TrimSuffix(pattern, "/*")
			if requestPath == base || strings.HasPrefix(requestPath, base+"/") {
				return true
			}
		case requestPath == pattern:
			return true
		}
	}
	return false
}

func isCanonicalRequestPath(requestPath, rawPath string) bool {
	if requestPath == "" || !strings.HasPrefix(requestPath, "/") {
		return false
	}
	if strings.ContainsAny(requestPath, "\\\x00") {
		return false
	}
	if rawPath != "" {
		lowerRaw := strings.ToLower(rawPath)
		if strings.Contains(lowerRaw, "%2e") ||
			strings.Contains(lowerRaw, "%2f") ||
			strings.Contains(lowerRaw, "%5c") ||
			strings.Contains(lowerRaw, "%00") {
			return false
		}
	}
	if requestPath == "/" {
		return true
	}

	trimmed := strings.TrimPrefix(requestPath, "/")
	trimmed = strings.TrimSuffix(trimmed, "/")
	if trimmed == "" {
		return false
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

func validateExcludedPath(excludedPath string) error {
	pattern := strings.TrimSpace(excludedPath)
	if pattern == "" {
		return errors.New("excluded path must not be empty")
	}
	if pattern != excludedPath {
		return errors.New("excluded path must not contain leading or trailing whitespace")
	}
	if !strings.HasPrefix(pattern, "/") {
		return errors.New("excluded path must start with '/'")
	}
	if strings.ContainsAny(pattern, "?#") {
		return errors.New("excluded path must not contain query or fragment delimiters")
	}

	base := pattern
	if strings.HasSuffix(pattern, "/*") {
		base = strings.TrimSuffix(pattern, "/*")
		if base == "" {
			return errors.New("wildcard cannot exclude all request paths")
		}
	}
	if strings.Contains(base, "*") {
		return errors.New("wildcard is only supported as a trailing '/*'")
	}
	if path.Clean(base) != base {
		return errors.New("excluded path must be clean and normalized")
	}
	return nil
}
