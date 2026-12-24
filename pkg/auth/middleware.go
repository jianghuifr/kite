package auth

import (
	"crypto/subtle"
	"net/http"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"github.com/zxh326/kite/pkg/common"
	"github.com/zxh326/kite/pkg/model"
	"github.com/zxh326/kite/pkg/rbac"
)

func (h *AuthHandler) RequireAPIKeyAuth(c *gin.Context, token string) {
	keyPart := strings.SplitN(token, "-", 2)
	if len(keyPart) < 2 {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Invalid API key",
		})
		c.Abort()
		return
	}
	id := keyPart[0]
	key := keyPart[1]
	dbID, err := strconv.ParseUint(id, 10, 64)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Invalid API key",
		})
		c.Abort()
		return
	}
	apikey, err := model.GetUserByID(dbID)
	if err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Invalid API key",
		})
		c.Abort()
		return
	}
	if !apikey.Enabled || apikey.Provider != common.APIKeyProvider || key == "" || string(apikey.APIKey) == "" || subtle.ConstantTimeCompare([]byte(key), []byte(apikey.APIKey)) != 1 {
		c.JSON(http.StatusUnauthorized, gin.H{
			"error": "Invalid API key",
		})
		c.Abort()
		return
	}
	if apikey.KeyPolicy != nil && !allowsScopedRoute(c) {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "Route unavailable to scoped API keys"})
		return
	}
	model.TouchAPIKeyLastUsed(apikey)
	apikey.Roles = rbac.GetUserRoles(*apikey)
	c.Set("user", *apikey)
}

func extractAPIKeyToken(c *gin.Context) (string, bool) {
	authHeader := strings.TrimSpace(c.GetHeader("Authorization"))
	if authHeader != "" {
		if len(authHeader) > 7 && strings.EqualFold(authHeader[:7], "Bearer ") {
			authHeader = strings.TrimSpace(authHeader[7:])
		}
		if after, ok := strings.CutPrefix(authHeader, "kite"); ok {
			return after, true
		}
	}
	if apiKeyHeader := strings.TrimSpace(c.GetHeader("X-API-Key")); apiKeyHeader != "" {
		if after, ok := strings.CutPrefix(apiKeyHeader, "kite"); ok {
			return after, true
		}
	}
	return "", false
}

func (h *AuthHandler) RequireAPIKeyOnly() gin.HandlerFunc {
	return func(c *gin.Context) {
		token, ok := extractAPIKeyToken(c)
		if !ok {
			c.Header("WWW-Authenticate", `Bearer realm="kite-mcp"`)
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "API key required",
			})
			c.Abort()
			return
		}
		c.Header("WWW-Authenticate", `Bearer realm="kite-mcp"`)
		h.RequireAPIKeyAuth(c, token)
		if c.IsAborted() {
			return
		}
		c.Writer.Header().Del("WWW-Authenticate")
		c.Next()
	}
}

func (h *AuthHandler) RequireAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		if token, ok := extractAPIKeyToken(c); ok {
			h.RequireAPIKeyAuth(c, token)
			return
		}
		if common.AnonymousUserEnabled {
			u := model.GetAnonymousUser()
			if u == nil {
				c.Set("user", model.AnonymousUser)
			} else {
				u.Roles = model.AnonymousUser.Roles
				c.Set("user", *u)
			}
			c.Next()
			return
		}
		tokenString, _ := c.Cookie("auth_token")
		if tokenString == "" {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "Invalid or expired token",
			})
			c.Abort()
			return
		}

		claims, err := h.manager.ValidateJWT(tokenString)
		if err != nil {
			refreshedToken, refreshErr := h.manager.RefreshJWT(c, tokenString)
			if refreshErr != nil {
				setCookieSecure(c, "auth_token", "", -1)
				c.JSON(http.StatusUnauthorized, gin.H{
					"error": "Invalid or expired token",
				})
				c.Abort()
				return
			}
			setCookieSecure(c, "auth_token", refreshedToken, common.CookieExpirationSeconds)
			claims, err = h.manager.ValidateJWT(refreshedToken)
			if err != nil {
				setCookieSecure(c, "auth_token", "", -1)
				c.JSON(http.StatusUnauthorized, gin.H{
					"error": "Failed to validate refreshed token",
				})
				c.Abort()
				return
			}
		}
		user, err := model.GetUserByIDCached(uint64(claims.UserID))
		if err != nil || !user.Enabled {
			setCookieSecure(c, "auth_token", "", -1)
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "user not found",
			})
			c.Abort()
			return
		}
		user.Roles = rbac.GetUserRoles(*user)
		c.Set("user", *user)
		c.Next()
	}
}

func (h *AuthHandler) RequireAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		user, exists := c.Get("user")
		if !exists {
			c.JSON(http.StatusUnauthorized, gin.H{
				"error": "Not authenticated",
			})
			c.Abort()
			return
		}

		u := user.(model.User)
		if !rbac.UserHasRole(u, model.DefaultAdminRole.Name) {
			c.JSON(http.StatusForbidden, gin.H{
				"error": "Admin role required",
			})
			c.Abort()
			return
		}

		c.Next()
	}
}

// Only expose handlers that enforce the API key policy. In particular, an
// admin role must never allow the key to change its own scopes or use a proxy.
func allowsScopedRoute(c *gin.Context) bool {
	path := strings.TrimPrefix(c.FullPath(), strings.TrimRight(common.Base, "/"))
	if path == "/mcp" || path == "/api/v1/clusters" {
		return true
	}
	route, ok := strings.CutPrefix(path, "/api/v1/")
	if !ok {
		return false
	}
	route = strings.TrimPrefix(route, "_clusters/:cluster/")
	switch route {
	case "resources/apply", "pods/:namespace/:name/exec", "logs/:namespace/:podName/ws":
		return true
	}
	name, suffix, _ := strings.Cut(route, "/")
	meta := common.LookupResource(name)
	if meta == nil || string(meta.Plural) != name || meta.Plural == common.HelmReleases {
		return false
	}
	switch suffix {
	case "", ":namespace", ":namespace/:name", "_all", "_all/:name":
		return true
	}
	return false
}
