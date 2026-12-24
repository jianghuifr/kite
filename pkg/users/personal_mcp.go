package users

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/zxh326/kite/pkg/cluster"
	"github.com/zxh326/kite/pkg/common"
	"github.com/zxh326/kite/pkg/model"
	"github.com/zxh326/kite/pkg/rbac"
	"k8s.io/apimachinery/pkg/util/validation"
)

func RequirePersonalAccount(c *gin.Context) {
	u := c.MustGet("user").(model.User)
	if common.AnonymousUserEnabled || u.ID == 0 || u.Provider == common.APIKeyProvider || u.Provider == model.AnonymousUser.Provider {
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "Personal account required"})
		return
	}
	c.Next()
}

func ListPersonalMCP(c *gin.Context) {
	var tokens []model.PersonalMCPToken
	if err := model.DB.Where("owner_id = ?", c.MustGet("user").(model.User).ID).Order("id desc").Find(&tokens).Error; err != nil {
		c.JSON(500, gin.H{"error": "Could not list MCP tokens"})
		return
	}
	c.JSON(200, tokens)
}

func CreatePersonalMCP(cm *cluster.ClusterManager) gin.HandlerFunc {
	return func(c *gin.Context) {
		var req struct {
			Name   string           `json:"name" binding:"required,max=80"`
			Days   int              `json:"days" binding:"min=1,max=365"`
			Scopes []model.MCPScope `json:"scopes" binding:"required,min=1,max=100,dive"`
		}
		if c.ContentType() != "application/json" || c.ShouldBindJSON(&req) != nil || strings.TrimSpace(req.Name) == "" {
			c.JSON(400, gin.H{"error": "Invalid name, lifetime or scopes"})
			return
		}
		user := c.MustGet("user").(model.User)
		seen := map[string]map[string]bool{}
		for _, s := range req.Scopes {
			if _, err := cm.GetClientSet(s.Cluster); err != nil || !rbac.CanAccessCluster(user, s.Cluster) ||
				(s.Namespace != "*" && (len(validation.IsDNS1123Label(s.Namespace)) > 0 || !rbac.CanAccessNamespace(user, s.Cluster, s.Namespace))) {
				c.JSON(403, gin.H{"error": "Cluster or namespace unavailable"})
				return
			}
			if (s.ClusterWrite && s.Namespace != "*") || (s.Access != "read-write" && (s.Delete || s.Exec || s.ClusterWrite || s.Helm)) {
				c.JSON(http.StatusBadRequest, gin.H{"error": "Invalid advanced permissions for this scope"})
				return
			}
			if seen[s.Cluster] == nil {
				seen[s.Cluster] = map[string]bool{}
			}
			if seen[s.Cluster][s.Namespace] || seen[s.Cluster]["*"] || (s.Namespace == "*" && len(seen[s.Cluster]) > 0) {
				c.JSON(400, gin.H{"error": "Overlapping scopes"})
				return
			}
			seen[s.Cluster][s.Namespace] = true
		}
		var raw [32]byte
		rand.Read(raw[:])
		secret := "kite_mcp_" + base64.RawURLEncoding.EncodeToString(raw[:])
		token := model.PersonalMCPToken{
			OwnerID: user.ID, Name: strings.TrimSpace(req.Name),
			Digest: model.MCPDigest(secret), Scopes: req.Scopes,
			ExpiresAt: time.Now().UTC().AddDate(0, 0, req.Days),
		}
		if err := model.DB.Create(&token).Error; err != nil {
			c.JSON(500, gin.H{"error": "Could not create MCP token"})
			return
		}
		c.Header("Cache-Control", "no-store")
		c.JSON(201, gin.H{"token": secret, "metadata": token})
	}
}

func RevokePersonalMCP(c *gin.Context) {
	id, err := strconv.ParseUint(c.Param("id"), 10, 64)
	if err != nil || id == 0 {
		c.JSON(400, gin.H{"error": "Invalid ID"})
		return
	}
	result := model.DB.Where("owner_id = ? AND id = ?", c.MustGet("user").(model.User).ID, id).Delete(&model.PersonalMCPToken{})
	if result.Error != nil {
		c.JSON(500, gin.H{"error": "Could not revoke token"})
		return
	}
	if result.RowsAffected == 0 {
		c.JSON(404, gin.H{"error": "Token not found"})
		return
	}
	c.JSON(200, gin.H{"success": true})
}
