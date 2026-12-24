package apikeys

import (
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
	"github.com/zxh326/kite/pkg/cluster"
	"github.com/zxh326/kite/pkg/common"
	"github.com/zxh326/kite/pkg/model"
	"github.com/zxh326/kite/pkg/rbac"
	"k8s.io/apimachinery/pkg/util/validation"
)

func UpdateScopes(cm *cluster.ClusterManager) gin.HandlerFunc {
	return func(c *gin.Context) {
		id, err := strconv.ParseUint(c.Param("id"), 10, 32)
		var req struct {
			Mode   string              `json:"mode" binding:"required,oneof=roles scoped"`
			Scopes []model.APIKeyScope `json:"scopes" binding:"max=100,dive"`
		}
		if err != nil || id == 0 || c.ContentType() != "application/json" || c.ShouldBindJSON(&req) != nil || (req.Mode == "scoped") != (len(req.Scopes) > 0) {
			c.JSON(400, gin.H{"error": "Invalid API key ID, scope mode or scopes"})
			return
		}
		user, err := model.GetUserByID(id)
		if err != nil || user.Provider != common.APIKeyProvider {
			c.JSON(404, gin.H{"error": "API key not found"})
			return
		}
		user.KeyPolicy = nil
		seen := map[string]map[string]bool{}
		for _, s := range req.Scopes {
			if cs, err := cm.GetClientSet(s.Cluster); err != nil || cs.Name != s.Cluster || !rbac.CanAccessCluster(*user, s.Cluster) ||
				(s.Namespace != "*" && (len(validation.IsDNS1123Label(s.Namespace)) > 0 || !rbac.CanAccessNamespace(*user, s.Cluster, s.Namespace))) {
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

		if req.Mode == "scoped" {
			user.KeyPolicy = &model.APIKeyPolicy{Scopes: req.Scopes}
		}
		if err := model.DB.Model(user).Select("KeyPolicy").Updates(user).Error; err != nil {
			c.JSON(500, gin.H{"error": "Could not update API key scopes"})
			return
		}
		model.InvalidateUserCache(id)
		c.JSON(200, gin.H{"keyPolicy": user.KeyPolicy})
	}
}
