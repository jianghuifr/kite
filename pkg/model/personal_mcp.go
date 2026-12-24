package model

import (
	"crypto/sha256"
	"encoding/hex"
	"time"
)

type MCPScope struct {
	Exec         bool   `json:"exec,omitempty"`
	Delete       bool   `json:"delete,omitempty"`
	Secrets      bool   `json:"secrets,omitempty"`
	ClusterWrite bool   `json:"clusterWrite,omitempty"`
	Helm         bool   `json:"helm,omitempty"`
	Cluster      string `json:"cluster" binding:"required,max=255"`
	Namespace    string `json:"namespace" binding:"required"`
	Access       string `json:"access" binding:"oneof=read-only read-write"`
}

type PersonalMCPToken struct {
	Model
	OwnerID    uint       `json:"-" gorm:"not null;index"`
	Owner      *User      `json:"-" gorm:"foreignKey:OwnerID;constraint:OnDelete:CASCADE"`
	Name       string     `json:"name" gorm:"size:80;not null"`
	Digest     string     `json:"-" gorm:"size:64;uniqueIndex;not null"`
	Scopes     []MCPScope `json:"scopes" gorm:"serializer:json;type:text;not null"`
	ExpiresAt  time.Time  `json:"expiresAt" gorm:"not null"`
	LastUsedAt *time.Time `json:"lastUsedAt"`
}

func MCPDigest(secret string) string {
	hash := sha256.Sum256([]byte(secret))
	return hex.EncodeToString(hash[:])
}

// Allows checks literal cluster and namespace names. Only an explicit * covers cluster-wide operations.
func (t *PersonalMCPToken) Allows(cluster, namespace string, write bool) bool {
	for _, s := range t.Scopes {
		if s.Cluster == cluster && (s.Namespace == "*" || s.Namespace == namespace) &&
			(s.Access == "read-write" || (!write && s.Access == "read-only")) {
			return true
		}
	}
	return false
}

// AllowsAction checks the entire grant in one row, including any additional
// permission required for destructive or cluster-wide actions.
func (t *PersonalMCPToken) AllowsAction(cluster, namespace, resource, verb string) bool {
	for _, s := range t.Scopes {
		if s.Cluster != cluster || (s.Namespace != "*" && s.Namespace != namespace) {
			continue
		}
		if resource == "secrets" && !s.Secrets {
			continue
		}
		if verb == "get" || verb == "log" {
			return s.Access == "read-only" || s.Access == "read-write"
		}
		if s.Access != "read-write" || (namespace == "" && !s.ClusterWrite) ||
			(verb == "delete" && !s.Delete) || (verb == "exec" && !s.Exec) ||
			(resource == "helmrelease" && !s.Helm) {
			continue
		}
		return true
	}
	return false
}
