package model

import "github.com/zxh326/kite/pkg/common"

type APIKeyScope struct {
	Exec         bool   `json:"exec,omitempty"`
	Delete       bool   `json:"delete,omitempty"`
	Secrets      bool   `json:"secrets,omitempty"`
	ClusterWrite bool   `json:"clusterWrite,omitempty"`
	Helm         bool   `json:"helm,omitempty"`
	Cluster      string `json:"cluster" binding:"required,max=255"`
	Namespace    string `json:"namespace" binding:"required"`
	Access       string `json:"access" binding:"oneof=read-only read-write"`
}

type APIKeyPolicy struct {
	Scopes []APIKeyScope `json:"scopes"`
}

// Allows checks literal cluster and namespace names. Only an explicit * covers cluster-wide operations.
func (t *APIKeyPolicy) Allows(cluster, namespace string, write bool) bool {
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
func (t *APIKeyPolicy) AllowsAction(cluster, namespace, resource, verb string) bool {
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
		if s.Access != "read-write" || ((namespace == "" || namespace == common.AllNamespaces) && !s.ClusterWrite) ||
			(verb == "delete" && !s.Delete) || (verb == "exec" && !s.Exec) ||
			(resource == "helmrelease" && !s.Helm) {
			continue
		}
		return true
	}
	return false
}
