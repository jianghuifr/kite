package model

import "github.com/zxh326/kite/pkg/common"

type APIKeyScope struct {
	Inherit      bool   `json:"inherit,omitempty"`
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
	DefaultAccess   string            `json:"defaultAccess,omitempty" binding:"omitempty,oneof=read-only read-write"`
	ClusterDefaults map[string]string `json:"clusterDefaults,omitempty" binding:"max=100,dive,oneof=read-only read-write"`
	Scopes          []APIKeyScope     `json:"scopes" binding:"max=100,dive"`
}

// ResolveInheritance stores concrete permissions alongside the editor settings.
// Old policies have no inheritance flags and keep their original grants.
func (t *APIKeyPolicy) ResolveInheritance() {
	if t.DefaultAccess == "" {
		t.DefaultAccess = "read-only"
	}
	if t.ClusterDefaults == nil {
		t.ClusterDefaults = make(map[string]string)
	}
	for _, s := range t.Scopes {
		if s.Namespace == "*" {
			if s.Inherit {
				delete(t.ClusterDefaults, s.Cluster)
			} else {
				t.ClusterDefaults[s.Cluster] = s.Access
			}
		}
	}
	for i, s := range t.Scopes {
		if !s.Inherit {
			continue
		}
		level := t.ClusterDefaults[s.Cluster]
		if level == "" {
			level = t.DefaultAccess
		}
		t.Scopes[i].Access = level
	}
}

// A named namespace replaces the entire wildcard grant, including advanced permissions.
func (t *APIKeyPolicy) scopeFor(cluster, namespace string) APIKeyScope {
	var fallback APIKeyScope
	for _, s := range t.Scopes {
		if s.Cluster != cluster {
			continue
		}
		if s.Namespace == namespace {
			return s
		}
		if s.Namespace == "*" {
			fallback = s
		}
	}
	return fallback
}

func (t *APIKeyPolicy) Allows(cluster, namespace string, write bool) bool {
	s := t.scopeFor(cluster, namespace)
	return s.Access == "read-write" || (!write && s.Access == "read-only")
}

func (t *APIKeyPolicy) AllowsAction(cluster, namespace, resource, verb string) bool {
	s := t.scopeFor(cluster, namespace)
	if resource == "secrets" && !s.Secrets {
		return false
	}
	if verb == "get" || verb == "log" {
		return s.Access == "read-only" || s.Access == "read-write"
	}
	return s.Access == "read-write" && ((namespace != "" && namespace != common.AllNamespaces) || s.ClusterWrite) &&
		(verb != "delete" || s.Delete) && (verb != "exec" || s.Exec) && (resource != "helmrelease" || s.Helm)
}
