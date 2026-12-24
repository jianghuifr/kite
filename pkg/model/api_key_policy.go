package model

import "github.com/zxh326/kite/pkg/common"

type APIKeyCapabilities map[string]bool

type APIKeyScope struct {
	// Retain the previous setting for the editor while an exclusion denies access.
	ExcludedAccess string             `json:"excludedAccess,omitempty" binding:"omitempty,oneof=inherit read-only read-write deny"`
	Advanced       APIKeyCapabilities `json:"advanced" binding:"max=5,dive,keys,oneof=exec delete secrets clusterWrite helm,endkeys"`
	ExclusionMode  bool               `json:"exclusionMode,omitempty"`
	Inherit        bool               `json:"inherit,omitempty"`
	Exec           bool               `json:"exec,omitempty"`
	Delete         bool               `json:"delete,omitempty"`
	Secrets        bool               `json:"secrets,omitempty"`
	ClusterWrite   bool               `json:"clusterWrite,omitempty"`
	Helm           bool               `json:"helm,omitempty"`
	Cluster        string             `json:"cluster" binding:"required,max=255"`
	Namespace      string             `json:"namespace" binding:"required"`
	Access         string             `json:"access" binding:"oneof=read-only read-write deny excluded"`
}

type APIKeyPolicy struct {
	Advanced        APIKeyCapabilities            `json:"advanced,omitempty" binding:"max=5,dive,keys,oneof=exec delete secrets clusterWrite helm,endkeys"`
	ClusterAdvanced map[string]APIKeyCapabilities `json:"clusterAdvanced,omitempty" binding:"max=100,dive,max=5,dive,keys,oneof=exec delete secrets clusterWrite helm,endkeys"`
	DefaultAccess   string                        `json:"defaultAccess,omitempty" binding:"omitempty,oneof=read-only read-write"`
	ClusterDefaults map[string]string             `json:"clusterDefaults,omitempty" binding:"max=100,dive,oneof=read-only read-write"`
	Scopes          []APIKeyScope                 `json:"scopes" binding:"max=100,dive"`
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
	for i := range t.Scopes {
		s := &t.Scopes[i]
		if s.Inherit && !s.Denied() {
			s.Access = t.ClusterDefaults[s.Cluster]
			if s.Access == "" {
				s.Access = t.DefaultAccess
			}
		}
		// A nil map identifies pre-inheritance rows. Their explicit false values must survive upgrades.
		if s.Advanced != nil {
			s.resolveCapabilities(t.ClusterAdvanced[s.Cluster], t.Advanced)
		}
	}
}

func (s APIKeyScope) Denied() bool {
	return s.Access == "deny" || s.Access == "excluded"
}

func (s *APIKeyScope) resolveCapabilities(cluster, global APIKeyCapabilities) {
	allowed := func(key string) bool {
		for _, layer := range []APIKeyCapabilities{s.Advanced, cluster, global} {
			if v, ok := layer[key]; ok {
				return v
			}
		}
		return false
	}
	write := s.Access == "read-write"
	s.Exec = write && allowed("exec")
	s.Delete = write && allowed("delete")
	s.Helm = write && allowed("helm")
	s.Secrets = !s.Denied() && allowed("secrets")
	s.ClusterWrite = write && s.Namespace == "*" && allowed("clusterWrite")
}

// A named namespace replaces the entire wildcard grant, including advanced permissions.
func (t *APIKeyPolicy) scopeFor(cluster, namespace string) APIKeyScope {
	var fallback APIKeyScope
	for _, s := range t.Scopes {
		if s.Cluster != cluster {
			continue
		}
		// Cluster-level results and writes cannot be partitioned around a denied namespace.
		if s.Denied() && (namespace == "" || namespace == common.AllNamespaces) {
			return APIKeyScope{}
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
