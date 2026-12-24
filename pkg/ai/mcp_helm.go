package ai

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/zxh326/kite/pkg/cluster"
	"github.com/zxh326/kite/pkg/common"
	"github.com/zxh326/kite/pkg/helmutil"
	"github.com/zxh326/kite/pkg/model"
	"github.com/zxh326/kite/pkg/rbac"
	"helm.sh/helm/v4/pkg/action"
	"k8s.io/client-go/rest"
)

// Helm may render objects outside the release namespace. Check its requests
// as well as the release permission, including hooks and template lookups.
func helmWriteConfig(cs *cluster.ClientSet, namespace string, user model.User) (*action.Configuration, error) {
	base, err := helmActionConfig(cs, namespace)
	if err != nil || user.PersonalMCP == nil {
		return base, err
	}
	config := rest.CopyConfig(cs.K8sClient.Configuration)
	host, err := url.Parse(config.Host)
	if err != nil {
		return nil, err
	}
	config.Wrap(func(next http.RoundTripper) http.RoundTripper {
		return &scopedHelmTransport{next: next, user: user, cluster: cs.Name, namespace: namespace, prefix: strings.TrimRight(host.Path, "/")}
	})
	scoped, err := helmutil.NewActionConfig(config, namespace)
	if err != nil {
		return nil, err
	}
	// Only Helm's own release store needs access to its backing Secrets.
	scoped.Releases = base.Releases
	return scoped, nil
}

type scopedHelmTransport struct {
	next                       http.RoundTripper
	user                       model.User
	cluster, namespace, prefix string
}

func (t *scopedHelmTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	path, ok := strings.CutPrefix(req.URL.Path, t.prefix)
	if !ok || !t.allowed(req.Method, path) {
		return nil, fmt.Errorf("forbidden by personal MCP Helm scope")
	}
	return t.next.RoundTrip(req)
}

func (t *scopedHelmTransport) allowed(method, path string) bool {
	if strings.Contains(path, "..") || strings.ContainsAny(path, "%\\") || strings.Contains(path, "//") {
		return false
	}
	if method == "GET" && (path == "/version" || strings.HasPrefix(path, "/openapi/")) {
		return true
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	group := ""
	switch parts[0] {
	case "api":
		if len(parts) <= 2 {
			return method == "GET"
		}
		parts = parts[2:]
	case "apis":
		if len(parts) <= 3 {
			return method == "GET"
		}
		group = parts[1]
		parts = parts[3:]
	default:
		return false
	}
	ns := ""
	if parts[0] == "namespaces" && len(parts) >= 3 {
		ns = parts[1]
		if ns != t.namespace {
			return false
		}
		parts = parts[2:]
	}
	if len(parts) > 2 {
		return false
	}
	resource := common.HistoryResourceType(parts[0], group)
	var verb string
	switch method {
	case "GET":
		verb = "get"
	case "POST":
		verb = "create"
	case "PUT", "PATCH":
		verb = "update"
	case "DELETE":
		verb = "delete"
	default:
		return false
	}
	if ns == "" && !rbac.CanAccessAllNamespaces(t.user, resource, verb, t.cluster) {
		return false
	}
	if !rbac.CanAccess(t.user, resource, verb, t.cluster, ns) {
		return false
	}
	// Server-side apply can also create a missing object.
	return method != "PATCH" || rbac.CanAccess(t.user, resource, "create", t.cluster, ns)
}
