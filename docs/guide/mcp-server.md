# MCP Server

Kite exposes a built-in [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server over Streamable HTTP at `/mcp` (or `<BASE>/mcp` when configured with a subpath). External AI coding and operations clients—such as Claude Code, Cursor, or VS Code—can connect directly to Kite to inspect and manage your clusters under Kite's existing RBAC, cluster impersonation, and audit logging.

## API key scopes

Open **Settings → API Keys → ⋯ → MCP Config → Custom scopes**, select a cluster and click **Configure namespaces**. Select rows in the first column for bulk actions. **Apply to draft** returns to the list. **Save configuration** activates changes. Cancel discards drawer changes. Undo restores the saved policy.

For example, set the default to read only, set `dev` to read/write and override `dev/billing` to read only. All other namespaces in `dev`, including future ones, inherit read/write. In `prod`, choose selected namespaces only and check `backend` to grant inherited read access to that namespace alone.

All and exclusion modes include future namespaces. Uncheck Visible to exclude a namespace. Selected-only mode includes visible rows only. A visible row can also be set to No access. Exclusions and denials block unfiltered cluster-wide access, overview and Prometheus queries.

Scoped keys can use the REST API for cluster discovery, built-in Kubernetes resource CRUD, Apply, Pod logs and Pod exec. Other routes including administration, proxies, dynamic CR routes and direct Helm endpoints are blocked. Use MCP for Helm operations. Disable anonymous access so callers cannot fall back to a separate anonymous identity.

- Read tools include `list_clusters`, `list_resources`, `get_resource`, `get_pod_logs` and `list_helm_releases`. Cross-namespace results are filtered.
- `get_cluster_overview` and `query_prometheus` require all namespaces and unrestricted API key namespace grants for the requested resources.
- Read/write adds namespaced `patch_resource` and `apply_resource`. Apply requires both create and update.

### Advanced permissions

Resolve the base level and each advanced permission independently from namespace, cluster and global defaults. Global advanced permissions default to denied. Read-only locks writes until write access is restored. Existing explicit namespace grants preserve their previous settings. Assigned roles still apply per resource and operation. Roles only clears restrictions. Remove broad wildcard grants before downgrading to versions without override precedence.

- Direct Secret access exposes original Secret data, including reversible Base64 values. Read-only scopes may opt in. Writes and deletes require separate permissions.
- Pod exec requires read/write and the key’s pods exec grant.
- Delete requires read/write and the key’s delete permission.
- Cluster-level writes require read/write on all namespaces and matching unrestricted API key permissions. Deletion also requires delete.
- Helm changes allow install, upgrade, rollback and uninstall subject to API key RBAC. Uninstall also requires delete.

Helm manages its release storage separately. Requests from charts, hooks and template lookups must stay within the release namespace or have appropriate cluster access. Secret access, deleting obsolete objects and cluster writes require the matching options. Test charts in a development cluster first because an operation may fail partway through.

- Workload changes can indirectly access credentials and service accounts. Only grant write access to trusted clients and configure cluster RBAC and admission controls.

## Administrator-issued API keys

1. Sign in to Kite as an administrator and open **Settings → API Keys**.
2. Click **Add API Key** to create a dedicated key for your MCP client.
3. Click **Assign** on the API key row and bind the desired RBAC role(s) (for example, `viewer` for read-only access, or a custom role scoped to specific clusters and namespaces).
4. Click **MCP Config** on the API key row to view and copy the ready-to-use client configuration.

## Authentication

The `/mcp` endpoint accepts Kite API keys (JWT cookies and anonymous access are not accepted). Pass the key in one of the following headers:

- `Authorization: Bearer kite<id>-<key>` (recommended)
- `Authorization: kite<id>-<key>`
- `X-API-Key: kite<id>-<key>`

## Client Configuration

### Generic JSON (Cursor, VS Code, etc.)

```json
{
  "mcpServers": {
    "kite": {
      "type": "http",
      "url": "http://localhost:8080/mcp",
      "headers": {
        "Authorization": "Bearer kite<id>-<key>"
      }
    }
  }
}
```

### Claude Code

```bash
claude mcp add --transport http kite http://localhost:8080/mcp \
  --header "Authorization: Bearer kite<id>-<key>"
```

To pin a client connection to a specific default cluster, add an optional `x-cluster-name` header.

## Cluster Selection

Kite's MCP server supports multi-cluster access through a single connection:

1. Clients can call `list_clusters` to discover all clusters accessible to the credential.
2. Every cluster-scoped tool accepts an optional `cluster` parameter.
3. Resolution order:
   - Explicit `cluster` tool argument
   - `x-cluster-name` HTTP request header
   - Kite's default cluster

## API Key Tools

| Category | Read-Only Tools | Mutation / Exec Tools |
|---|---|---|
| **Clusters** | `list_clusters` | — |
| **Kubernetes** | `get_cluster_overview`, `list_resources`, `get_resource`, `describe_resource`, `get_pod_logs` | `apply_resource`, `patch_resource`, `delete_resource`, `exec_in_pod` |
| **Monitoring** | `query_prometheus` | — |
| **Helm (Cluster)** | `list_helm_releases`, `get_helm_release`, `get_helm_release_history` | `install_helm_release`, `upgrade_helm_release`, `rollback_helm_release`, `uninstall_helm_release` |
| **Helm (Repositories)** | `list_helm_repositories`, `search_helm_charts`, `get_helm_chart_values` | — |

## API Key Permissions and Safety

- Every tool call is authorized against the RBAC roles assigned to the API key, including cluster access checks and Kubernetes impersonation when enabled on the target cluster.
- Resource mutations are recorded in Kite's resource history / audit logs under the API key's identity.
- Unlike the built-in web AI assistant, MCP tool calls do not show Kite's web confirmation dialog; assign least-privilege RBAC roles (such as read-only roles) to API keys used with external agents.

For related setup details, see:

- [RBAC Configuration](../config/rbac-config)
- [Kubernetes Impersonation](../config/impersonation)
- [AI Assistant](./ai-assistant)
