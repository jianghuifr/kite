# MCP Server

Kite 内置了基于 Streamable HTTP 的 [Model Context Protocol (MCP)](https://modelcontextprotocol.io) 服务端，接入路径为 `/mcp`（如果配置了子路径，则为 `<BASE>/mcp`）。外部 AI 客户端（如 Claude Code、Cursor、VS Code 等）可以直接接入 Kite，在现有多集群管理、RBAC 权限、集群身份模拟与操作审计体系下访问 Kubernetes 集群。

## API Key 访问范围

打开 **设置 → API Keys → ⋯ → MCP Config → 自定义范围**，勾选集群并点击 **配置 NS 权限**。在抽屉首列多选后可批量设置可见性或权限。点击 **应用到草稿** 返回列表，再点 **保存配置** 生效。取消会丢弃抽屉内的修改，主面板可撤销未保存的更改。

例如，全局默认只读，给 `dev` 单独设置读写，给 `dev/billing` 单独设置只读。`dev` 的其余 NS（包括新增 NS）继承读写。若 `prod` 只允许访问 `backend`，选择「仅选中的 NS」并勾选 `backend`，权限选「继承」。表中会显示只读及来源。

「全部 NS」与「排除选中」会包含未来新增的 NS。排除模式下取消「可见」即可排除，首列仅用于批量操作。「仅选中」只开放勾选的 NS。也可将可见 NS 的权限设为「禁止访问」。有排除或禁止项时会拒绝无法按 NS 过滤的集群级访问、概览和 Prometheus 查询。

受限 Key 可通过普通 API 获取集群列表、读写内置 Kubernetes 资源、Apply、获取 Pod 日志及执行 Pod 命令。其他管理接口、代理、动态 CR 路由及普通 Helm 接口默认拒绝。请通过 MCP 操作 Helm。禁用匿名访问，避免客户端不携带 Key 时使用独立的匿名身份。

- 只读工具包括 `list_clusters`、`list_resources`、`get_resource`、`get_pod_logs` 和 `list_helm_releases`。资源与 Helm 列表按授权范围过滤。
- `get_cluster_overview` 和 `query_prometheus` 要求 Key 选择全部命名空间且角色拥有对应的全命名空间权限。
- 读写允许命名空间内的 `patch_resource` 和 `apply_resource`。Apply 需要同时拥有创建和更新权限。

### 高级权限

基础权限及每项高级权限分别按命名空间、集群、全局的顺序取第一个非继承值。全局高级权限默认禁止。只读会锁定写操作，切回读写后原有设置会恢复。旧版明确配置的 NS 不会自动继承新的高级权限。实际访问还需通过 Assign 角色校验。自定义角色按具体资源和操作检查。仅按角色模式会移除范围限制。回滚至不支持例外优先级的版本前，应移除较宽的通配授权。

| 选项 | 条件与范围 |
|---|---|
| 直接访问 Secret | 只读范围也能选择。允许获取 Secret 原始数据，包括可逆的 Base64 内容。写入和删除另需相应权限。 |
| Pod 命令执行 | 读写范围内允许 `exec_in_pod`，还需 Key 角色具备 pods 的 exec 权限。 |
| 删除资源 | 读写范围内允许 `delete_resource`，Key 角色必须拥有对应资源的 delete 权限。 |
| 集群级写入 | 仅对选择全部命名空间的读写范围生效。允许修改集群级资源，Key 角色也需具有全命名空间授权。删除还需勾选删除资源。 |
| Helm 变更 | 允许安装、升级、回滚及卸载。需要读写和对应的 Helm Release 权限。卸载还需删除权限。 |

Helm 在目标命名空间管理自己的 Release 存储。Chart、Hook 和模板查询访问 Kubernetes 时会再次校验资源权限，不能跨到其他命名空间。Chart 创建 Secret、删除旧对象或修改集群级资源时也需要对应的开关。权限不足时操作可能部分执行，建议先在测试集群验证。

- 修改工作负载可能间接使用服务账号或挂载凭证。请仅将读写权限授予可信客户端，并在集群侧配置适当的 RBAC 和准入策略。

## 管理员 API Key

1. 使用管理员账号登录 Kite，进入 **Settings → API Keys**。
2. 点击 **Add API Key** 为 MCP 客户端创建一个专用 API 密钥。
3. 在该密钥行操作菜单中点击 **Assign**，为其绑定对应的 RBAC 角色（例如只读场景绑定 `viewer`，或绑定限定集群/命名空间的自定义角色）。
4. 点击操作菜单中的 **MCP Config**，查看并复制现成的客户端配置。

## 认证方式

`/mcp` 端点支持 Kite API Key，不接受 Cookie JWT 或匿名访问。API Key 支持以下请求头：

- `Authorization: Bearer kite<id>-<key>`（推荐）
- `Authorization: kite<id>-<key>`
- `X-API-Key: kite<id>-<key>`

## 客户端配置

### 通用 JSON（Cursor、VS Code 等）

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

如需为该连接固定默认集群，可在 `headers` 中额外传入 `x-cluster-name`。

## 多集群切换

单条 Kite MCP 连接即可跨多集群操作：

1. 客户端可调用 `list_clusters` 获取当前凭证有权访问的所有集群。
2. 所有集群作用域工具均支持可选的 `cluster` 参数。
3. 目标集群解析优先级：
   - 工具参数传入的 `cluster`
   - 请求头 `x-cluster-name`
   - Kite 默认集群

## 管理员签发的 API Key 可用工具

| 分类 | 只读工具 | 变更 / 执行工具 |
|---|---|---|
| **集群** | `list_clusters` | — |
| **Kubernetes** | `get_cluster_overview`、`list_resources`、`get_resource`、`describe_resource`、`get_pod_logs` | `apply_resource`、`patch_resource`、`delete_resource`、`exec_in_pod` |
| **监控** | `query_prometheus` | — |
| **Helm（集群内）** | `list_helm_releases`、`get_helm_release`、`get_helm_release_history` | `install_helm_release`、`upgrade_helm_release`、`rollback_helm_release`、`uninstall_helm_release` |
| **Helm（仓库）** | `list_helm_repositories`、`search_helm_charts`、`get_helm_chart_values` | — |

## API Key 权限与安全

- 每次工具调用都会严格校验该 API Key 绑定的 RBAC 权限（含集群访问权限及目标集群启用的 Kubernetes 身份模拟）。
- 资源变更操作会以该 API Key 的身份记录到 Kite 的资源历史 / 审计日志中。
- 与内置网页 AI 助手不同，外部 MCP 调用不会触发 Kite 的网页确认弹窗；建议遵循最小权限原则，为外部 Agent 分配只读或受限命名空间的角色。

相关配置可参考：

- [RBAC 配置](../config/rbac-config)
- [Kubernetes 身份模拟](../config/impersonation)
- [AI 助手](./ai-assistant)
