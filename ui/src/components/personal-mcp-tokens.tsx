import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { X } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import { apiClient, authApiClient } from '@/lib/api-client'
import { fetchCurrentClusters } from '@/lib/api/cluster'
import { withSubPath } from '@/lib/subpath'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'

const capabilities = [
  'exec',
  'delete',
  'secrets',
  'clusterWrite',
  'helm',
] as const
type Capability = (typeof capabilities)[number]
type Scope = Partial<Record<Capability, boolean>> & {
  cluster: string
  namespace: string
  access: 'read-only' | 'read-write'
}
type Token = {
  id: number
  name: string
  createdAt: string
  expiresAt: string
  lastUsedAt: string | null
  scopes: Scope[]
}
const endpoint = '/users/me/mcp-tokens'
const emptyScope: Scope = { cluster: '', namespace: '', access: 'read-only' }
const selectStyle = 'h-9 min-w-0 rounded-md border bg-background px-2 text-sm'

function ScopeRow({
  scope,
  clusters,
  change,
  remove,
  owner,
}: {
  scope: Scope
  clusters: string[]
  change: (s: Scope) => void
  remove?: () => void
  owner: string
}) {
  const { t } = useTranslation()
  const namespaces = useQuery({
    queryKey: ['personal-mcp-ns', owner, scope.cluster],
    enabled: !!scope.cluster,
    queryFn: async () =>
      (
        await apiClient.get<{ items: { metadata: { name: string } }[] }>(
          `/_clusters/${encodeURIComponent(scope.cluster)}/namespaces/_all`
        )
      ).items
        .map((n) => n.metadata.name)
        .sort(),
    retry: false,
  })
  return (
    <div className="grid grid-cols-[1fr_1fr_auto] gap-2 sm:grid-cols-[1fr_1fr_7rem_2rem]">
      <select
        required
        className={selectStyle}
        aria-label={t('personalMcp.cluster')}
        value={scope.cluster}
        onChange={(e) => change({ ...emptyScope, cluster: e.target.value })}
      >
        <option value="">{t('personalMcp.cluster')}</option>
        {clusters.map((c) => (
          <option key={c}>{c}</option>
        ))}
      </select>
      <select
        required
        className={selectStyle}
        aria-label="Namespace"
        value={scope.namespace}
        disabled={!scope.cluster}
        onChange={(e) =>
          change({ ...scope, namespace: e.target.value, clusterWrite: false })
        }
      >
        <option value="">Namespace</option>
        <option value="*">{t('personalMcp.all')}</option>
        {namespaces.data?.map((n) => (
          <option key={n}>{n}</option>
        ))}
      </select>
      <select
        className={selectStyle}
        aria-label={t('personalMcp.access')}
        value={scope.access}
        onChange={(e) =>
          change({
            ...scope,
            access: e.target.value as Scope['access'],
            exec: false,
            delete: false,
            helm: false,
            clusterWrite: false,
          })
        }
      >
        <option value="read-only">{t('personalMcp.read-only')}</option>
        <option value="read-write">{t('personalMcp.read-write')}</option>
      </select>
      {remove && (
        <Button
          type="button"
          variant="ghost"
          size="icon"
          aria-label={t('personalMcp.remove')}
          onClick={remove}
        >
          <X />
        </Button>
      )}
      {scope.namespace && (
        <fieldset className="col-span-full flex flex-wrap gap-x-4 gap-y-2 rounded-md border p-2 text-xs">
          <legend className="px-1 font-medium">
            {t('personalMcp.advanced')}
          </legend>
          {capabilities
            .filter(
              (key) =>
                (key === 'secrets' || scope.access === 'read-write') &&
                (key !== 'clusterWrite' || scope.namespace === '*')
            )
            .map((key) => (
              <label key={key} className="flex items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={scope[key] ?? false}
                  onChange={(e) =>
                    change({ ...scope, [key]: e.target.checked })
                  }
                />
                {t('personalMcp.' + key)}
              </label>
            ))}
          {capabilities.some((key) => scope[key]) && (
            <p className="w-full text-amber-700 dark:text-amber-400">
              {t('personalMcp.warning')}
            </p>
          )}
        </fieldset>
      )}
      {namespaces.isError && (
        <p className="col-span-full text-sm text-destructive">
          {t('personalMcp.loadError')}
        </p>
      )}
    </div>
  )
}

export function PersonalMcpTokens({ owner }: { owner: string }) {
  const { t } = useTranslation()
  const [name, setName] = useState('')
  const [days, setDays] = useState('30')
  const [scopes, setScopes] = useState([emptyScope])
  const [config, setConfig] = useState('')
  const [busy, setBusy] = useState(false)
  const [creating, setCreating] = useState(false)
  const tokens = useQuery({
    queryKey: ['personal-mcp', owner],
    queryFn: () => authApiClient.get<Token[]>(endpoint),
  })
  const clusters = useQuery({
    queryKey: ['personal-mcp-clusters', owner],
    queryFn: fetchCurrentClusters,
    enabled: creating,
  })
  const overlap = scopes.some(
    (scope, i) =>
      scope.cluster &&
      scope.namespace &&
      scopes
        .slice(0, i)
        .some(
          (other) =>
            other.cluster === scope.cluster &&
            (other.namespace === '*' ||
              scope.namespace === '*' ||
              scope.namespace === other.namespace)
        )
  )
  async function create() {
    setBusy(true)
    try {
      const { token } = await authApiClient.post<{ token: string }>(endpoint, {
        name: name.trim(),
        days: Number(days),
        scopes,
      })
      setConfig(
        JSON.stringify(
          {
            mcpServers: {
              kite: {
                type: 'http',
                url: window.location.origin + withSubPath('/mcp'),
                headers: { Authorization: 'Bearer ' + token },
              },
            },
          },
          null,
          2
        )
      )
      setCreating(false)
      setName('')
      setDays('30')
      setScopes([emptyScope])
      void tokens.refetch()
    } catch (e) {
      toast.error((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  async function revoke(token: Token) {
    if (!window.confirm(t('personalMcp.confirm', { name: token.name }))) return
    setBusy(true)
    try {
      await authApiClient.delete(endpoint + '/' + token.id)
      await tokens.refetch()
    } catch (e) {
      toast.error((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  if (config)
    return (
      <div className="space-y-3">
        <p className="text-sm">{t('personalMcp.once')}</p>
        <Textarea
          readOnly
          className="max-h-64 font-mono text-xs"
          value={config}
          onFocus={(e) => e.target.select()}
        />
        <div className="flex justify-end gap-2">
          <Button variant="outline" onClick={() => setConfig('')}>
            {t('common.actions.close')}
          </Button>
          <Button
            onClick={async () => {
              try {
                await navigator.clipboard.writeText(config)
                toast.success(t('personalMcp.copied'))
              } catch {
                toast.error(t('personalMcp.manual'))
              }
            }}
          >
            {t('personalMcp.copy')}
          </Button>
        </div>
      </div>
    )
  if (creating)
    return (
      <form
        className="space-y-4"
        onSubmit={(e) => {
          e.preventDefault()
          void create()
        }}
      >
        <div className="grid grid-cols-2 gap-3 text-sm">
          <label className="space-y-1">
            <span>{t('personalMcp.name')}</span>
            <Input
              required
              maxLength={80}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="Claude Code"
            />
          </label>
          <label className="space-y-1">
            <span>{t('personalMcp.days')}</span>
            <Input
              type="number"
              min={1}
              max={365}
              required
              value={days}
              onChange={(e) => setDays(e.target.value)}
            />
          </label>
        </div>
        <p className="text-muted-foreground text-sm">{t('personalMcp.hint')}</p>
        {clusters.isError && <p role="alert">{t('personalMcp.loadError')}</p>}
        <div className="max-h-[30vh] space-y-2 overflow-y-auto">
          {scopes.map((s, i) => (
            <ScopeRow
              key={i}
              owner={owner}
              scope={s}
              clusters={
                clusters.data?.filter((c) => !c.error).map((c) => c.name) ?? []
              }
              change={(next) =>
                setScopes(scopes.map((x, j) => (i === j ? next : x)))
              }
              remove={
                scopes.length > 1
                  ? () => setScopes(scopes.filter((_, j) => i !== j))
                  : undefined
              }
            />
          ))}
        </div>
        {overlap && (
          <p role="alert" className="text-destructive text-sm">
            {t('personalMcp.overlap')}
          </p>
        )}
        <div className="flex flex-wrap gap-2">
          <Button
            type="button"
            variant="outline"
            disabled={scopes.length >= 100}
            onClick={() => setScopes([...scopes, emptyScope])}
          >
            {t('personalMcp.add')}
          </Button>
          <Button
            type="button"
            className="ml-auto"
            variant="ghost"
            disabled={busy}
            onClick={() => setCreating(false)}
          >
            {t('common.actions.cancel')}
          </Button>
          <Button
            disabled={
              busy ||
              overlap ||
              !name.trim() ||
              scopes.some((s) => !s.cluster || !s.namespace)
            }
          >
            {t('personalMcp.create')}
          </Button>
        </div>
      </form>
    )
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-4">
        <p className="text-muted-foreground text-sm">{t('personalMcp.info')}</p>
        <Button onClick={() => setCreating(true)}>
          {t('personalMcp.create')}
        </Button>
      </div>
      {tokens.isError && <p role="alert">{t('personalMcp.loadError')}</p>}
      <div className="max-h-[45vh] space-y-2 overflow-auto">
        {tokens.data?.map((token) => (
          <div
            key={token.id}
            className="space-y-1 rounded-lg border p-3 text-sm"
          >
            <div className="flex items-center justify-between">
              <strong className="break-all">
                {token.name} · #{token.id}
              </strong>
              <Button
                variant="outline"
                size="sm"
                disabled={busy}
                onClick={() => void revoke(token)}
              >
                {t('personalMcp.revoke')}
              </Button>
            </div>
            {token.scopes.map((s) => (
              <div className="break-all" key={JSON.stringify(s)}>
                {s.cluster} / {s.namespace} · {t('personalMcp.' + s.access)}
                {capabilities
                  .filter((k) => s[k])
                  .map((k) => (
                    <span key={k}> · {t('personalMcp.' + k)}</span>
                  ))}
              </div>
            ))}
            <div className="text-muted-foreground text-xs">
              {t('personalMcp.created')}{' '}
              {new Date(token.createdAt).toLocaleString()} ·{' '}
              {t('personalMcp.expires')}{' '}
              {new Date(token.expiresAt).toLocaleString()} ·{' '}
              {t('personalMcp.last')}{' '}
              {token.lastUsedAt
                ? new Date(token.lastUsedAt).toLocaleString()
                : '—'}
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}
