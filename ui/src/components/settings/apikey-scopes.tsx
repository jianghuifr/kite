import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { X } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import type { APIKey, APIKeyScope as Scope } from '@/types/api'
import { apiClient } from '@/lib/api-client'
import { fetchCurrentClusters } from '@/lib/api/cluster'
import { Button } from '@/components/ui/button'

const capabilities = [
  'exec',
  'delete',
  'secrets',
  'clusterWrite',
  'helm',
] as const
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
    queryKey: ['key-scopes-ns', owner, scope.cluster],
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
        aria-label={t('keyScopes.cluster')}
        value={scope.cluster}
        onChange={(e) => change({ ...emptyScope, cluster: e.target.value })}
      >
        <option value="">{t('keyScopes.cluster')}</option>
        {scope.cluster && !clusters.includes(scope.cluster) && (
          <option>{scope.cluster}</option>
        )}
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
        <option value="*">{t('keyScopes.all')}</option>
        {scope.namespace &&
          scope.namespace !== '*' &&
          !namespaces.data?.includes(scope.namespace) && (
            <option>{scope.namespace}</option>
          )}
        {namespaces.data?.map((n) => (
          <option key={n}>{n}</option>
        ))}
      </select>
      <select
        className={selectStyle}
        aria-label={t('keyScopes.access')}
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
        <option value="read-only">{t('keyScopes.read-only')}</option>
        <option value="read-write">{t('keyScopes.read-write')}</option>
      </select>
      {remove && (
        <Button
          type="button"
          variant="ghost"
          size="icon"
          aria-label={t('keyScopes.remove')}
          onClick={remove}
        >
          <X />
        </Button>
      )}
      {scope.namespace && (
        <fieldset className="col-span-full flex flex-wrap gap-x-4 gap-y-2 rounded-md border p-2 text-xs">
          <legend className="px-1 font-medium">
            {t('keyScopes.advanced')}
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
                {t('keyScopes.' + key)}
              </label>
            ))}
          {capabilities.some((key) => scope[key]) && (
            <p className="w-full text-amber-700 dark:text-amber-400">
              {t('keyScopes.warning')}
            </p>
          )}
        </fieldset>
      )}
      {namespaces.isError && (
        <p className="col-span-full text-sm text-destructive">
          {t('keyScopes.loadError')}
        </p>
      )}
    </div>
  )
}

export function APIKeyScopes({
  apiKey,
  onSaved,
}: {
  apiKey: APIKey
  onSaved: () => void
}) {
  const { t } = useTranslation()
  const owner = String(apiKey.id)
  const [enabled, setEnabled] = useState(!!apiKey.keyPolicy)
  const [scopes, setScopes] = useState<Scope[]>(
    apiKey.keyPolicy?.scopes ?? [emptyScope]
  )
  const [busy, setBusy] = useState(false)
  const clusters = useQuery({
    queryKey: ['key-scopes-clusters', owner],
    queryFn: fetchCurrentClusters,
    enabled,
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

  async function save() {
    if (!enabled && apiKey.keyPolicy && !window.confirm(t('keyScopes.confirm')))
      return
    setBusy(true)
    try {
      await apiClient.put(`/admin/apikeys/${apiKey.id}/scopes`, {
        mode: enabled ? 'scoped' : 'roles',
        scopes: enabled ? scopes : [],
      })
      toast.success(t('keyScopes.saved'))
      onSaved()
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t('keyScopes.loadError'))
    } finally {
      setBusy(false)
    }
  }
  return (
    <form
      className="space-y-3 rounded-lg border p-4"
      onSubmit={(event) => {
        event.preventDefault()
        void save()
      }}
    >
      <label className="flex items-center gap-2 text-sm font-medium">
        <input
          type="checkbox"
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
        />
        {t('keyScopes.title')}
      </label>
      <p className="text-sm text-muted-foreground">
        {t(enabled ? 'keyScopes.hint' : 'keyScopes.roles')}
      </p>
      {enabled && (
        <>
          {clusters.isError && <p role="alert">{t('keyScopes.loadError')}</p>}
          <div className="max-h-[30vh] space-y-2 overflow-y-auto">
            {scopes.map((s, i) => (
              <ScopeRow
                key={i}
                owner={owner}
                scope={s}
                clusters={
                  clusters.data?.filter((c) => !c.error).map((c) => c.name) ??
                  []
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
              {t('keyScopes.overlap')}
            </p>
          )}
          <div className="flex flex-wrap gap-2">
            <Button
              type="button"
              variant="outline"
              disabled={scopes.length >= 100}
              onClick={() => setScopes([...scopes, emptyScope])}
            >
              {t('keyScopes.add')}
            </Button>
          </div>
        </>
      )}
      <div className="flex justify-end">
        <Button
          type="submit"
          disabled={
            busy ||
            (enabled
              ? overlap ||
                !scopes.length ||
                scopes.some((s) => !s.cluster || !s.namespace)
              : !apiKey.keyPolicy)
          }
        >
          {t(enabled ? 'keyScopes.save' : 'keyScopes.reset')}
        </Button>
      </div>
    </form>
  )
}
