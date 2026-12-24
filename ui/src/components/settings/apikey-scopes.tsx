import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import {
  ChevronDown,
  ChevronRight,
  RotateCcw,
  Search,
  Server,
  SlidersHorizontal,
} from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import type { APIKey, APIKeyScope as Scope } from '@/types/api'
import { apiClient } from '@/lib/api-client'
import { fetchCurrentClusters } from '@/lib/api/cluster'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'

const capabilities = [
  'exec',
  'delete',
  'secrets',
  'clusterWrite',
  'helm',
] as const
type Level = Scope['access']
type Setting = Level | 'inherit'
type Branch = {
  name: string
  visible: boolean
  level: Setting
  all: boolean
  rows: Scope[]
}
const selectStyle = 'h-8 rounded-md border bg-background px-2 text-sm'
const grid =
  'grid grid-cols-[minmax(13rem,1fr)_4rem_8rem_11rem_4rem] items-center gap-2 px-3 py-2'
const inherited = (cluster: string, namespace: string): Scope => ({
  cluster,
  namespace,
  access: 'read-only',
  inherit: true,
})
const setting = (s: Scope): Setting => (s.inherit ? 'inherit' : s.access)
const resolve = (value: Setting, parent: Level) =>
  value === 'inherit' ? parent : value
function initialize(key: APIKey): Branch[] {
  const policy = key.keyPolicy
  if (!policy) return []
  return Array.from(new Set(policy.scopes.map((s) => s.cluster)), (name) => {
    const rows = policy.scopes.filter((s) => s.cluster === name)
    const star = rows.find((s) => s.namespace === '*')
    const parent = policy.clusterDefaults?.[name]
    return {
      name,
      visible: true,
      rows,
      all: !!star,
      level: star
        ? setting(star)
        : parent === 'read-only' || parent === 'read-write'
          ? parent
          : 'inherit',
    }
  })
}
function materialize(row: Scope, parent: Level): Scope {
  const access = resolve(setting(row), parent)
  if (access === 'read-only')
    return {
      cluster: row.cluster,
      namespace: row.namespace,
      inherit: row.inherit,
      access,
      secrets: row.secrets,
    }
  return { ...row, access }
}

function PermissionRow({
  label,
  resource,
  visible,
  onVisible,
  level,
  parent,
  source,
  onLevel,
  row,
  update,
}: {
  label: string
  resource: React.ReactNode
  visible: boolean
  onVisible?: (checked: boolean) => void
  level: Setting
  parent: Level
  source: string
  onLevel: (value: Setting) => void
  row?: Scope
  update?: (next: Scope) => void
}) {
  const { t } = useTranslation()
  const [advanced, setAdvanced] = useState(false)
  const actual = resolve(level, parent)
  const active = capabilities.filter((k) => row?.[k]).length
  return (
    <>
      <div className={grid}>
        <div className="min-w-0">{resource}</div>
        <input
          aria-label={label + ' ' + t('keyScopes.visible')}
          type="checkbox"
          className="mx-auto size-4 accent-primary"
          checked={visible}
          disabled={!onVisible}
          onChange={(e) => onVisible?.(e.target.checked)}
        />
        <select
          className={selectStyle}
          aria-label={label + ' ' + t('keyScopes.access')}
          disabled={!visible}
          value={level}
          onChange={(e) => onLevel(e.target.value as Setting)}
        >
          {(['inherit', 'read-only', 'read-write'] as const).map((v) => (
            <option key={v} value={v}>
              {t('keyScopes.' + v)}
            </option>
          ))}
        </select>
        <div className="flex flex-wrap items-center gap-x-2 text-xs">
          {visible ? (
            <>
              <span
                className={
                  actual === 'read-write'
                    ? 'font-medium text-amber-700 dark:text-amber-400'
                    : 'font-medium text-sky-700 dark:text-sky-300'
                }
              >
                {t('keyScopes.' + actual)}
              </span>
              <span className="text-muted-foreground">
                {level === 'inherit' ? source : t('keyScopes.custom')}
              </span>
            </>
          ) : (
            <span className="text-muted-foreground">
              {t('keyScopes.denied')}
            </span>
          )}
        </div>
        <div className="flex justify-end">
          {visible && level !== 'inherit' && (
            <Button
              type="button"
              variant="ghost"
              size="icon"
              className="size-7"
              title={t('keyScopes.resetLevel')}
              aria-label={label + ' ' + t('keyScopes.resetLevel')}
              onClick={() => onLevel('inherit')}
            >
              <RotateCcw className="size-3.5" />
            </Button>
          )}
          {visible && row && update && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-7 gap-1 px-1"
              title={t('keyScopes.advanced')}
              aria-label={label + ' ' + t('keyScopes.advanced')}
              aria-expanded={advanced}
              onClick={() => setAdvanced(!advanced)}
            >
              <SlidersHorizontal className="size-4" />
              {active || null}
            </Button>
          )}
        </div>
      </div>
      {advanced && visible && row && update && (
        <div className="mx-3 mb-3 space-y-2 rounded-md border bg-background p-3 text-xs">
          <p className="font-medium">{t('keyScopes.advanced')}</p>
          <div className="flex flex-wrap gap-4">
            {capabilities
              .filter(
                (k) =>
                  (actual === 'read-write' || k === 'secrets') &&
                  (k !== 'clusterWrite' || row.namespace === '*')
              )
              .map((k) => (
                <label key={k} className="flex items-center gap-1.5">
                  <input
                    type="checkbox"
                    checked={!!row[k]}
                    onChange={(e) => update({ ...row, [k]: e.target.checked })}
                  />
                  {t('keyScopes.' + k)}
                </label>
              ))}
          </div>
          <p className="text-muted-foreground">{t('keyScopes.warning')}</p>
        </div>
      )}
    </>
  )
}

function ClusterRow({
  branch,
  base,
  change,
  onlyCustom,
  search,
}: {
  branch: Branch
  base: Level
  change: (next: Branch) => void
  onlyCustom: boolean
  search: string
}) {
  const { t } = useTranslation()
  const { name, visible, level, all, rows } = branch
  const [expanded, setExpanded] = useState(false)
  const [filter, setFilter] = useState('')
  const matchNs = search && !name.toLowerCase().includes(search) ? search : ''
  const [collapsedSearch, setCollapsedSearch] = useState('')
  const open = matchNs ? collapsedSearch !== matchNs : expanded
  function toggleOpen() {
    if (matchNs) setCollapsedSearch(open ? matchNs : '')
    else setExpanded(!expanded)
  }
  const ns = useQuery({
    queryKey: ['key-scopes-ns', name],
    enabled: open && visible,
    retry: false,
    queryFn: async () =>
      (
        await apiClient.get<{ items: { metadata: { name: string } }[] }>(
          `/_clusters/${encodeURIComponent(name)}/namespaces/_all`
        )
      ).items.map((n) => n.metadata.name),
  })
  const star = rows.find((s) => s.namespace === '*')
  const overrides = rows.filter((s) => s.namespace !== '*')
  const actual = resolve(level, base)
  const parent =
    level === 'inherit' ? t('keyScopes.default') : t('keyScopes.cluster')
  const names = [
    ...new Set([...overrides.map((s) => s.namespace), ...(ns.data ?? [])]),
  ]
    .sort()
    .filter(
      (n) =>
        n.toLowerCase().includes(matchNs) &&
        n.toLowerCase().includes(filter.trim().toLowerCase()) &&
        (!onlyCustom || overrides.some((s) => s.namespace === n))
    )
  function replace(namespace: string, next?: Scope) {
    const rest = rows.filter((s) => s.namespace !== namespace)
    change({ ...branch, rows: next ? [...rest, next] : rest })
  }
  function setRange(next: boolean) {
    if (next && !window.confirm(t('keyScopes.expand', { name }))) return
    change({
      ...branch,
      all: next,
      rows: next
        ? [
            ...overrides.map((s) => ({
              ...s,
              inherit: false,
              access: resolve(setting(s), actual),
            })),
            {
              ...inherited(name, '*'),
              access: actual,
              inherit: level === 'inherit',
            },
          ]
        : overrides,
    })
  }
  return (
    <div className="border-b last:border-b-0">
      <PermissionRow
        label={name}
        visible={visible}
        onVisible={(checked) => {
          change({ ...branch, visible: checked })
          if (checked) setExpanded(true)
        }}
        level={level}
        parent={base}
        source={t('keyScopes.default')}
        onLevel={(next) =>
          change({
            ...branch,
            level: next,
            rows: rows.map((s) =>
              s.namespace === '*'
                ? {
                    ...s,
                    inherit: next === 'inherit',
                    access: resolve(next, base),
                  }
                : s
            ),
          })
        }
        row={star}
        update={(next) => replace('*', next)}
        resource={
          <button
            type="button"
            disabled={!visible}
            className="flex w-full items-center gap-2 text-left disabled:opacity-60"
            aria-expanded={visible && open}
            onClick={toggleOpen}
          >
            {open && visible ? (
              <ChevronDown className="size-4 shrink-0" />
            ) : (
              <ChevronRight className="size-4 shrink-0" />
            )}
            <Server className="size-4 shrink-0 text-muted-foreground" />
            <span className="truncate font-medium" title={name}>
              {name}
            </span>
          </button>
        }
      />
      {visible && (
        <div className="flex items-center gap-3 pb-2 pl-9 text-xs text-muted-foreground">
          <span>{t('keyScopes.range')}</span>
          <span className={!all && !overrides.length ? 'text-destructive' : ''}>
            {t(all ? 'keyScopes.allSummary' : 'keyScopes.someSummary', {
              count: overrides.length,
            })}
          </span>
          <Button
            type="button"
            size="sm"
            variant="outline"
            className="h-7 text-xs"
            aria-expanded={open}
            onClick={toggleOpen}
          >
            {t(open ? 'keyScopes.collapse' : 'keyScopes.configure')}
          </Button>
        </div>
      )}
      {visible && open && (
        <div className="border-t bg-muted/25">
          <div className="flex items-center gap-3 px-4 pt-3">
            <select
              aria-label={name + ' ' + t('keyScopes.range')}
              className={selectStyle}
              value={all ? 'all' : 'some'}
              onChange={(e) => setRange(e.target.value === 'all')}
            >
              <option value="all">{t('keyScopes.all')}</option>
              <option value="some">{t('keyScopes.some')}</option>
            </select>
            <Input
              className="h-8 max-w-xs bg-background"
              placeholder={t('keyScopes.findNs')}
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
          </div>
          <p className="px-4 py-2 text-xs text-muted-foreground">
            {t(all ? 'keyScopes.allHint' : 'keyScopes.someHint')}
          </p>
          {ns.isError && (
            <button
              type="button"
              className="px-4 pb-2 text-destructive"
              onClick={() => void ns.refetch()}
            >
              {t('keyScopes.loadError')} ↻
            </button>
          )}
          {!names.length && (
            <p className="p-4 text-center text-muted-foreground">
              {t(ns.isFetching ? 'keyScopes.loading' : 'keyScopes.empty')}
            </p>
          )}
          {names.map((n) => {
            const current = overrides.find((s) => s.namespace === n)
            const row =
              current ??
              (star
                ? { ...star, namespace: n, clusterWrite: false, inherit: true }
                : inherited(name, n))
            return (
              <PermissionRow
                key={n}
                label={name + '/' + n}
                resource={
                  <div className="truncate pl-9 text-xs" title={n}>
                    {n}
                  </div>
                }
                visible={all || !!current}
                onVisible={
                  all
                    ? undefined
                    : (checked) => replace(n, checked ? row : undefined)
                }
                level={setting(row)}
                parent={actual}
                source={parent}
                onLevel={(next) =>
                  replace(
                    n,
                    next === 'inherit' && all
                      ? undefined
                      : {
                          ...row,
                          inherit: next === 'inherit',
                          access: resolve(next, actual),
                        }
                  )
                }
                row={row}
                update={(next) =>
                  replace(
                    n,
                    all
                      ? {
                          ...next,
                          inherit: false,
                          access: resolve(setting(next), actual),
                        }
                      : next
                  )
                }
              />
            )
          })}
        </div>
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
  const [restricted, setRestricted] = useState(!!apiKey.keyPolicy)
  const [base, setBase] = useState<Level>(
    apiKey.keyPolicy?.defaultAccess ?? 'read-only'
  )
  const [branches, setBranches] = useState(() => initialize(apiKey))
  const [search, setSearch] = useState('')
  const [selectedOnly, setSelectedOnly] = useState(false)
  const [onlyCustom, setOnlyCustom] = useState(false)
  const [busy, setBusy] = useState(false)
  const clusters = useQuery({
    queryKey: ['key-scopes-clusters', apiKey.id],
    queryFn: fetchCurrentClusters,
    enabled: restricted,
  })
  const names = [
    ...new Set([
      ...(clusters.data ?? []).filter((c) => !c.error).map((c) => c.name),
      ...branches.map((b) => b.name),
    ]),
  ].sort()
  const selected = branches.filter((b) => b.visible)
  const scopes = selected.flatMap((b) =>
    b.rows.map((r) => materialize(r, resolve(b.level, base)))
  )
  const query = search.trim().toLowerCase()
  const shown = names
    .map(
      (name) =>
        branches.find((b) => b.name === name) ?? {
          name,
          visible: false,
          level: 'inherit' as const,
          all: true,
          rows: [inherited(name, '*')],
        }
    )
    .filter((b) => {
      if (selectedOnly && !b.visible) return false
      if (
        onlyCustom &&
        (!b.visible ||
          !(
            b.level !== 'inherit' ||
            !b.all ||
            b.rows.some(
              (s) => s.namespace !== '*' || capabilities.some((k) => s[k])
            )
          ))
      )
        return false
      return (
        b.name.toLowerCase().includes(query) ||
        b.rows.some((s) => s.namespace.toLowerCase().includes(query))
      )
    })
  const invalid = selected.some((b) => !b.rows.length)
  async function save() {
    if (!restricted && !window.confirm(t('keyScopes.confirm'))) return
    setBusy(true)
    try {
      const policy = {
        mode: 'scoped',
        defaultAccess: base,
        clusterDefaults: Object.fromEntries(
          selected
            .filter((b) => b.level !== 'inherit')
            .map((b) => [b.name, b.level])
        ),
        scopes,
      }
      await apiClient.put(
        `/admin/apikeys/${apiKey.id}/scopes`,
        restricted ? policy : { mode: 'roles', scopes: [] }
      )
      toast.success(t('keyScopes.saved'))
      onSaved()
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t('keyScopes.loadError'))
    } finally {
      setBusy(false)
    }
  }
  return (
    <section className="min-w-0 space-y-3 rounded-lg border p-4 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 className="font-semibold">{t('keyScopes.title')}</h3>
        <div className="flex gap-1 rounded-md bg-muted p-1">
          {[false, true].map((mode) => (
            <Button
              type="button"
              size="sm"
              className="h-7 text-xs"
              variant={mode === restricted ? 'outline' : 'ghost'}
              aria-pressed={mode === restricted}
              key={String(mode)}
              onClick={() => setRestricted(mode)}
            >
              {t(mode ? 'keyScopes.restrict' : 'keyScopes.roleMode')}
            </Button>
          ))}
        </div>
      </div>
      <p className="text-xs text-muted-foreground">
        {t(restricted ? 'keyScopes.hint' : 'keyScopes.roles')}
      </p>
      {restricted && (
        <>
          <div className="flex flex-wrap items-center gap-3">
            <label className="flex items-center gap-2 text-xs">
              {t('keyScopes.default')}
              <select
                className={selectStyle}
                value={base}
                onChange={(e) => {
                  const next = e.target.value as Level
                  setBase(next)
                  setBranches((old) =>
                    old.map((b) => ({
                      ...b,
                      rows: b.rows.map((row) =>
                        materialize(row, resolve(b.level, next))
                      ),
                    }))
                  )
                }}
              >
                <option value="read-only">{t('keyScopes.read-only')}</option>
                <option value="read-write">{t('keyScopes.read-write')}</option>
              </select>
            </label>
            <span className="text-xs text-muted-foreground">
              {t('keyScopes.summary', {
                visible: selected.length,
                total: names.length,
                count: scopes.filter((s) => s.namespace !== '*').length,
              })}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-3 text-xs">
            <div className="relative min-w-44 flex-1">
              <Search className="absolute top-2.5 left-3 size-4 text-muted-foreground" />
              <Input
                className="h-9 pl-9"
                placeholder={t('keyScopes.search')}
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
            <label className="flex items-center gap-1.5">
              <input
                type="checkbox"
                checked={selectedOnly}
                onChange={(e) => setSelectedOnly(e.target.checked)}
              />
              {t('keyScopes.selected')}
            </label>
            <label className="flex items-center gap-1.5">
              <input
                type="checkbox"
                checked={onlyCustom}
                onChange={(e) => setOnlyCustom(e.target.checked)}
              />
              {t('keyScopes.onlyCustom')}
            </label>
          </div>
          {clusters.isError && (
            <button
              className="text-destructive"
              onClick={() => void clusters.refetch()}
            >
              {t('keyScopes.loadError')} ↻
            </button>
          )}
          <div className="max-h-[42vh] overflow-auto rounded-md border">
            <div className="min-w-[740px]">
              <div
                className={
                  grid +
                  ' sticky top-0 z-10 bg-muted text-xs font-medium text-muted-foreground'
                }
              >
                <span>{t('keyScopes.resource')}</span>
                <span className="text-center">{t('keyScopes.visible')}</span>
                <span>{t('keyScopes.access')}</span>
                <span>{t('keyScopes.effective')}</span>
                <span className="text-right">{t('keyScopes.options')}</span>
              </div>
              {shown.map((b) => (
                <ClusterRow
                  key={b.name}
                  branch={b}
                  base={base}
                  search={query}
                  onlyCustom={onlyCustom}
                  change={(next) =>
                    setBranches((old) => [
                      ...old.filter((entry) => entry.name !== b.name),
                      {
                        ...next,
                        rows: next.rows.map((row) =>
                          materialize(row, resolve(next.level, base))
                        ),
                      },
                    ])
                  }
                />
              ))}
              {!shown.length && (
                <p className="p-6 text-center text-muted-foreground">
                  {t(
                    clusters.isFetching
                      ? 'keyScopes.loading'
                      : 'keyScopes.empty'
                  )}
                </p>
              )}
            </div>
          </div>
        </>
      )}
      {(restricted || apiKey.keyPolicy) && (
        <div className="flex flex-wrap items-center justify-end gap-3">
          {restricted && (
            <span className="mr-auto text-xs text-muted-foreground">
              {t(
                invalid
                  ? 'keyScopes.missing'
                  : !scopes.length
                    ? 'keyScopes.pick'
                    : 'keyScopes.count',
                { count: scopes.length }
              )}
            </span>
          )}
          <Button
            type="button"
            disabled={
              busy ||
              (restricted && (invalid || !scopes.length || scopes.length > 100))
            }
            onClick={() => void save()}
          >
            {t(restricted ? 'keyScopes.save' : 'keyScopes.reset')}
          </Button>
        </div>
      )}
    </section>
  )
}
