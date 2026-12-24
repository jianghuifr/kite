import { Fragment, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ChevronDown, RotateCcw, Search, Server } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { toast } from 'sonner'

import type { APIKey, KeyCapabilities } from '@/types/api'
import { apiClient } from '@/lib/api-client'
import { fetchCurrentClusters } from '@/lib/api/cluster'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from '@/components/ui/sheet'

import {
  branch,
  capabilities,
  compact,
  custom,
  initialize,
  resolve,
  serialize,
  type Branch,
  type Defaults,
  type Level,
  type NamespaceRule,
  type Range,
} from './apikey-policy'

const selectStyle =
  'h-8 rounded-md border bg-background px-2 text-sm disabled:opacity-50'
const table =
  'w-full text-left text-sm whitespace-nowrap [&_td]:p-3 [&_th]:p-3 [&_th]:font-medium [&_th]:text-muted-foreground [&_th]:text-xs [&_thead]:bg-muted [&_tbody_tr]:border-t [&_tbody_tr:hover]:bg-muted/30'
const check = 'size-4 cursor-pointer align-middle accent-primary'
type Ceiling = 'admin' | 'viewer' | 'none' | 'custom'

function effective(level: Level, role: Ceiling) {
  if (role === 'none') return 'deny'
  if (role === 'viewer' && level === 'read-write') return 'read-only'
  return level
}

function Access({
  level,
  disabled,
  label,
  change,
  kind,
}: {
  level: Level
  disabled?: boolean
  label: string
  change: (v: Level) => void
  kind: 'global' | 'cluster' | 'namespace'
}) {
  const { t } = useTranslation()
  return (
    <select
      className={selectStyle}
      aria-label={label + ' ' + t('keyScopes.access')}
      value={level}
      disabled={disabled}
      onChange={(e) => change(e.target.value as Level)}
    >
      {kind !== 'global' && (
        <option value="inherit">{t('keyScopes.inherit')}</option>
      )}
      <option value="read-only">{t('keyScopes.read-only')}</option>
      <option value="read-write">{t('keyScopes.read-write')}</option>
      {kind === 'namespace' && (
        <option value="deny">{t('keyScopes.deny')}</option>
      )}
    </select>
  )
}

function Result({
  base,
  b,
  n,
  role,
}: {
  base: Defaults
  b: Branch
  n?: NamespaceRule
  role: Ceiling
}) {
  const { t } = useTranslation()
  const raw = resolve(base, b, n),
    level = effective(raw, role)
  const source =
    !b.visible || (n && !n.visible)
      ? 'outside'
      : raw !== level
        ? 'rbac'
        : n && n.level !== 'inherit'
          ? 'ns'
          : b.level !== 'inherit'
            ? 'cluster'
            : 'default'
  return (
    <div className="flex items-center gap-2 text-xs">
      <span
        className={`rounded-md px-2 py-1 font-medium ${level === 'deny' ? 'bg-muted text-muted-foreground' : level === 'read-write' ? 'bg-amber-500/10 text-amber-700 dark:text-amber-300' : 'bg-sky-500/10 text-sky-700 dark:text-sky-300'}`}
      >
        ● {t('keyScopes.' + level)}
      </span>
      <span className="text-muted-foreground">{t('keyScopes.' + source)}</span>
    </div>
  )
}

function Advanced({
  base,
  b,
  n,
  change,
  role,
}: {
  base: Defaults
  b?: Branch
  n?: NamespaceRule
  change: (a: KeyCapabilities) => void
  role: Ceiling
}) {
  const { t } = useTranslation()
  const row = n ?? b ?? base
  const level = effective(b ? resolve(base, b, n) : base.level, role)
  const partial =
    b &&
    (b.mode === 'some' || b.rows.some((s) => !s.visible || s.level === 'deny'))
  return (
    <div className="space-y-3 rounded-lg bg-muted/40 p-3 text-xs whitespace-normal">
      <div className="flex flex-wrap gap-4">
        {capabilities
          .filter((k) => !n || k !== 'clusterWrite')
          .map((k) => {
            const own = row.advanced[k]
            const allowed =
              n?.advanced[k] ?? b?.advanced[k] ?? base.advanced[k] ?? false
            const source =
              n?.advanced[k] !== undefined
                ? 'ns'
                : b?.advanced[k] !== undefined
                  ? 'cluster'
                  : 'default'
            const locked =
              level === 'deny' ||
              (level !== 'read-write' && k !== 'secrets') ||
              (k === 'clusterWrite' && partial)
            return (
              <label key={k} className="grid gap-1">
                {t('keyScopes.' + k)}
                <select
                  className={selectStyle}
                  value={
                    own === undefined && b ? 'inherit' : own ? 'allow' : 'deny'
                  }
                  disabled={!!locked}
                  onChange={(e) => {
                    const next = { ...row.advanced }
                    if (e.target.value === 'inherit') delete next[k]
                    else next[k] = e.target.value === 'allow'
                    change(next)
                  }}
                >
                  {b && (
                    <option value="inherit">{t('keyScopes.inherit')}</option>
                  )}
                  <option value="allow">{t('keyScopes.allow')}</option>
                  <option value="deny">{t('keyScopes.block')}</option>
                </select>
                <span
                  className={
                    allowed && !locked
                      ? 'text-amber-600 dark:text-amber-300'
                      : 'text-muted-foreground'
                  }
                >
                  {t(
                    allowed && !locked ? 'keyScopes.allow' : 'keyScopes.block'
                  )}{' '}
                  · {t('keyScopes.' + (locked ? 'locked' : source))}
                </span>
              </label>
            )
          })}
      </div>
      <p className="text-muted-foreground">{t('keyScopes.warning')}</p>
    </div>
  )
}

function Namespaces({
  initial,
  base,
  role,
  owner,
  apply,
  close,
}: {
  initial: Branch
  base: Defaults
  role: Ceiling
  owner: string
  apply: (b: Branch) => void
  close: () => void
}) {
  const { t } = useTranslation()
  const [draft, setDraft] = useState(initial)
  const [query, setQuery] = useState('')
  const [only, setOnly] = useState(false)
  const [chosen, setChosen] = useState(new Set<string>())
  const [expanded, setExpanded] = useState('')
  const { name, mode } = draft
  const ns = useQuery({
    queryKey: ['key-scopes-ns', name],
    retry: false,
    queryFn: async () =>
      (
        await apiClient.get<{ items: { metadata: { name: string } }[] }>(
          `/_clusters/${encodeURIComponent(name)}/namespaces/_all`
        )
      ).items.map((n) => n.metadata.name),
  })
  const rules = new Map(draft.rows.map((r) => [r.name, r]))
  const names = [...new Set([...(ns.data ?? []), ...rules.keys()])].sort()
  const rows = names.map(
    (name): NamespaceRule =>
      rules.get(name) ?? {
        name,
        visible: mode !== 'some',
        level: 'inherit',
        advanced: {},
      }
  )
  const filtered = rows.filter(
    (r) =>
      r.name.toLowerCase().includes(query.trim().toLowerCase()) &&
      (!only || custom(r) || r.visible === (mode === 'some'))
  )
  const counts = rows.map((r) => effective(resolve(base, draft, r), role))
  const read = counts.filter((v) => v === 'read-only').length
  const write = counts.filter((v) => v === 'read-write').length
  const selected = filtered.filter((r) => chosen.has(r.name))
  function patch(list: NamespaceRule[], values: Partial<NamespaceRule>) {
    const ids = new Set(list.map((r) => r.name))
    setDraft({
      ...draft,
      mode: values.visible === false && mode === 'all' ? 'exclude' : mode,
      rows: rows.map((r) => (ids.has(r.name) ? { ...r, ...values } : r)),
    })
  }
  function setRange(next: Range) {
    if (mode === next) return
    if (
      next === 'all' &&
      rows.some((r) => !r.visible) &&
      !window.confirm(t('keyScopes.expand', { name }))
    )
      return
    if (
      mode === 'some' &&
      next === 'exclude' &&
      !window.confirm(t('keyScopes.future'))
    )
      return
    setDraft({
      ...draft,
      mode: next,
      rows: rows.map((r) => ({ ...r, visible: next === 'all' || r.visible })),
    })
    setChosen(new Set())
  }
  const valid = mode !== 'some' || rows.some((r) => r.visible)
  const loaded = ns.isSuccess && !ns.isFetching
  return (
    <Sheet
      open
      onOpenChange={(open) => {
        if (!open) close()
      }}
    >
      <SheetContent className="w-full max-w-full gap-0 sm:max-w-[min(960px,96vw)]">
        <SheetHeader className="gap-2 border-b p-5">
          <SheetDescription>
            {owner} / {t('keyScopes.title')}
          </SheetDescription>
          <SheetTitle className="text-xl">
            {name} / {t('keyScopes.nsTitle')}
          </SheetTitle>
          <div className="flex items-center gap-2 text-sm">
            {t('keyScopes.clusterDefault')}{' '}
            <Result b={draft} base={base} role={role} />
          </div>
        </SheetHeader>
        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-5 text-sm">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <b>{t('keyScopes.range')}</b>
            <div className="flex rounded-lg border bg-muted p-1">
              {(['all', 'some', 'exclude'] as const).map((v) => (
                <Button
                  size="sm"
                  key={v}
                  variant={mode === v ? 'outline' : 'ghost'}
                  aria-pressed={mode === v}
                  disabled={!loaded}
                  onClick={() => setRange(v)}
                >
                  {t('keyScopes.' + v)}
                </Button>
              ))}
            </div>
          </div>
          <p className="rounded-lg bg-sky-500/10 p-3 text-xs text-sky-800 dark:text-sky-200">
            {t('keyScopes.' + mode + 'Hint')}
          </p>
          {ns.isError && (
            <Button variant="outline" onClick={() => void ns.refetch()}>
              {t('keyScopes.loadError')} ↻
            </Button>
          )}
          {ns.isFetching && <p>{t('keyScopes.loading')}</p>}
          <div className="flex flex-wrap gap-4 text-xs">
            <b>
              {t('keyScopes.accessible')} {read + write} / {rows.length}
            </b>
            <span className="text-sky-600 dark:text-sky-300">
              ● {t('keyScopes.read-only')} {read}
            </span>
            <span className="text-amber-600 dark:text-amber-300">
              ● {t('keyScopes.read-write')} {write}
            </span>
            <span>
              {t('keyScopes.denied')} {rows.length - read - write}
            </span>
          </div>
          <div className="flex h-1.5 overflow-hidden rounded bg-muted">
            <div
              className="bg-sky-400"
              style={{ width: (read / Math.max(rows.length, 1)) * 100 + '%' }}
            />
            <div
              className="bg-amber-400"
              style={{ width: (write / Math.max(rows.length, 1)) * 100 + '%' }}
            />
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <Input
              className="min-w-40 flex-1"
              placeholder={t('keyScopes.findNs')}
              value={query}
              onChange={(e) => {
                setQuery(e.target.value)
                setChosen(new Set())
              }}
            />
            <label className="flex items-center gap-2 text-xs">
              <input
                type="checkbox"
                checked={only}
                onChange={(e) => {
                  setOnly(e.target.checked)
                  setChosen(new Set())
                }}
              />
              {t('keyScopes.onlyCustom')}
            </label>
          </div>
          {selected.length > 0 && (
            <div className="sticky top-0 z-10 flex flex-wrap items-center gap-1 rounded-lg border bg-muted p-2 text-xs shadow">
              <b className="mr-2">
                {t('keyScopes.someSummary', { count: selected.length })}
              </b>
              {(
                [
                  'show',
                  'hide',
                  'inherit',
                  'read-only',
                  'read-write',
                  'deny',
                ] as const
              ).map((action) => (
                <Button
                  key={action}
                  size="sm"
                  className="h-7 text-xs"
                  variant="outline"
                  disabled={
                    action !== 'show' &&
                    action !== 'hide' &&
                    selected.some((r) => !r.visible)
                  }
                  onClick={() => {
                    patch(
                      selected,
                      action === 'show' || action === 'hide'
                        ? { visible: action === 'show' }
                        : { level: action }
                    )
                    setChosen(new Set())
                  }}
                >
                  {t('keyScopes.' + action)}
                </Button>
              ))}
              <Button
                variant="ghost"
                size="sm"
                onClick={() => setChosen(new Set())}
              >
                {t('keyScopes.clear')}
              </Button>
            </div>
          )}
          <div className="overflow-auto rounded-lg border">
            <table className={table}>
              <thead>
                <tr>
                  <th>
                    <input
                      type="checkbox"
                      className={check}
                      aria-label={t('keyScopes.selectAll')}
                      ref={(el) => {
                        if (el)
                          el.indeterminate =
                            selected.length > 0 &&
                            selected.length < filtered.length
                      }}
                      checked={
                        !!filtered.length && selected.length === filtered.length
                      }
                      onChange={(e) =>
                        setChosen(
                          new Set(
                            e.target.checked ? filtered.map((r) => r.name) : []
                          )
                        )
                      }
                    />
                  </th>
                  {['ns', 'visible', 'access', 'effective', 'advanced'].map(
                    (k) => (
                      <th key={k}>{t('keyScopes.' + k)}</th>
                    )
                  )}
                </tr>
              </thead>
              <tbody>
                {filtered.map((r) => (
                  <Fragment key={r.name}>
                    <tr className={chosen.has(r.name) ? 'bg-sky-500/10' : ''}>
                      <td>
                        <input
                          className={check}
                          aria-label={t('keyScopes.select') + ' ' + r.name}
                          type="checkbox"
                          checked={chosen.has(r.name)}
                          onChange={(e) => {
                            const s = new Set(chosen)
                            if (e.target.checked) s.add(r.name)
                            else s.delete(r.name)
                            setChosen(s)
                          }}
                        />
                      </td>
                      <td className="font-mono text-xs">{r.name}</td>
                      <td>
                        <input
                          type="checkbox"
                          className={check}
                          aria-label={r.name + ' ' + t('keyScopes.visible')}
                          checked={r.visible}
                          onChange={(e) =>
                            patch([r], { visible: e.target.checked })
                          }
                        />
                      </td>
                      <td>
                        <Access
                          label={r.name}
                          kind="namespace"
                          disabled={!r.visible}
                          level={r.level}
                          change={(level) => patch([r], { level })}
                        />
                      </td>
                      <td>
                        <Result base={base} b={draft} n={r} role={role} />
                      </td>
                      <td>
                        <Button
                          variant="ghost"
                          size="sm"
                          disabled={!r.visible}
                          aria-expanded={expanded === r.name}
                          onClick={() =>
                            setExpanded(expanded === r.name ? '' : r.name)
                          }
                        >
                          {t(
                            Object.keys(r.advanced).length
                              ? 'keyScopes.custom'
                              : 'keyScopes.inherit'
                          )}
                          <ChevronDown />
                        </Button>
                      </td>
                    </tr>
                    {expanded === r.name && r.visible && (
                      <tr>
                        <td colSpan={6}>
                          <Advanced
                            base={base}
                            b={draft}
                            n={r}
                            role={role}
                            change={(advanced) => patch([r], { advanced })}
                          />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
                {!filtered.length && !ns.isFetching && (
                  <tr>
                    <td
                      colSpan={6}
                      className="text-center text-muted-foreground"
                    >
                      {t('keyScopes.empty')}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          <p className="text-xs text-muted-foreground">
            {t('keyScopes.batchHelp')}
          </p>
        </div>
        <div className="flex flex-wrap items-center justify-end gap-3 border-t p-4">
          <span className="mr-auto text-xs text-muted-foreground">
            {t(valid ? 'keyScopes.draftHint' : 'keyScopes.missing')}
          </span>
          <Button variant="outline" onClick={close}>
            {t('common.actions.cancel')}
          </Button>
          <Button
            disabled={!valid || ns.isFetching}
            onClick={() => apply(compact(draft))}
          >
            {t('keyScopes.apply')}
          </Button>
        </div>
      </SheetContent>
    </Sheet>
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
  const [original] = useState(() => initialize(apiKey))
  const [draft, setDraft] = useState(original)
  const { base, branches, restricted } = draft
  const [editing, setEditing] = useState<Branch>()
  const [expanded, setExpanded] = useState<string>()
  const [globalOpen, setGlobalOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [chosen, setChosen] = useState(false)
  const [only, setOnly] = useState(false)
  const [busy, setBusy] = useState(false)
  const clusters = useQuery({
    queryKey: ['key-scopes-clusters', apiKey.id],
    queryFn: fetchCurrentClusters,
    enabled: restricted,
  })
  const roles = apiKey.roles ?? []
  const role: Ceiling = !roles.length
    ? 'none'
    : roles.some((r) => r.name === 'admin')
      ? 'admin'
      : roles.every((r) => r.name === 'viewer')
        ? 'viewer'
        : 'custom'
  const selected = branches.filter((b) => b.visible)
  const search = query.trim().toLowerCase()
  const names = [
    ...new Set([
      ...(clusters.data ?? []).filter((c) => !c.error).map((c) => c.name),
      ...branches.map((b) => b.name),
    ]),
  ].sort()
  const shown = names
    .map((name) => branches.find((b) => b.name === name) ?? branch(name))
    .filter(
      (b) =>
        (!chosen || b.visible) &&
        (!only ||
          (b.visible && (custom(b) || b.mode !== 'all' || !!b.rows.length))) &&
        (b.name.toLowerCase().includes(search) ||
          b.rows.some((r) => r.name.toLowerCase().includes(search)))
    )
  function change(b: Branch) {
    setDraft({
      ...draft,
      branches: [...branches.filter((x) => x.name !== b.name), b],
    })
  }
  const policy = serialize(draft)
  const count = policy.scopes.length
  const dirty = JSON.stringify(draft) !== JSON.stringify(original)
  async function save() {
    if (!restricted && !window.confirm(t('keyScopes.confirm'))) return
    setBusy(true)
    try {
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
    <section className="min-w-0 space-y-4 rounded-xl border p-4 text-sm">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="font-semibold">{t('keyScopes.title')}</h3>
          <span className="text-xs text-muted-foreground">
            RBAC ·{' '}
            {roles.map((r) => r.name).join(', ') || t('keyScopes.noRole')}
          </span>
        </div>
        <div className="flex rounded-lg border bg-muted p-1">
          {[false, true].map((mode) => (
            <Button
              key={String(mode)}
              size="sm"
              className="h-7"
              aria-pressed={mode === restricted}
              variant={mode === restricted ? 'outline' : 'ghost'}
              onClick={() => setDraft({ ...draft, restricted: mode })}
            >
              {t(mode ? 'keyScopes.restrict' : 'keyScopes.roleMode')}
            </Button>
          ))}
        </div>
      </div>
      <p className="text-xs text-muted-foreground">
        {t(restricted ? 'keyScopes.hint' : 'keyScopes.roles')}{' '}
        {restricted && role === 'custom' && t('keyScopes.customRoles')}
      </p>
      {restricted && (
        <>
          <div className="flex flex-wrap items-center gap-3 rounded-lg bg-muted/60 p-3">
            <b>{t('keyScopes.default')}</b>
            <Access
              label={t('keyScopes.default')}
              kind="global"
              level={base.level}
              change={(level) => {
                if (level === 'read-only' || level === 'read-write')
                  setDraft({ ...draft, base: { ...base, level } })
              }}
            />
            <span className="text-xs text-muted-foreground">
              {t('keyScopes.summary', {
                visible: selected.length,
                total: names.length,
                count: selected.reduce((n, b) => n + b.rows.length, 0),
              })}
            </span>
            <Button
              className="ml-auto"
              size="sm"
              variant="outline"
              aria-expanded={globalOpen}
              onClick={() => setGlobalOpen(!globalOpen)}
            >
              {t('keyScopes.advanced')}
              <ChevronDown />
            </Button>
          </div>
          {globalOpen && (
            <Advanced
              base={base}
              role={role}
              change={(advanced) =>
                setDraft({ ...draft, base: { ...base, advanced } })
              }
            />
          )}
          <div className="flex flex-wrap items-center gap-4 text-xs">
            <div className="relative min-w-48 flex-1">
              <Search className="absolute top-2.5 left-3 size-4 text-muted-foreground" />
              <Input
                className="pl-9"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={t('keyScopes.search')}
              />
            </div>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={chosen}
                onChange={(e) => setChosen(e.target.checked)}
              />
              {t('keyScopes.selected')}
            </label>
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={only}
                onChange={(e) => setOnly(e.target.checked)}
              />
              {t('keyScopes.onlyCustom')}
            </label>
          </div>
          {clusters.isError && (
            <Button variant="outline" onClick={() => void clusters.refetch()}>
              {t('keyScopes.loadError')} ↻
            </Button>
          )}
          <div className="max-h-[43vh] overflow-auto rounded-lg border">
            <table className={table}>
              <thead className="sticky top-0 z-10">
                <tr>
                  {[
                    'cluster',
                    'visible',
                    'access',
                    'effective',
                    'range',
                    'options',
                  ].map((k) => (
                    <th key={k}>{t('keyScopes.' + k)}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {shown.map((b) => (
                  <Fragment key={b.name}>
                    <tr>
                      <td>
                        <div className="flex items-center gap-2">
                          <Server className="size-4 text-muted-foreground" />
                          <b>{b.name}</b>
                        </div>
                      </td>
                      <td>
                        <input
                          aria-label={b.name + ' ' + t('keyScopes.visible')}
                          type="checkbox"
                          className={check}
                          checked={b.visible}
                          onChange={(e) =>
                            change({ ...b, visible: e.target.checked })
                          }
                        />
                      </td>
                      <td>
                        <Access
                          level={b.level}
                          kind="cluster"
                          label={b.name}
                          disabled={!b.visible}
                          change={(level) => change({ ...b, level })}
                        />
                      </td>
                      <td>
                        <Result base={base} b={b} role={role} />
                      </td>
                      <td className="text-xs">
                        {!b.visible
                          ? '—'
                          : b.mode === 'exclude'
                            ? t('keyScopes.excludedCount', {
                                count: b.rows.filter((r) => !r.visible).length,
                              })
                            : t(
                                b.mode === 'some'
                                  ? 'keyScopes.someSummary'
                                  : 'keyScopes.allSummary',
                                { count: b.rows.length }
                              )}
                      </td>
                      <td>
                        <div className="flex gap-1">
                          <Button
                            disabled={!b.visible}
                            variant="outline"
                            size="sm"
                            onClick={() => setEditing(b)}
                          >
                            {t('keyScopes.configure')}
                          </Button>
                          <Button
                            disabled={!b.visible}
                            variant="ghost"
                            size="sm"
                            aria-expanded={expanded === b.name}
                            onClick={() =>
                              setExpanded(
                                expanded === b.name ? undefined : b.name
                              )
                            }
                          >
                            {t('keyScopes.more')}
                            <ChevronDown />
                          </Button>
                        </div>
                      </td>
                    </tr>
                    {expanded === b.name && b.visible && (
                      <tr>
                        <td colSpan={6}>
                          <Advanced
                            base={base}
                            b={b}
                            role={role}
                            change={(advanced) => change({ ...b, advanced })}
                          />
                        </td>
                      </tr>
                    )}
                  </Fragment>
                ))}
                {!shown.length && (
                  <tr>
                    <td
                      colSpan={6}
                      className="text-center text-muted-foreground"
                    >
                      {t(
                        clusters.isFetching
                          ? 'keyScopes.loading'
                          : 'keyScopes.empty'
                      )}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </>
      )}
      <div className="flex flex-wrap items-center justify-end gap-2 border-t pt-4">
        <span
          className={`mr-auto text-xs ${count > 100 ? 'text-destructive' : 'text-muted-foreground'}`}
        >
          {dirty && t('keyScopes.dirty')}{' '}
          {restricted &&
            t(count ? 'keyScopes.count' : 'keyScopes.pick', { count })}
        </span>
        <Button
          disabled={!dirty || busy}
          variant="outline"
          onClick={() => setDraft(original)}
        >
          <RotateCcw />
          {t('keyScopes.undo')}
        </Button>
        <Button
          disabled={
            busy ||
            !dirty ||
            (restricted
              ? !count || count > 100 || role === 'none'
              : !apiKey.keyPolicy)
          }
          onClick={() => void save()}
        >
          {t(restricted ? 'keyScopes.save' : 'keyScopes.reset')}
        </Button>
      </div>
      {editing && (
        <Namespaces
          initial={editing}
          base={base}
          role={role}
          owner={apiKey.username}
          close={() => setEditing(undefined)}
          apply={(b) => {
            change(b)
            setEditing(undefined)
          }}
        />
      )}
    </section>
  )
}
