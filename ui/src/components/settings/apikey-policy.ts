import type {
  APIKey,
  APIKeyScope,
  KeyAccess,
  KeyCapabilities,
} from '@/types/api'

export const capabilities = [
  'exec',
  'delete',
  'secrets',
  'helm',
  'clusterWrite',
] as const
export type Level = KeyAccess | 'inherit' | 'deny'
export type Rule = { level: Level; advanced: KeyCapabilities }
export type NamespaceRule = Rule & { name: string; visible: boolean }
export type Range = 'all' | 'some' | 'exclude'
export type Branch = Rule & {
  name: string
  visible: boolean
  mode: Range
  rows: NamespaceRule[]
}
export type Defaults = { level: KeyAccess; advanced: KeyCapabilities }
export type Draft = { restricted: boolean; base: Defaults; branches: Branch[] }

export function custom(rule: Rule) {
  return rule.level !== 'inherit' || Object.keys(rule.advanced).length > 0
}

export function branch(name: string): Branch {
  return {
    name,
    visible: false,
    mode: 'all',
    level: 'inherit',
    advanced: {},
    rows: [],
  }
}

function readRule(row: APIKeyScope): Rule {
  // Missing advanced maps belong to the old whole-row override format.
  const advanced =
    row.advanced ??
    Object.fromEntries(
      capabilities
        .filter((k) => k !== 'clusterWrite' || row.namespace === '*')
        .map((k) => [k, !!row[k]])
    )
  return {
    advanced,
    level:
      row.access === 'deny'
        ? 'deny'
        : row.access === 'excluded'
          ? (row.excludedAccess ?? 'inherit')
          : row.inherit
            ? 'inherit'
            : row.access,
  }
}

export function initialize(key: APIKey): Draft {
  const p = key.keyPolicy
  const base: Defaults = {
    level: p?.defaultAccess ?? 'read-only',
    advanced: p?.advanced ?? {},
  }
  const branches = Array.from(
    new Set(p?.scopes.map((s) => s.cluster)),
    (name) => {
      const scopes = p!.scopes.filter((s) => s.cluster === name)
      const star = scopes.find((s) => s.namespace === '*')
      const rows = scopes
        .filter((s) => s !== star)
        .map((s) => ({
          ...readRule(s),
          name: s.namespace,
          visible: s.access !== 'excluded',
        }))
      const parent = p?.clusterDefaults?.[name]
      const b = branch(name)
      b.visible = true
      b.mode = !star
        ? 'some'
        : star.exclusionMode || rows.some((s) => !s.visible)
          ? 'exclude'
          : 'all'
      b.rows = rows
      if (star) Object.assign(b, readRule(star))
      else {
        b.level =
          parent === 'read-write' || parent === 'read-only' ? parent : 'inherit'
        b.advanced = p?.clusterAdvanced?.[name] ?? {}
      }
      return b
    }
  )
  return { restricted: !!p, base, branches }
}

export function resolve(base: Defaults, b: Branch, n?: NamespaceRule) {
  const inherited = b.level === 'inherit' ? base.level : b.level
  if (!b.visible || (n && !n.visible)) return 'deny'
  return n && n.level !== 'inherit' ? n.level : inherited
}

export function compact(b: Branch): Branch {
  return {
    ...b,
    rows: b.rows.filter((r) =>
      b.mode === 'some' ? r.visible : !r.visible || custom(r)
    ),
  }
}

export function serialize(d: Draft) {
  const selected = d.branches.filter((b) => b.visible)
  const scopes: APIKeyScope[] = []
  for (const b of selected) {
    const level = resolve(d.base, b)
    if (b.mode !== 'some')
      scopes.push({
        cluster: b.name,
        namespace: '*',
        access: level,
        inherit: b.level === 'inherit',
        advanced: b.advanced,
        exclusionMode: b.mode === 'exclude',
      })
    for (const row of b.rows) {
      scopes.push({
        cluster: b.name,
        namespace: row.name,
        access: row.visible ? resolve(d.base, b, row) : 'excluded',
        excludedAccess: row.visible ? undefined : row.level,
        inherit: row.visible && row.level === 'inherit',
        advanced: row.advanced,
      })
    }
  }
  return {
    mode: 'scoped',
    scopes,
    defaultAccess: d.base.level,
    advanced: d.base.advanced,
    clusterDefaults: Object.fromEntries(
      selected
        .filter((b) => b.level !== 'inherit')
        .map((b) => [b.name, b.level])
    ),
    clusterAdvanced: Object.fromEntries(
      selected.map((b) => [b.name, b.advanced])
    ),
  }
}
