export const SECRET_MASK = '***'
export const DEFAULT_HEALTH_CHECK_URL = 'https://www.gstatic.com/generate_204'

export type VpnSubscriptionDraft = {
  name: string
  url: string
  savedMasked: boolean
  refresh_hours: number
}

export type VpnGlobalConfigDraft = {
  mihomo_version: string
  subscriptions: VpnSubscriptionDraft[]
  manual_proxies: string
  hasSavedManualProxies: boolean
  clearManualProxies: boolean
  direct_domains: string[]
  health_check_url: string
}

export type DuplicateSelectedNode = {
  node: string
  agentNames: string[]
}

const URL_PATTERN = /^https?:\/\/[^\s'"`]+$/
const VERSION_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$/

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value)
}

function asText(value: unknown): string {
  return typeof value === 'string' ? value : value === null || value === undefined ? '' : String(value)
}

export function normalizeVpnConfig(raw: unknown): VpnGlobalConfigDraft {
  const source = isRecord(raw) ? raw : {}
  const subscriptions: VpnSubscriptionDraft[] = []
  if (Array.isArray(source.subscriptions)) {
    for (const item of source.subscriptions) {
      if (!isRecord(item)) continue
      const masked = asText(item.url) === SECRET_MASK
      const parsedHours = Number(item.refresh_hours)
      subscriptions.push({
        name: asText(item.name),
        url: masked ? '' : asText(item.url),
        savedMasked: masked,
        refresh_hours: Number.isFinite(parsedHours) ? Math.trunc(parsedHours) : 12,
      })
    }
  }
  const hasSavedManual = asText(source.manual_proxies) === SECRET_MASK
  const directDomains = Array.isArray(source.direct_domains)
    ? source.direct_domains.map(asText).filter((item) => item.trim().length > 0)
    : []
  return {
    mihomo_version: asText(source.mihomo_version).trim(),
    subscriptions,
    manual_proxies: hasSavedManual ? '' : asText(source.manual_proxies),
    hasSavedManualProxies: hasSavedManual,
    clearManualProxies: false,
    direct_domains: directDomains,
    health_check_url: asText(source.health_check_url) || DEFAULT_HEALTH_CHECK_URL,
  }
}

export function validateVpnConfig(draft: VpnGlobalConfigDraft): string | null {
  const version = draft.mihomo_version.trim()
  if (version && !VERSION_PATTERN.test(version)) {
    return 'mihomoVersionInvalid'
  }
  const seenNames = new Set<string>()
  for (const item of draft.subscriptions) {
    const name = item.name.trim()
    if (!name || name.includes('/')) return 'subscriptionNameRequired'
    if (seenNames.has(name)) return 'subscriptionNameDuplicate'
    seenNames.add(name)
    if (!Number.isInteger(item.refresh_hours) || item.refresh_hours < 1 || item.refresh_hours > 168) {
      return 'refreshHoursInvalid'
    }
    const url = item.url.trim()
    if (url) {
      if (!URL_PATTERN.test(url)) return 'subscriptionUrlRequired'
    } else if (!item.savedMasked) {
      return 'subscriptionUrlRequired'
    }
  }
  const healthUrl = draft.health_check_url.trim() || DEFAULT_HEALTH_CHECK_URL
  if (!URL_PATTERN.test(healthUrl)) return 'healthCheckUrlInvalid'
  return null
}

export function serializeVpnConfig(draft: VpnGlobalConfigDraft) {
  let manualProxiesPayload = ''
  if (draft.clearManualProxies) {
    manualProxiesPayload = ''
  } else if (draft.manual_proxies.trim()) {
    manualProxiesPayload = draft.manual_proxies.trim()
  } else if (draft.hasSavedManualProxies) {
    manualProxiesPayload = SECRET_MASK
  }
  return {
    mihomo_version: draft.mihomo_version.trim(),
    subscriptions: draft.subscriptions.map((item) => ({
      name: item.name.trim(),
      url: item.url.trim() || (item.savedMasked ? SECRET_MASK : ''),
      refresh_hours: item.refresh_hours,
    })),
    manual_proxies: manualProxiesPayload,
    direct_domains: draft.direct_domains.map((item) => item.trim()).filter(Boolean),
    health_check_url: draft.health_check_url.trim() || DEFAULT_HEALTH_CHECK_URL,
  }
}

export function findDuplicateSelectedNodes(
  agents: Array<{ name: string; enabled: boolean; selected_node: string }>,
): DuplicateSelectedNode[] {
  const grouped = new Map<string, string[]>()
  for (const agent of agents) {
    const selectedNode = agent.selected_node.trim()
    if (!agent.enabled || !selectedNode) continue
    const members = grouped.get(selectedNode)
    if (members) {
      members.push(agent.name)
    } else {
      grouped.set(selectedNode, [agent.name])
    }
  }
  return Array.from(grouped.entries())
    .filter(([, members]) => members.length >= 2)
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([node, agentNames]) => ({ node, agentNames }))
}
