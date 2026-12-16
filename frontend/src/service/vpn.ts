import { http } from '@tasknexus/plugin-sdk'

export type VpnAgentStatus = {
  id: number
  name: string
  status: string
  online: boolean
  os: string
  arch: string
  enabled: boolean
  selected_node: string
  inject_for_tasks: boolean
  proxy_port: number | null
  controller_port: number | null
  healthy: boolean
  state: string
  module_version: string
  node: string
  delay_ms: number | null
  error: string
  delays: Record<string, number | null>
}

export type VpnDuplicateNodeWarning = {
  node: string
  agent_ids: number[]
  agent_names: string[]
  message: string
}

export type VpnAgentsResponse = {
  mihomo_version: string
  agents: VpnAgentStatus[]
  duplicate_node_warnings: VpnDuplicateNodeWarning[]
}

export type VpnAgentUpdatePayload = {
  enabled?: boolean
  selected_node?: string
  inject_for_tasks?: boolean
}

export type VpnAgentUpdateResponse = VpnAgentStatus & {
  synced: boolean
}

export type VpnNodeItem = {
  name: string
  type: string
  source: string
  delay_ms: number | null
}

export type VpnNodesResponse = {
  nodes: VpnNodeItem[]
}

export type VpnRefreshResponse = {
  node_count: number
  synced_agent_ids: number[]
}

export type VpnDelayTestResponse = {
  agent_id: number
  delays: Record<string, number | null>
}

export type VpnSyncResponse = {
  agent_id: number
  synced: boolean
}

export const vpnKeys = {
  all: ['plugin-vpn'] as const,
  agents: () => [...vpnKeys.all, 'agents'] as const,
  nodes: () => [...vpnKeys.all, 'nodes'] as const,
}

export const vpnApi = {
  agents: () => http.get<VpnAgentsResponse>('/api/vpn/agents/').then((response) => response.data),
  updateAgent: (agentId: number, payload: VpnAgentUpdatePayload) =>
    http.patch<VpnAgentUpdateResponse>(`/api/vpn/agents/${agentId}/`, payload).then((response) => response.data),
  syncAgent: (agentId: number) =>
    http.post<VpnSyncResponse>(`/api/vpn/agents/${agentId}/sync/`, {}).then((response) => response.data),
  testAgentDelays: (agentId: number, nodes?: string[]) =>
    http
      .post<VpnDelayTestResponse>(`/api/vpn/agents/${agentId}/test-delays/`, nodes ? { nodes } : {})
      .then((response) => response.data),
  nodes: () => http.get<VpnNodesResponse>('/api/vpn/nodes/').then((response) => response.data),
  refreshSubscriptions: () =>
    http.post<VpnRefreshResponse>('/api/vpn/subscriptions/refresh/', {}).then((response) => response.data),
}
