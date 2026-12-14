import { http } from '@tasknexus/plugin-sdk'

export type VpnStatus = {
  enabled: boolean
  ready: boolean
  node: string
  delay_ms: number | null
  checked_at: string
  error: string
  upload_total: number
  download_total: number
}

export type VpnNodeItem = {
  name: string
  type: string
  source: string
  delay_ms: number | null
  selected: boolean
}

export type VpnNodesResponse = {
  current_node: string
  nodes: VpnNodeItem[]
}

export type VpnConnectionItem = {
  id: string
  host: string
  rule: string
  upload: number
  download: number
  start: string
}

export type VpnConnectionsResponse = {
  upload_total: number
  download_total: number
  connections: VpnConnectionItem[]
}

export const vpnKeys = {
  all: ['plugin-vpn'] as const,
  status: () => [...vpnKeys.all, 'status'] as const,
  nodes: () => [...vpnKeys.all, 'nodes'] as const,
  connections: () => [...vpnKeys.all, 'connections'] as const,
}

export const vpnApi = {
  status: () => http.get<VpnStatus>('/api/vpn/status/').then((response) => response.data),
  nodes: () => http.get<VpnNodesResponse>('/api/vpn/nodes/').then((response) => response.data),
  selectNode: (name: string) =>
    http.post<VpnStatus>('/api/vpn/nodes/select/', { name }).then((response) => response.data),
  testNodes: () =>
    http.post<{ delays: Record<string, number | null> }>('/api/vpn/nodes/test/', {}).then((response) => response.data),
  refreshSubscriptions: () =>
    http.post<VpnStatus>('/api/vpn/subscriptions/refresh/', {}).then((response) => response.data),
  connections: () =>
    http.get<VpnConnectionsResponse>('/api/vpn/connections/').then((response) => response.data),
}
