import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import i18next from 'i18next'
import { I18nextProvider, initReactI18next } from 'react-i18next'
import { MemoryRouter } from 'react-router'
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { http, pluginsApi } from '@tasknexus/plugin-sdk'
import {
  SECRET_MASK,
  findDuplicateSelectedNodes,
  normalizeVpnConfig,
  serializeVpnConfig,
  validateVpnConfig,
} from '@/features/settings/config'
import { VpnAgentDetailPanel } from '@/features/settings/vpn-agent-detail-panel'
import { VpnSettingsSection } from '@/features/settings/vpn-section'
import { vpnSettingsLocale } from '@/locales'

const i18n = i18next.createInstance()

beforeAll(async () => {
  await i18n.use(initReactI18next).init({
    lng: 'zh',
    fallbackLng: 'zh',
    resources: {
      zh: { vpnSettings: vpnSettingsLocale.zh },
      en: { vpnSettings: vpnSettingsLocale.en },
    },
    interpolation: { escapeValue: false, prefix: '{', suffix: '}' },
  })
})

beforeEach(() => {
  vi.clearAllMocks()
})

describe('vpn config helpers', () => {
  it('preserves masked subscription urls and manual proxies and omits agents', () => {
    const draft = normalizeVpnConfig({
      mihomo_version: '1.19.0',
      subscriptions: [{ name: 'primary', url: SECRET_MASK, refresh_hours: 6 }],
      manual_proxies: SECRET_MASK,
      direct_domains: ['npmmirror.com'],
      health_check_url: 'https://www.gstatic.com/generate_204',
      agents: { '1': { enabled: true, selected_node: 'hk-01' } },
    })
    expect(validateVpnConfig(draft)).toBeNull()
    const payload = serializeVpnConfig(draft)
    expect(payload.mihomo_version).toBe('1.19.0')
    expect(payload.subscriptions[0].url).toBe(SECRET_MASK)
    expect(payload.manual_proxies).toBe(SECRET_MASK)
    expect('agents' in payload).toBe(false)
  })

  it('rejects invalid mihomo version, duplicate subscription names, and invalid urls', () => {
    const badVersion = normalizeVpnConfig({ mihomo_version: 'bad version!' })
    expect(validateVpnConfig(badVersion)).toBe('mihomoVersionInvalid')

    const duplicate = normalizeVpnConfig({
      subscriptions: [
        { name: 'dup', url: 'https://example.com/a', refresh_hours: 12 },
        { name: 'dup', url: 'https://example.com/b', refresh_hours: 12 },
      ],
    })
    expect(validateVpnConfig(duplicate)).toBe('subscriptionNameDuplicate')

    const badUrl = normalizeVpnConfig({
      subscriptions: [{ name: 'main', url: 'ftp://invalid', refresh_hours: 12 }],
    })
    expect(validateVpnConfig(badUrl)).toBe('subscriptionUrlRequired')
  })

  it('detects duplicate selected nodes only across enabled agents', () => {
    const warnings = findDuplicateSelectedNodes([
      { name: 'agent-a', enabled: true, selected_node: 'hk-01' },
      { name: 'agent-b', enabled: true, selected_node: 'hk-01' },
      { name: 'agent-c', enabled: false, selected_node: 'jp-01' },
      { name: 'agent-d', enabled: true, selected_node: 'jp-01' },
      { name: 'agent-e', enabled: true, selected_node: '' },
      { name: 'agent-f', enabled: true, selected_node: '' },
    ])
    expect(warnings).toEqual([{ node: 'hk-01', agentNames: ['agent-a', 'agent-b'] }])
  })
})

describe('VpnSettingsSection', () => {
  it('renders agents, shows duplicate node warning, and updates agent config', async () => {
    vi.mocked(pluginsApi.getGlobalConfig).mockResolvedValue({
      plugin_id: 'vpn',
      config: {
        mihomo_version: '1.19.0',
        subscriptions: [],
        manual_proxies: '',
        direct_domains: ['npmmirror.com'],
        health_check_url: 'https://www.gstatic.com/generate_204',
        agents: {},
      },
      updated_at: null,
    } as any)

    const agentsResponse = {
      mihomo_version: '1.19.0',
      agents: [
        {
          id: 1,
          name: 'agent-alpha',
          status: 'ONLINE',
          online: true,
          os: 'linux',
          arch: 'x64',
          enabled: true,
          selected_node: 'hk-01',
          inject_for_tasks: false,
          proxy_port: 24001,
          controller_port: 24002,
          healthy: true,
          state: 'running',
          module_version: '1.19.0',
          node: 'hk-01',
          delay_ms: 32,
          error: '',
          delays: { 'hk-01': 32 },
        },
        {
          id: 2,
          name: 'agent-beta',
          status: 'ONLINE',
          online: true,
          os: 'darwin',
          arch: 'arm64',
          enabled: true,
          selected_node: 'hk-01',
          inject_for_tasks: true,
          proxy_port: 24003,
          controller_port: 24004,
          healthy: false,
          state: 'running',
          module_version: '1.19.0',
          node: 'hk-01',
          delay_ms: null,
          error: '探活超时',
          delays: {},
        },
      ],
      duplicate_node_warnings: [],
    }

    vi.mocked(http.get).mockImplementation(async (url: string) => {
      if (url === '/api/vpn/agents/') return { data: agentsResponse } as any
      if (url === '/api/vpn/nodes/') {
        return { data: { nodes: [{ name: 'hk-01', type: 'trojan', source: 'manual', delay_ms: null }] } } as any
      }
      throw new Error(`未预期的请求地址：${url}`)
    })
    vi.mocked(http.patch).mockResolvedValue({
      data: { ...agentsResponse.agents[0], inject_for_tasks: true, synced: true },
    } as any)

    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={queryClient}>
        <I18nextProvider i18n={i18n}>
          <VpnSettingsSection onDirtyChange={vi.fn()} />
        </I18nextProvider>
      </QueryClientProvider>,
    )

    await waitFor(() => {
      expect(screen.getByText('agent-alpha')).toBeTruthy()
      expect(screen.getByText('agent-beta')).toBeTruthy()
    })

    expect(screen.getByText('检测到多个已启用 Agent 共用同一出口节点')).toBeTruthy()
    expect(screen.getAllByText('节点复用')).toHaveLength(2)
    expect(screen.getByText('探活超时')).toBeTruthy()

    const injectToggles = screen.getAllByLabelText('为普通任务注入代理')
    fireEvent.click(injectToggles[0])

    await waitFor(() => {
      expect(http.patch).toHaveBeenCalledWith('/api/vpn/agents/1/', { inject_for_tasks: true })
    })
  })

  it('switches to global subscriptions tab, filters nodes, and resets dirty edits', async () => {
    vi.mocked(pluginsApi.getGlobalConfig).mockResolvedValue({
      plugin_id: 'vpn',
      config: {
        mihomo_version: '1.19.0',
        subscriptions: [],
        manual_proxies: '',
        direct_domains: ['npmmirror.com'],
        health_check_url: 'https://www.gstatic.com/generate_204',
        agents: {},
      },
      updated_at: null,
    } as any)

    vi.mocked(http.get).mockImplementation(async (url: string) => {
      if (url === '/api/vpn/agents/') {
        return { data: { mihomo_version: '1.19.0', agents: [], duplicate_node_warnings: [] } } as any
      }
      if (url === '/api/vpn/nodes/') {
        return {
          data: {
            nodes: [
              { name: 'hk-01', type: 'trojan', source: 'primary', delay_ms: null },
              { name: 'jp-02', type: 'vless', source: 'backup', delay_ms: null },
            ],
          },
        } as any
      }
      throw new Error(`未预期的请求地址：${url}`)
    })

    const onDirtyChange = vi.fn()
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={queryClient}>
        <I18nextProvider i18n={i18n}>
          <VpnSettingsSection onDirtyChange={onDirtyChange} />
        </I18nextProvider>
      </QueryClientProvider>,
    )

    const configTab = await screen.findByRole('tab', { name: /全局订阅配置/ })
    fireEvent.click(configTab)

    expect(screen.getByText('还没有配置订阅')).toBeTruthy()
    expect(screen.getByText('hk-01')).toBeTruthy()
    expect(screen.getByText('jp-02')).toBeTruthy()

    fireEvent.change(screen.getByPlaceholderText('筛选节点名称、协议或来源...'), {
      target: { value: 'jp' },
    })
    expect(screen.queryByText('hk-01')).toBeNull()
    expect(screen.getByText('jp-02')).toBeTruthy()

    const versionInput = screen.getByPlaceholderText('例如：1.19.0') as HTMLInputElement
    fireEvent.change(versionInput, { target: { value: '1.19.1' } })
    await waitFor(() => {
      expect(onDirtyChange).toHaveBeenCalledWith(true)
    })

    fireEvent.click(screen.getByRole('button', { name: '放弃更改' }))
    expect(versionInput.value).toBe('1.19.0')
    await waitFor(() => {
      expect(onDirtyChange).toHaveBeenCalledWith(false)
    })
  })

  it('renders only target agent in VpnAgentDetailPanel and updates via patch', async () => {
    const agentsResponse = {
      mihomo_version: '1.19.0',
      agents: [
        {
          id: 1,
          name: 'agent-alpha',
          status: 'ONLINE',
          online: true,
          os: 'linux',
          arch: 'x64',
          enabled: true,
          selected_node: 'hk-01',
          inject_for_tasks: false,
          proxy_port: 24001,
          controller_port: 24002,
          healthy: true,
          state: 'running',
          module_version: '1.19.0',
          node: 'hk-01',
          delay_ms: 32,
          error: '',
          delays: { 'hk-01': 32 },
        },
        {
          id: 2,
          name: 'agent-beta',
          status: 'ONLINE',
          online: true,
          os: 'darwin',
          arch: 'arm64',
          enabled: false,
          selected_node: '',
          inject_for_tasks: false,
          proxy_port: null,
          controller_port: null,
          healthy: false,
          state: 'stopped',
          module_version: '',
          node: '',
          delay_ms: null,
          error: '',
          delays: {},
        },
      ],
      duplicate_node_warnings: [],
    }

    vi.mocked(http.get).mockImplementation(async (url: string) => {
      if (url === '/api/vpn/agents/') return { data: agentsResponse } as any
      if (url === '/api/vpn/nodes/') {
        return { data: { nodes: [{ name: 'hk-01', type: 'trojan', source: 'manual', delay_ms: null }] } } as any
      }
      throw new Error(`未预期的请求地址：${url}`)
    })
    vi.mocked(http.patch).mockResolvedValue({
      data: { ...agentsResponse.agents[0], enabled: false, synced: true },
    } as any)

    const onDirtyChange = vi.fn()
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <MemoryRouter>
        <QueryClientProvider client={queryClient}>
          <I18nextProvider i18n={i18n}>
            <VpnAgentDetailPanel
              agent={{
                id: 1,
                name: 'agent-alpha',
                status: 'ONLINE',
                platform: 'linux',
                arch: 'x64',
                features: ['vpn'],
                is_enrolled: true,
                is_revoked: false,
              }}
              onDirtyChange={onDirtyChange}
            />
          </I18nextProvider>
        </QueryClientProvider>
      </MemoryRouter>,
    )

    await waitFor(() => {
      expect(screen.getByText('agent-alpha')).toBeTruthy()
    })
    expect(screen.queryByText('agent-beta')).toBeNull()
    expect(screen.getByText('全局 VPN 设置')).toBeTruthy()
    expect(onDirtyChange).toHaveBeenCalledWith(false)

    fireEvent.click(screen.getByLabelText('启用 VPN'))
    await waitFor(() => {
      expect(http.patch).toHaveBeenCalledWith('/api/vpn/agents/1/', { enabled: false })
    })
  })
})
