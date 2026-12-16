import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Alert,
  Badge,
  Button,
  EmptyState,
  Field,
  FieldGroup,
  IconButton,
  Input,
  Loading,
  Panel,
  SaveBar,
  SearchableSelect,
  SecretField,
  Switch,
  Textarea,
  errorMessage,
  pluginKeys,
  pluginsApi,
  toast,
  type BadgeTone,
  type PluginGeneralSettingsSectionProps,
  type SelectOption,
} from '@tasknexus/plugin-sdk'
import {
  vpnApi,
  vpnKeys,
  type VpnAgentStatus,
  type VpnAgentUpdatePayload,
  type VpnAgentsResponse,
  type VpnNodeItem,
} from '@/service/vpn'
import {
  DEFAULT_HEALTH_CHECK_URL,
  SECRET_MASK,
  findDuplicateSelectedNodes,
  normalizeVpnConfig,
  serializeVpnConfig,
  validateVpnConfig,
  type VpnGlobalConfigDraft,
} from './config'

const PLUGIN_ID = 'vpn'

function addPendingId(current: number[], targetId: number): number[] {
  return current.includes(targetId) ? current : [...current, targetId]
}

function removePendingId(current: number[], targetId: number): number[] {
  return current.filter((item) => item !== targetId)
}

function resolveHealthBadge(agent: VpnAgentStatus): { tone: BadgeTone; key: string } {
  if (!agent.enabled) return { tone: 'gray', key: 'agents.disabled' }
  if (agent.healthy) return { tone: 'green', key: 'agents.healthy' }
  if (!agent.online || agent.state === 'installing' || agent.state === 'starting') {
    return { tone: 'orange', key: 'agents.pending' }
  }
  return { tone: 'red', key: 'agents.unhealthy' }
}

function buildNodeOptions(
  nodes: VpnNodeItem[],
  agent: VpnAgentStatus,
  timeoutLabel: string,
  missingLabel: string,
): SelectOption<string>[] {
  const options: SelectOption<string>[] = nodes.map((node) => {
    const parts: string[] = []
    if (node.type) parts.push(node.type)
    if (node.source) parts.push(node.source)
    if (Object.prototype.hasOwnProperty.call(agent.delays, node.name)) {
      const measured = agent.delays[node.name]
      parts.push(typeof measured === 'number' ? `${measured} ms` : timeoutLabel)
    }
    return {
      value: node.name,
      label: node.name,
      description: parts.length > 0 ? parts.join(' · ') : undefined,
    }
  })
  const selectedNode = agent.selected_node.trim()
  if (selectedNode && !nodes.some((node) => node.name === selectedNode)) {
    options.unshift({
      value: selectedNode,
      label: selectedNode,
      description: missingLabel,
    })
  }
  return options
}

export function VpnSettingsSection({ onDirtyChange }: PluginGeneralSettingsSectionProps) {
  const { t } = useTranslation('vpnSettings')
  const queryClient = useQueryClient()

  const configQuery = useQuery({
    queryKey: pluginKeys.globalConfig(PLUGIN_ID),
    queryFn: () => pluginsApi.getGlobalConfig(PLUGIN_ID),
  })
  const agentsQuery = useQuery({
    queryKey: vpnKeys.agents(),
    queryFn: vpnApi.agents,
    refetchInterval: 15_000,
  })
  const nodesQuery = useQuery({
    queryKey: vpnKeys.nodes(),
    queryFn: vpnApi.nodes,
  })

  const [form, setForm] = useState<VpnGlobalConfigDraft>(() => normalizeVpnConfig({}))
  const [baseline, setBaseline] = useState<VpnGlobalConfigDraft>(() => normalizeVpnConfig({}))
  const [initialized, setInitialized] = useState(false)
  const [directDomainsText, setDirectDomainsText] = useState('')
  const [updatingAgentIds, setUpdatingAgentIds] = useState<number[]>([])
  const [testingAgentIds, setTestingAgentIds] = useState<number[]>([])
  const [syncingAgentIds, setSyncingAgentIds] = useState<number[]>([])

  const loadForm = (raw: unknown) => {
    const next = normalizeVpnConfig(raw)
    setForm(next)
    setBaseline(next)
    setDirectDomainsText(next.direct_domains.join('\n'))
  }

  useEffect(() => {
    if (!configQuery.data || initialized) return
    loadForm(configQuery.data.config)
    setInitialized(true)
  }, [configQuery.data, initialized])

  const dirty = initialized && JSON.stringify(form) !== JSON.stringify(baseline)

  useEffect(() => {
    onDirtyChange(dirty)
    return () => onDirtyChange(false)
  }, [dirty, onDirtyChange])

  const saveMutation = useMutation({
    mutationFn: () => pluginsApi.updateGlobalConfig(PLUGIN_ID, serializeVpnConfig(form)),
    onSuccess: (response) => {
      queryClient.setQueryData(pluginKeys.globalConfig(PLUGIN_ID), response)
      loadForm(response.config)
      void queryClient.invalidateQueries({ queryKey: vpnKeys.all })
      toast.success(t('saved'))
    },
    onError: (error) => toast.error(errorMessage(error, t('saveFailed'))),
  })

  const refreshMutation = useMutation({
    mutationFn: vpnApi.refreshSubscriptions,
    onSuccess: (response) => {
      void queryClient.invalidateQueries({ queryKey: vpnKeys.all })
      toast.success(
        t('agents.refreshSuccess', {
          count: response.node_count,
          synced: response.synced_agent_ids.length,
        }),
      )
    },
    onError: (error) => toast.error(errorMessage(error, t('agents.refreshFailed'))),
  })

  const updateAgentMutation = useMutation({
    mutationFn: ({ agentId, payload }: { agentId: number; payload: VpnAgentUpdatePayload }) =>
      vpnApi.updateAgent(agentId, payload),
    onMutate: ({ agentId }) => {
      setUpdatingAgentIds((current) => addPendingId(current, agentId))
    },
    onSuccess: (updated) => {
      const { synced, ...agentStatus } = updated
      queryClient.setQueryData<VpnAgentsResponse>(vpnKeys.agents(), (previous) => {
        if (!previous) return previous
        return {
          ...previous,
          agents: previous.agents.map((item) => (item.id === agentStatus.id ? agentStatus : item)),
        }
      })
      toast.success(synced ? t('agents.updateSuccess') : t('agents.updateSuccessOffline'))
    },
    onError: (error) => toast.error(errorMessage(error, t('agents.updateFailed'))),
    onSettled: (_data, _error, variables) => {
      setUpdatingAgentIds((current) => removePendingId(current, variables.agentId))
    },
  })

  const testDelaysMutation = useMutation({
    mutationFn: (agentId: number) => vpnApi.testAgentDelays(agentId),
    onMutate: (agentId) => {
      setTestingAgentIds((current) => addPendingId(current, agentId))
    },
    onSuccess: (response) => {
      queryClient.setQueryData<VpnAgentsResponse>(vpnKeys.agents(), (previous) => {
        if (!previous) return previous
        return {
          ...previous,
          agents: previous.agents.map((item) =>
            item.id === response.agent_id ? { ...item, delays: response.delays } : item,
          ),
        }
      })
      const values = Object.values(response.delays)
      const reachable = values.filter((value) => typeof value === 'number').length
      toast.success(t('agents.testSuccess', { reachable, total: values.length }))
    },
    onError: (error) => toast.error(errorMessage(error, t('agents.testFailed'))),
    onSettled: (_data, _error, agentId) => {
      setTestingAgentIds((current) => removePendingId(current, agentId))
    },
  })

  const syncAgentMutation = useMutation({
    mutationFn: (agentId: number) => vpnApi.syncAgent(agentId),
    onMutate: (agentId) => {
      setSyncingAgentIds((current) => addPendingId(current, agentId))
    },
    onSuccess: (response) => {
      if (response.synced) {
        toast.success(t('agents.syncSuccess'))
      } else {
        toast.warning(t('agents.syncSkipped'))
      }
      void queryClient.invalidateQueries({ queryKey: vpnKeys.agents() })
    },
    onError: (error) => toast.error(errorMessage(error, t('agents.syncFailed'))),
    onSettled: (_data, _error, agentId) => {
      setSyncingAgentIds((current) => removePendingId(current, agentId))
    },
  })

  const agents = agentsQuery.data?.agents ?? []
  const nodes = nodesQuery.data?.nodes ?? []
  const duplicateWarnings = useMemo(() => findDuplicateSelectedNodes(agents), [agents])
  const duplicateNodeSet = useMemo(
    () => new Set(duplicateWarnings.map((warning) => warning.node)),
    [duplicateWarnings],
  )

  const save = () => {
    const problem = validateVpnConfig(form)
    if (problem) {
      toast.error(t('validation.title'), t(`validation.${problem}`))
      return
    }
    saveMutation.mutate()
  }

  if (configQuery.isPending) return <Loading className="py-12" />
  if (configQuery.isError) {
    return (
      <Alert tone="error" title={t('loadFailed')}>
        {errorMessage(configQuery.error)}
      </Alert>
    )
  }

  const onlineCount = agents.filter((agent) => agent.online).length
  const healthyCount = agents.filter((agent) => agent.healthy).length
  const hasEnabledAgent = agents.some((agent) => agent.enabled)
  const savedVersion = (agentsQuery.data?.mihomo_version ?? baseline.mihomo_version).trim()

  return (
    <div className="flex flex-col gap-6">
      <Panel className="flex flex-col gap-4 p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex flex-col gap-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="text-text-primary system-md-semibold">{t('agents.title')}</span>
              {agents.length > 0 && (
                <Badge tone="gray" className="tabular-nums">
                  {t('agents.summary', {
                    online: onlineCount,
                    total: agents.length,
                    healthy: healthyCount,
                  })}
                </Badge>
              )}
            </div>
            <span className="text-text-tertiary system-xs-regular">{t('agents.description')}</span>
          </div>
          <div className="flex items-center gap-2">
            <Button
              size="small"
              loading={agentsQuery.isFetching && !agentsQuery.isPending}
              onClick={() => void agentsQuery.refetch()}
            >
              <span className="icon-[ri--restart-line] size-3.5" />
              {t('agents.refreshStatus')}
            </Button>
            <Button
              size="small"
              variant="secondary-accent"
              loading={refreshMutation.isPending}
              disabled={dirty}
              onClick={() => refreshMutation.mutate()}
            >
              <span className="icon-[ri--refresh-line] size-3.5" />
              {t('agents.refreshSub')}
            </Button>
          </div>
        </div>

        {hasEnabledAgent && !savedVersion && (
          <Alert tone="warning" title={t('agents.missingVersionTitle')}>
            <span className="system-xs-regular">{t('agents.missingVersionDescription')}</span>
          </Alert>
        )}

        {duplicateWarnings.length > 0 && (
          <Alert tone="warning" title={t('agents.duplicateNodeTitle')}>
            <div className="flex flex-col gap-1">
              {duplicateWarnings.map((warning) => (
                <span key={warning.node} className="system-xs-regular">
                  {t('agents.duplicateNodeItem', {
                    node: warning.node,
                    agents: warning.agentNames.join('、'),
                  })}
                </span>
              ))}
            </div>
          </Alert>
        )}

        {agentsQuery.isPending ? (
          <Loading className="py-8" />
        ) : agentsQuery.isError ? (
          <Alert tone="error" title={t('agents.loadFailed')}>
            {errorMessage(agentsQuery.error)}
          </Alert>
        ) : agents.length === 0 ? (
          <EmptyState
            icon="icon-[ri--server-line]"
            title={t('agents.empty')}
            description={t('agents.emptyHint')}
          />
        ) : (
          <div className="flex flex-col gap-3">
            {agents.map((agent) => {
              const healthBadge = resolveHealthBadge(agent)
              const isUpdating = updatingAgentIds.includes(agent.id)
              const isTesting = testingAgentIds.includes(agent.id)
              const isSyncing = syncingAgentIds.includes(agent.id)
              const isDuplicate = agent.enabled && Boolean(agent.selected_node) && duplicateNodeSet.has(agent.selected_node)
              const nodeOptions = buildNodeOptions(nodes, agent, t('nodes.timeout'), t('agents.nodeMissing'))
              const platformText = [agent.os, agent.arch].filter(Boolean).join('/')

              return (
                <div
                  key={agent.id}
                  className="flex flex-col gap-3 rounded-lg border-[0.5px] border-divider-regular bg-background-section p-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-text-primary system-sm-semibold">{agent.name}</span>
                      <span className="tabular-nums text-text-tertiary system-xs-regular">
                        {`#${agent.id}${platformText ? ` · ${platformText}` : ''}`}
                      </span>
                      <Badge tone={agent.online ? 'green' : 'gray'} size="small">
                        {agent.online ? t('agents.online') : t('agents.offline')}
                      </Badge>
                      <Badge tone={healthBadge.tone} size="small">
                        {t(healthBadge.key)}
                      </Badge>
                      {isDuplicate && (
                        <Badge tone="orange" size="small">
                          {t('agents.duplicateBadge')}
                        </Badge>
                      )}
                    </div>
                    <Switch
                      checked={agent.enabled}
                      disabled={isUpdating}
                      label={t('agents.enabled')}
                      onChange={(enabled) =>
                        updateAgentMutation.mutate({ agentId: agent.id, payload: { enabled } })
                      }
                    />
                  </div>

                  <div className="grid grid-cols-1 gap-3 lg:grid-cols-[minmax(220px,1.5fr)_2fr_auto]">
                    <Field label={t('agents.selectedNode')}>
                      <SearchableSelect
                        size="small"
                        clearable
                        disabled={isUpdating}
                        options={nodeOptions}
                        value={agent.selected_node || null}
                        placeholder={t('agents.selectedNodePlaceholder')}
                        searchPlaceholder={t('agents.searchNodePlaceholder')}
                        emptyText={t('nodes.empty')}
                        onChange={(value) =>
                          updateAgentMutation.mutate({
                            agentId: agent.id,
                            payload: { selected_node: value ?? '' },
                          })
                        }
                      />
                    </Field>

                    <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                      <div className="flex flex-col gap-0.5 rounded-md bg-background-default px-2.5 py-2">
                        <span className="text-text-tertiary system-2xs-regular">{t('agents.currentNode')}</span>
                        <span className="truncate text-text-primary system-xs-medium" title={agent.node || '-'}>
                          {agent.node || '-'}
                        </span>
                      </div>
                      <div className="flex flex-col gap-0.5 rounded-md bg-background-default px-2.5 py-2">
                        <span className="text-text-tertiary system-2xs-regular">{t('agents.delay')}</span>
                        <span className="tabular-nums text-text-primary system-xs-medium">
                          {typeof agent.delay_ms === 'number' ? `${agent.delay_ms} ms` : '-'}
                        </span>
                      </div>
                      <div className="flex flex-col gap-0.5 rounded-md bg-background-default px-2.5 py-2">
                        <span className="text-text-tertiary system-2xs-regular">{t('agents.proxyPort')}</span>
                        <span className="tabular-nums text-text-primary system-xs-medium">
                          {agent.proxy_port !== null ? `127.0.0.1:${agent.proxy_port}` : '-'}
                        </span>
                      </div>
                      <div className="flex flex-col gap-0.5 rounded-md bg-background-default px-2.5 py-2">
                        <span className="text-text-tertiary system-2xs-regular">{t('agents.moduleState')}</span>
                        <span className="truncate tabular-nums text-text-primary system-xs-medium">
                          {agent.module_version ? `${agent.state} · ${agent.module_version}` : agent.state}
                        </span>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-end justify-between gap-2 lg:flex-col lg:items-end lg:justify-end">
                      <Switch
                        size="sm"
                        checked={agent.inject_for_tasks}
                        disabled={isUpdating}
                        label={t('agents.injectForTasks')}
                        onChange={(injectForTasks) =>
                          updateAgentMutation.mutate({
                            agentId: agent.id,
                            payload: { inject_for_tasks: injectForTasks },
                          })
                        }
                      />
                      <div className="flex items-center gap-2">
                        <Button
                          size="small"
                          loading={isTesting}
                          disabled={
                            !agent.enabled ||
                            !agent.online ||
                            agent.state !== 'running' ||
                            nodes.length === 0 ||
                            isTesting
                          }
                          onClick={() => testDelaysMutation.mutate(agent.id)}
                        >
                          <span className="icon-[ri--speed-up-line] size-3.5" />
                          {t('agents.testDelays')}
                        </Button>
                        <Button
                          size="small"
                          loading={isSyncing}
                          disabled={!agent.online || isSyncing}
                          onClick={() => syncAgentMutation.mutate(agent.id)}
                        >
                          <span className="icon-[ri--loop-left-line] size-3.5" />
                          {t('agents.sync')}
                        </Button>
                      </div>
                    </div>
                  </div>

                  {agent.enabled && !agent.healthy && agent.error && (
                    <Alert
                      tone={agent.online ? 'error' : 'warning'}
                      title={agent.online ? t('agents.errorTitle') : t('agents.offlineTitle')}
                    >
                      <span className="system-xs-regular">{agent.error}</span>
                    </Alert>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </Panel>

      <Panel className="p-5">
        <FieldGroup
          title={t('config.globalTitle')}
          description={t('config.globalDescription')}
          action={
            <Button
              size="small"
              variant="secondary-accent"
              onClick={() =>
                setForm((current) => ({
                  ...current,
                  subscriptions: [
                    ...current.subscriptions,
                    { name: '', url: '', savedMasked: false, refresh_hours: 12 },
                  ],
                }))
              }
            >
              <span className="icon-[ri--add-line] size-3.5" />
              {t('config.addSubscription')}
            </Button>
          }
        >
          <Field label={t('config.mihomoVersion')} hint={t('config.mihomoVersionHint')}>
            <Input
              className="tabular-nums"
              value={form.mihomo_version}
              placeholder={t('config.mihomoVersionPlaceholder')}
              onChange={(event) =>
                setForm((current) => ({ ...current, mihomo_version: event.target.value }))
              }
            />
          </Field>

          <Field
            label={t('config.subscriptionsTitle')}
            hint={t('config.subscriptionsDescription')}
          >
            <div className="flex flex-col gap-3">
              {form.subscriptions.map((subscription, index) => (
                <div
                  key={index}
                  className="grid grid-cols-1 items-end gap-3 rounded-lg bg-background-section p-3 md:grid-cols-[1fr_2fr_140px_auto]"
                >
                  <Field label={t('config.subscriptionName')} required>
                    <Input
                      value={subscription.name}
                      placeholder={t('config.subscriptionNamePlaceholder')}
                      onChange={(event) =>
                        setForm((current) => ({
                          ...current,
                          subscriptions: current.subscriptions.map((item, position) =>
                            position === index ? { ...item, name: event.target.value } : item,
                          ),
                        }))
                      }
                    />
                  </Field>
                  <SecretField
                    label={t('config.subscriptionUrl')}
                    value={subscription.url}
                    masked={subscription.savedMasked ? SECRET_MASK : undefined}
                    onChange={(url) =>
                      setForm((current) => ({
                        ...current,
                        subscriptions: current.subscriptions.map((item, position) =>
                          position === index ? { ...item, url } : item,
                        ),
                      }))
                    }
                  />
                  <Field label={t('config.refreshHours')}>
                    <Input
                      className="tabular-nums"
                      type="number"
                      min={1}
                      max={168}
                      value={String(subscription.refresh_hours)}
                      onChange={(event) => {
                        const parsed = Number.parseInt(event.target.value, 10)
                        setForm((current) => ({
                          ...current,
                          subscriptions: current.subscriptions.map((item, position) =>
                            position === index
                              ? { ...item, refresh_hours: Number.isFinite(parsed) ? parsed : 12 }
                              : item,
                          ),
                        }))
                      }}
                    />
                  </Field>
                  <IconButton
                    variant="destructive"
                    icon="icon-[ri--delete-bin-line]"
                    label={t('config.remove')}
                    onClick={() =>
                      setForm((current) => ({
                        ...current,
                        subscriptions: current.subscriptions.filter((_, position) => position !== index),
                      }))
                    }
                  />
                </div>
              ))}
            </div>
          </Field>

          <Field
            label={t('config.manualTitle')}
            hint={
              form.hasSavedManualProxies && !form.clearManualProxies
                ? t('config.manualSavedHint')
                : t('config.manualHint')
            }
            action={
              form.hasSavedManualProxies && !form.clearManualProxies ? (
                <Button
                  size="small"
                  variant="ghost"
                  onClick={() =>
                    setForm((current) => ({
                      ...current,
                      manual_proxies: '',
                      clearManualProxies: true,
                    }))
                  }
                >
                  {t('config.clearManual')}
                </Button>
              ) : undefined
            }
          >
            <Textarea
              mono
              rows={8}
              value={form.manual_proxies}
              placeholder="- name: hk-01&#10;  type: trojan&#10;  server: example.com&#10;  port: 443&#10;  password: ***"
              onChange={(event) =>
                setForm((current) => ({
                  ...current,
                  manual_proxies: event.target.value,
                  clearManualProxies: false,
                }))
              }
            />
          </Field>

          <Field label={t('config.directDomainsTitle')} hint={t('config.directDomainsHint')}>
            <Textarea
              rows={4}
              value={directDomainsText}
              placeholder={'npmmirror.com\npypi.tuna.tsinghua.edu.cn'}
              onChange={(event) => {
                const rawText = event.target.value
                setDirectDomainsText(rawText)
                setForm((current) => ({
                  ...current,
                  direct_domains: rawText
                    .split('\n')
                    .map((line) => line.trim())
                    .filter(Boolean),
                }))
              }}
            />
          </Field>

          <Field label={t('config.healthCheckUrl')} hint={t('config.healthCheckUrlHint')}>
            <Input
              value={form.health_check_url}
              placeholder={DEFAULT_HEALTH_CHECK_URL}
              onChange={(event) =>
                setForm((current) => ({ ...current, health_check_url: event.target.value }))
              }
            />
          </Field>
        </FieldGroup>
      </Panel>

      <Panel className="flex flex-col gap-3 p-5">
        <div className="flex items-center justify-between gap-3">
          <div className="flex flex-col gap-0.5">
            <span className="text-text-primary system-md-semibold">{t('nodes.title')}</span>
            <span className="text-text-tertiary system-xs-regular">{t('nodes.description')}</span>
          </div>
          <Badge tone="gray" className="tabular-nums">
            {t('nodes.count', { count: nodes.length })}
          </Badge>
        </div>

        {nodes.length === 0 ? (
          <EmptyState
            icon="icon-[ri--global-line]"
            title={t('nodes.empty')}
            description={t('nodes.emptyHint')}
          />
        ) : (
          <div className="overflow-x-auto rounded-lg border-[0.5px] border-divider-regular">
            <table className="w-full border-collapse text-left">
              <thead>
                <tr className="border-b-[0.5px] border-divider-regular bg-background-section text-text-tertiary system-xs-medium">
                  <th className="px-3 py-2">{t('nodes.name')}</th>
                  <th className="px-3 py-2">{t('nodes.type')}</th>
                  <th className="px-3 py-2">{t('nodes.source')}</th>
                </tr>
              </thead>
              <tbody>
                {nodes.map((node) => (
                  <tr
                    key={node.name}
                    className="border-b-[0.5px] border-divider-subtle last:border-b-0"
                  >
                    <td className="px-3 py-2 text-text-primary system-sm-regular">{node.name}</td>
                    <td className="px-3 py-2 text-text-secondary system-xs-regular">{node.type || '-'}</td>
                    <td className="px-3 py-2 text-text-tertiary system-xs-regular">{node.source || '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <SaveBar dirty={dirty} loading={saveMutation.isPending} label={t('save')} onSave={save} />
    </div>
  )
}
