import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect, useState } from 'react'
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
  SecretField,
  Switch,
  Textarea,
  errorMessage,
  formatDateTime,
  pluginKeys,
  pluginsApi,
  toast,
  type PluginGeneralSettingsSectionProps,
} from '@tasknexus/plugin-sdk'
import { vpnApi, vpnKeys } from '@/service/vpn'
import {
  DEFAULT_HEALTH_CHECK_URL,
  SECRET_MASK,
  formatBytes,
  normalizeVpnConfig,
  serializeVpnConfig,
  validateVpnConfig,
  type VpnGlobalConfigDraft,
} from './config'

const PLUGIN_ID = 'vpn'

export function VpnSettingsSection({ onDirtyChange }: PluginGeneralSettingsSectionProps) {
  const { t } = useTranslation('vpnSettings')
  const queryClient = useQueryClient()

  const configQuery = useQuery({
    queryKey: pluginKeys.globalConfig(PLUGIN_ID),
    queryFn: () => pluginsApi.getGlobalConfig(PLUGIN_ID),
  })
  const statusQuery = useQuery({
    queryKey: vpnKeys.status(),
    queryFn: vpnApi.status,
    refetchInterval: 15_000,
  })
  const nodesQuery = useQuery({
    queryKey: vpnKeys.nodes(),
    queryFn: vpnApi.nodes,
  })

  const [showConnections, setShowConnections] = useState(false)
  const connectionsQuery = useQuery({
    queryKey: vpnKeys.connections(),
    queryFn: vpnApi.connections,
    enabled: showConnections,
  })

  const [form, setForm] = useState<VpnGlobalConfigDraft>(() => normalizeVpnConfig({}))
  const [baseline, setBaseline] = useState<VpnGlobalConfigDraft>(() => normalizeVpnConfig({}))
  const [initialized, setInitialized] = useState(false)
  const [directDomainsText, setDirectDomainsText] = useState('')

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
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: vpnKeys.all })
      toast.success(t('status.refreshSuccess'))
    },
    onError: (error) => toast.error(errorMessage(error, t('status.refreshFailed'))),
  })

  const testNodesMutation = useMutation({
    mutationFn: vpnApi.testNodes,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: vpnKeys.nodes() })
      toast.success(t('nodes.testSuccess'))
    },
    onError: (error) => toast.error(errorMessage(error, t('nodes.testFailed'))),
  })

  const selectNodeMutation = useMutation({
    mutationFn: (name: string) => vpnApi.selectNode(name),
    onSuccess: (nextStatus) => {
      queryClient.setQueryData(vpnKeys.status(), (previous: unknown) =>
        previous && typeof previous === 'object' ? { ...previous, ...nextStatus } : nextStatus,
      )
      setForm((current) => ({ ...current, selected_node: nextStatus.node }))
      setBaseline((current) => ({ ...current, selected_node: nextStatus.node }))
      void queryClient.invalidateQueries({ queryKey: vpnKeys.nodes() })
      toast.success(t('nodes.selectSuccess'))
    },
    onError: (error) => toast.error(errorMessage(error, t('nodes.selectFailed'))),
  })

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

  const statusData = statusQuery.data
  const nodes = nodesQuery.data?.nodes ?? []
  const statusTone = !statusData?.enabled ? 'gray' : statusData.ready ? 'green' : 'red'
  const statusText = !statusData?.enabled
    ? t('status.disabled')
    : statusData.ready
      ? t('status.ready')
      : t('status.unavailable')

  return (
    <div className="flex flex-col gap-6">
      <Panel className="flex flex-col gap-4 p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <span className="text-text-primary system-md-semibold">{t('status.title')}</span>
            <Badge tone={statusTone}>{statusText}</Badge>
          </div>
          <div className="flex items-center gap-3">
            <Switch
              checked={form.enabled}
              label={t('status.enabled')}
              onChange={(enabled) => setForm((current) => ({ ...current, enabled }))}
            />
            <Button
              size="small"
              loading={refreshMutation.isPending}
              disabled={!form.enabled || dirty}
              onClick={() => refreshMutation.mutate()}
            >
              <span className="icon-[ri--refresh-line] size-3.5" />
              {t('status.refreshSub')}
            </Button>
          </div>
        </div>
        <span className="text-text-tertiary system-xs-regular">{t('status.enabledHint')}</span>

        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <div className="flex flex-col gap-1 rounded-lg bg-background-section p-3">
            <span className="text-text-tertiary system-xs-regular">{t('status.currentNode')}</span>
            <span className="truncate text-text-primary system-sm-medium">
              {statusData?.node || '-'}
            </span>
          </div>
          <div className="flex flex-col gap-1 rounded-lg bg-background-section p-3">
            <span className="text-text-tertiary system-xs-regular">{t('status.delay')}</span>
            <span className="tabular-nums text-text-primary system-sm-medium">
              {typeof statusData?.delay_ms === 'number' ? `${statusData.delay_ms} ms` : '-'}
            </span>
          </div>
          <div className="flex flex-col gap-1 rounded-lg bg-background-section p-3">
            <span className="text-text-tertiary system-xs-regular">{t('status.traffic')}</span>
            <span className="tabular-nums text-text-primary system-sm-medium">
              {statusData
                ? `${formatBytes(statusData.upload_total)} / ${formatBytes(statusData.download_total)}`
                : '-'}
            </span>
          </div>
          <div className="flex flex-col gap-1 rounded-lg bg-background-section p-3">
            <span className="text-text-tertiary system-xs-regular">{t('status.checkedAt')}</span>
            <span className="tabular-nums text-text-primary system-sm-medium">
              {statusData?.checked_at ? formatDateTime(statusData.checked_at) : '-'}
            </span>
          </div>
        </div>

        {statusData?.error && statusData.enabled && !statusData.ready && (
          <Alert tone="error" title={t('status.unavailable')}>
            <span className="system-xs-regular">{statusData.error}</span>
          </Alert>
        )}
      </Panel>

      <Panel className="flex flex-col gap-4 p-5">
        <div className="flex items-center justify-between gap-3">
          <div className="flex flex-col gap-0.5">
            <span className="text-text-primary system-md-semibold">{t('nodes.title')}</span>
            <span className="text-text-tertiary system-xs-regular">{t('nodes.description')}</span>
          </div>
          <Button
            size="small"
            loading={testNodesMutation.isPending}
            disabled={!statusData?.enabled || nodes.length === 0}
            onClick={() => testNodesMutation.mutate()}
          >
            <span className="icon-[ri--speed-up-line] size-3.5" />
            {t('nodes.testAll')}
          </Button>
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
                  <th className="px-3 py-2">{t('nodes.delay')}</th>
                  <th className="px-3 py-2 text-right">{t('nodes.action')}</th>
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
                    <td className="px-3 py-2 tabular-nums text-text-secondary system-xs-regular">
                      {typeof node.delay_ms === 'number'
                        ? `${node.delay_ms} ms`
                        : node.delay_ms === null
                          ? '-'
                          : t('nodes.timeout')}
                    </td>
                    <td className="px-3 py-2 text-right">
                      {node.selected ? (
                        <Badge tone="blue">{t('nodes.current')}</Badge>
                      ) : (
                        <Button
                          size="small"
                          loading={
                            selectNodeMutation.isPending && selectNodeMutation.variables === node.name
                          }
                          onClick={() => selectNodeMutation.mutate(node.name)}
                        >
                          {t('nodes.useNode')}
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>

      <Panel className="p-5">
        <FieldGroup
          title={t('config.subscriptionsTitle')}
          description={t('config.subscriptionsDescription')}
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
          <span className="text-text-primary system-md-semibold">{t('connections.title')}</span>
          <div className="flex items-center gap-2">
            {showConnections && (
              <Button
                size="small"
                loading={connectionsQuery.isFetching}
                onClick={() => void connectionsQuery.refetch()}
              >
                {t('connections.refresh')}
              </Button>
            )}
            <Button size="small" onClick={() => setShowConnections((current) => !current)}>
              {showConnections ? t('connections.hide') : t('connections.show')}
            </Button>
          </div>
        </div>
        {showConnections && (
          connectionsQuery.isPending ? (
            <Loading className="py-6" />
          ) : (connectionsQuery.data?.connections ?? []).length === 0 ? (
            <span className="text-text-tertiary system-xs-regular">{t('connections.empty')}</span>
          ) : (
            <div className="overflow-x-auto rounded-lg border-[0.5px] border-divider-regular">
              <table className="w-full border-collapse text-left">
                <thead>
                  <tr className="border-b-[0.5px] border-divider-regular bg-background-section text-text-tertiary system-xs-medium">
                    <th className="px-3 py-2">{t('connections.host')}</th>
                    <th className="px-3 py-2">{t('connections.rule')}</th>
                    <th className="px-3 py-2 text-right">{t('connections.traffic')}</th>
                  </tr>
                </thead>
                <tbody>
                  {(connectionsQuery.data?.connections ?? []).map((connection) => (
                    <tr
                      key={connection.id}
                      className="border-b-[0.5px] border-divider-subtle last:border-b-0"
                    >
                      <td className="px-3 py-2 text-text-primary system-xs-regular">
                        {connection.host || '-'}
                      </td>
                      <td className="px-3 py-2 text-text-secondary system-xs-regular">
                        {connection.rule || '-'}
                      </td>
                      <td className="px-3 py-2 text-right tabular-nums text-text-secondary system-xs-regular">
                        {`${formatBytes(connection.upload)} / ${formatBytes(connection.download)}`}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )
        )}
      </Panel>

      <SaveBar dirty={dirty} loading={saveMutation.isPending} label={t('save')} onSave={save} />
    </div>
  )
}
