import { useQuery } from '@tanstack/react-query'
import { useEffect, useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router'
import {
  Alert,
  Button,
  EmptyState,
  Loading,
  errorMessage,
  type PluginAgentDetailSectionProps,
} from '@tasknexus/plugin-sdk'
import { vpnApi, vpnKeys } from '@/service/vpn'
import { findDuplicateSelectedNodes } from './config'
import { VpnAgentCard, useVpnAgentMutations } from './vpn-section'

export function VpnAgentDetailPanel({ agent, onDirtyChange }: PluginAgentDetailSectionProps) {
  const { t } = useTranslation('vpnSettings')
  const navigate = useNavigate()

  useEffect(() => {
    onDirtyChange(false)
  }, [onDirtyChange])

  const agentsQuery = useQuery({
    queryKey: vpnKeys.agents(),
    queryFn: vpnApi.agents,
    refetchInterval: 15_000,
  })
  const nodesQuery = useQuery({
    queryKey: vpnKeys.nodes(),
    queryFn: vpnApi.nodes,
  })

  const {
    updatingAgentIds,
    testingAgentIds,
    syncingAgentIds,
    updateAgent,
    testDelays,
    syncAgent,
  } = useVpnAgentMutations()

  const agents = agentsQuery.data?.agents ?? []
  const nodes = nodesQuery.data?.nodes ?? []
  const targetAgent = useMemo(
    () => agents.find((item) => item.id === agent.id) ?? null,
    [agent.id, agents],
  )
  const duplicateWarning = useMemo(() => {
    if (!targetAgent?.enabled || !targetAgent.selected_node) return null
    return (
      findDuplicateSelectedNodes(agents).find((warning) => warning.node === targetAgent.selected_node) ??
      null
    )
  }, [agents, targetAgent])

  const savedVersion = (agentsQuery.data?.mihomo_version ?? '').trim()

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-end gap-2">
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
          variant="secondary"
          onClick={() => navigate('/client-agents?tab=settings&section=plugin:vpn:vpn')}
        >
          {t('detail.manageGlobal')}
        </Button>
      </div>

      {targetAgent?.enabled && !savedVersion && (
        <Alert tone="warning" title={t('agents.missingVersionTitle')}>
          <span className="system-xs-regular">{t('agents.missingVersionDescription')}</span>
        </Alert>
      )}

      {duplicateWarning && (
        <Alert tone="warning" title={t('agents.duplicateNodeTitle')}>
          <span className="system-xs-regular">
            {t('agents.duplicateNodeItem', {
              node: duplicateWarning.node,
              agents: duplicateWarning.agentNames.join('、'),
            })}
          </span>
        </Alert>
      )}

      {agentsQuery.isPending ? (
        <Loading className="py-6" />
      ) : agentsQuery.isError ? (
        <Alert tone="error" title={t('agents.loadFailed')}>
          {errorMessage(agentsQuery.error)}
        </Alert>
      ) : !targetAgent ? (
        <EmptyState
          icon="icon-[ri--server-line]"
          title={t('detail.empty')}
          description={t('detail.emptyHint')}
        />
      ) : (
        <VpnAgentCard
          agent={targetAgent}
          nodes={nodes}
          isDuplicate={Boolean(duplicateWarning)}
          isUpdating={updatingAgentIds.includes(targetAgent.id)}
          isTesting={testingAgentIds.includes(targetAgent.id)}
          isSyncing={syncingAgentIds.includes(targetAgent.id)}
          onUpdate={updateAgent}
          onTestDelays={testDelays}
          onSync={syncAgent}
        />
      )}
    </div>
  )
}
