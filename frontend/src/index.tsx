import { definePlugin } from '@tasknexus/plugin-sdk'
import { VpnAgentDetailPanel } from '@/features/settings/vpn-agent-detail-panel'
import { VpnSettingsSection } from '@/features/settings/vpn-section'
import { vpnSettingsLocale } from '@/locales'
import './style.css'

const vpnPlugin = definePlugin({
  id: 'vpn',
  version: __TASKNEXUS_PLUGIN_VERSION__,
  settings: {
    clientAgents: [
      {
        key: 'vpn',
        labelKey: 'nav.general',
        titleKey: 'title',
        descriptionKey: 'description',
        namespace: 'vpnSettings',
        icon: 'icon-[ri--shield-keyhole-line]',
        wide: true,
        order: 20,
        component: VpnSettingsSection,
      },
    ],
    clientAgentDetail: [
      {
        key: 'vpn',
        labelKey: 'nav.general',
        titleKey: 'detail.title',
        descriptionKey: 'detail.description',
        namespace: 'vpnSettings',
        icon: 'icon-[ri--shield-keyhole-line]',
        feature: 'vpn',
        order: 20,
        component: VpnAgentDetailPanel,
      },
    ],
  },
  locales: {
    zh: { vpnSettings: vpnSettingsLocale.zh },
    en: { vpnSettings: vpnSettingsLocale.en },
  },
})

export default vpnPlugin
