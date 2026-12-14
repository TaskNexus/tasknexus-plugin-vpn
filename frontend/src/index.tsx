import { definePlugin } from '@tasknexus/plugin-sdk'
import { VpnSettingsSection } from '@/features/settings/vpn-section'
import { vpnSettingsLocale } from '@/locales'
import './style.css'

const vpnPlugin = definePlugin({
  id: 'vpn',
  version: __TASKNEXUS_PLUGIN_VERSION__,
  settings: {
    general: [
      {
        key: 'vpn',
        labelKey: 'nav.general',
        titleKey: 'title',
        descriptionKey: 'description',
        namespace: 'vpnSettings',
        icon: 'icon-[ri--shield-keyhole-line]',
        wide: true,
        component: VpnSettingsSection,
      },
    ],
  },
  locales: {
    zh: { vpnSettings: vpnSettingsLocale.zh },
    en: { vpnSettings: vpnSettingsLocale.en },
  },
})

export default vpnPlugin
