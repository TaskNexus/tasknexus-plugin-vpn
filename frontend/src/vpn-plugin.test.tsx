import { describe, expect, it } from 'vitest'
import {
  SECRET_MASK,
  formatBytes,
  normalizeVpnConfig,
  serializeVpnConfig,
  validateVpnConfig,
} from '@/features/settings/config'

describe('vpn config helpers', () => {
  it('preserves masked subscription urls and manual proxies when untouched', () => {
    const draft = normalizeVpnConfig({
      enabled: true,
      subscriptions: [{ name: 'primary', url: SECRET_MASK, refresh_hours: 6 }],
      manual_proxies: SECRET_MASK,
      selected_node: 'HK 01',
      direct_domains: ['npmmirror.com'],
      health_check_url: 'https://www.gstatic.com/generate_204',
    })
    expect(validateVpnConfig(draft)).toBeNull()
    const payload = serializeVpnConfig(draft)
    expect(payload.subscriptions[0].url).toBe(SECRET_MASK)
    expect(payload.manual_proxies).toBe(SECRET_MASK)
  })

  it('rejects duplicate subscription names and invalid urls', () => {
    const draft = normalizeVpnConfig({
      enabled: true,
      subscriptions: [
        { name: 'dup', url: 'https://example.com/a', refresh_hours: 12 },
        { name: 'dup', url: 'https://example.com/b', refresh_hours: 12 },
      ],
    })
    expect(validateVpnConfig(draft)).toBe('subscriptionNameDuplicate')

    const badUrl = normalizeVpnConfig({
      enabled: true,
      subscriptions: [{ name: 'main', url: 'ftp://invalid', refresh_hours: 12 }],
    })
    expect(validateVpnConfig(badUrl)).toBe('subscriptionUrlRequired')
  })

  it('formats byte counters cleanly', () => {
    expect(formatBytes(0)).toBe('0 B')
    expect(formatBytes(1536)).toBe('1.5 KB')
    expect(formatBytes(1048576)).toBe('1.0 MB')
  })
})
