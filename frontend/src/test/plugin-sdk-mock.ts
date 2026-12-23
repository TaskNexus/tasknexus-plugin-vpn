import React from 'react'

export function definePlugin<T>(plugin: T): T {
  return plugin
}

export const http = {
  get: vi.fn(),
  post: vi.fn(),
  patch: vi.fn(),
  put: vi.fn(),
  delete: vi.fn(),
}

export function errorMessage(error: unknown, fallback = '操作失败'): string {
  if (error instanceof Error && error.message) return error.message
  return fallback
}

export const pluginKeys = {
  globalConfig: (pluginId: string) => ['platform-plugins', 'global-config', pluginId] as const,
}

export const pluginsApi = {
  getGlobalConfig: vi.fn(),
  updateGlobalConfig: vi.fn(),
}

export const toast = { success: vi.fn(), error: vi.fn(), warning: vi.fn() }

export const Alert = ({ title, tone, action, children }: any) =>
  React.createElement(
    'div',
    { role: 'alert', 'data-tone': tone },
    title ? React.createElement('strong', null, title) : null,
    children,
    action ?? null,
  )
export const Badge = ({ children, tone }: any) =>
  React.createElement('span', { 'data-tone': tone }, children)
export const Button = ({ children, onClick, disabled, type = 'button' }: any) =>
  React.createElement('button', { type, onClick, disabled }, children)
export const EmptyState = ({ title, description, action }: any) =>
  React.createElement(
    'div',
    null,
    title ? React.createElement('div', null, title) : null,
    description ? React.createElement('div', null, description) : null,
    action ?? null,
  )
export const Field = ({ label, hint, action, children }: any) =>
  React.createElement(
    'div',
    null,
    React.createElement('span', null, label),
    action,
    children,
    hint ? React.createElement('span', null, hint) : null,
  )
export const FieldGroup = ({ title, description, action, children }: any) =>
  React.createElement(
    'section',
    null,
    React.createElement('h3', null, title),
    description ? React.createElement('p', null, description) : null,
    action,
    children,
  )
export const IconButton = ({ label, onClick, disabled }: any) =>
  React.createElement('button', { type: 'button', 'aria-label': label, onClick, disabled }, label)
export const Input = (props: any) => React.createElement('input', props)
export const Loading = () => React.createElement('div', null, 'Loading')
export const Panel = ({ children, className }: any) =>
  React.createElement('div', { className }, children)
export const SaveBar = ({ dirty, loading, label, resetLabel, onSave, onReset }: any) =>
  React.createElement(
    'div',
    { 'data-testid': 'save-bar' },
    onReset && dirty
      ? React.createElement(
          'button',
          { type: 'button', disabled: loading, onClick: onReset },
          resetLabel ?? 'reset',
        )
      : null,
    React.createElement('button', { type: 'button', disabled: loading, onClick: onSave }, label),
  )
export const SearchInput = ({ value, placeholder, onChange }: any) =>
  React.createElement('input', {
    type: 'search',
    value: value ?? '',
    placeholder,
    onChange: (event: any) => onChange?.(event.target.value),
  })
export const SearchableSelect = ({ options, value, onChange, placeholder, disabled }: any) =>
  React.createElement(
    'select',
    {
      'aria-label': placeholder || 'select',
      value: value ?? '',
      disabled,
      onChange: (event: any) => onChange?.(event.target.value || null),
    },
    React.createElement('option', { value: '' }, placeholder || ''),
    ...(options || []).map((option: any) =>
      React.createElement(
        'option',
        { key: option.value, value: option.value },
        option.description ? `${option.label} (${option.description})` : option.label,
      ),
    ),
  )
export const SecretField = ({ label, value, masked, placeholder, onChange }: any) =>
  React.createElement(
    'label',
    null,
    label,
    React.createElement('input', {
      value: value ?? '',
      placeholder: masked || placeholder,
      onChange: (event: any) => onChange?.(event.target.value),
    }),
  )
export const SettingsQueryGuard = ({ isLoading, isError, error, errorTitle, onRetry, children }: any) => {
  if (isLoading) return React.createElement(Loading, null)
  if (isError) {
    return React.createElement(
      Alert,
      {
        tone: 'error',
        title: errorTitle,
        action: onRetry
          ? React.createElement('button', { type: 'button', onClick: onRetry }, 'retry')
          : null,
      },
      errorMessage(error),
    )
  }
  return React.createElement(React.Fragment, null, children)
}
export const SettingsSection = ({ title, description, badge, actions, children }: any) =>
  React.createElement(
    'section',
    null,
    React.createElement(
      'header',
      null,
      React.createElement('h3', null, title),
      badge ?? null,
      description ? React.createElement('p', null, description) : null,
      actions ?? null,
    ),
    children,
  )
export const StatusDot = () => React.createElement('span', null)
export const Switch = ({ checked, label, disabled, onChange }: any) =>
  React.createElement(
    'label',
    null,
    React.createElement('input', {
      type: 'checkbox',
      checked: Boolean(checked),
      disabled,
      onChange: (event: any) => onChange?.(event.target.checked),
    }),
    label,
  )
export const Tabs = ({ value, onChange, items = [] }: any) =>
  React.createElement(
    'div',
    { role: 'tablist' },
    items.map((item: any) =>
      React.createElement(
        'button',
        {
          key: item.value,
          type: 'button',
          role: 'tab',
          'aria-selected': value === item.value,
          onClick: () => onChange?.(item.value),
        },
        item.label,
        item.badge ?? null,
      ),
    ),
  )
export const Textarea = ({ mono, ...props }: any) =>
  React.createElement('textarea', { ...props, 'data-mono': mono ? 'true' : 'false' })
export const Tooltip = ({ content, disabled, children }: any) =>
  React.createElement('span', { title: disabled ? undefined : String(content ?? '') }, children)
