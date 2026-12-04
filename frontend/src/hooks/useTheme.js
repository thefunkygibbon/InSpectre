import { useState, useEffect } from 'react'

// Custom event used to sync multiple useTheme() instances within the same tab
const SYNC_EVENT = 'inspectre:theme-sync'
const VALID_SKINS = new Set(['spectre', 'phantom'])
const VALID_THEMES = new Set(['auto', 'dark', 'light'])

function getRuntimeDefault(key, fallback) {
  const value = window.__INSPECTRE_CONFIG__?.[key]
  const valid = key === 'DEFAULT_SKIN' ? VALID_SKINS : VALID_THEMES
  return valid.has(value) ? value : fallback
}

function getSystemTheme() {
  if (typeof window.matchMedia !== 'function') return 'light'
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
}

export function useTheme() {
  const [themePreference, setThemePreference] = useState(() => {
    try {
      const stored = localStorage.getItem('inspectre-theme')
      if (VALID_THEMES.has(stored)) return stored
    } catch (_) {}
    return getRuntimeDefault('DEFAULT_THEME', 'dark')
  })

  const [skin, setSkinState] = useState(() => {
    try {
      const stored = localStorage.getItem('inspectre-skin')
      if (VALID_SKINS.has(stored)) return stored
    } catch (_) {}
    return getRuntimeDefault('DEFAULT_SKIN', 'phantom')
  })

  const [systemTheme, setSystemTheme] = useState(getSystemTheme)
  const theme = themePreference === 'auto' ? systemTheme : themePreference

  useEffect(() => {
    if (typeof window.matchMedia !== 'function') return undefined
    const media = window.matchMedia('(prefers-color-scheme: dark)')
    if (!media) return undefined
    const onChange = () => setSystemTheme(media.matches ? 'dark' : 'light')
    if (media.addEventListener) {
      media.addEventListener('change', onChange)
      return () => media.removeEventListener('change', onChange)
    }
    media.addListener(onChange)
    return () => media.removeListener(onChange)
  }, [])

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme)
  }, [theme])

  useEffect(() => {
    document.documentElement.setAttribute('data-skin', skin)
    window.dispatchEvent(new CustomEvent(SYNC_EVENT, { detail: { key: 'skin', value: skin } }))
  }, [skin])

  // Sync state when another useTheme() instance (e.g. SettingsPanel) changes theme or skin
  useEffect(() => {
    function onSync(e) {
      if (e.detail.key === 'theme' && VALID_THEMES.has(e.detail.value)) {
        setThemePreference(e.detail.value)
      }
      if (e.detail.key === 'skin' && VALID_SKINS.has(e.detail.value)) {
        setSkinState(e.detail.value)
      }
    }
    window.addEventListener(SYNC_EVENT, onSync)
    return () => window.removeEventListener(SYNC_EVENT, onSync)
  }, [])

  const toggle = () => {
    const next = theme === 'dark' ? 'light' : 'dark'
    setThemePreference(next)
    try { localStorage.setItem('inspectre-theme', next) } catch (_) {}
    window.dispatchEvent(new CustomEvent(SYNC_EVENT, { detail: { key: 'theme', value: next } }))
  }

  const setSkin = (next) => {
    if (!VALID_SKINS.has(next)) return
    setSkinState(next)
    try { localStorage.setItem('inspectre-skin', next) } catch (_) {}
    window.dispatchEvent(new CustomEvent(SYNC_EVENT, { detail: { key: 'skin', value: next } }))
  }

  return { theme, toggle, isDark: theme === 'dark', skin, setSkin }
}
