import { describe, test, expect, vi, afterEach } from 'vitest'
import { createPinia, setActivePinia } from 'pinia'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { showLocaleBootstrapFailure } from '@/i18n/bootstrapFallback'

const EN_LOCALE = '@/i18n/locales/en-US.js'

afterEach(() => {
  vi.resetModules()
  vi.doUnmock(EN_LOCALE)
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  localStorage.clear()
  sessionStorage.clear()
  document.documentElement.removeAttribute('lang')
  document.body.innerHTML = ''
})

const loadI18n = async ({ saved = 'zh-CN', lang = 'zh-CN' } = {}) => {
  vi.resetModules()
  localStorage.clear()
  if (saved) localStorage.setItem('locale', saved)
  vi.stubGlobal('navigator', { language: lang })
  return import('@/i18n')
}

describe('i18n 弱网恢复与切换代次', () => {
  test('首选英文词表失败时，首屏显式回退中文并同步三处状态', async () => {
    vi.doMock(EN_LOCALE, () => {
      throw new Error('stale en chunk')
    })
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const mod = await loadI18n({ saved: 'en-US', lang: 'en-US' })

    await expect(mod.initialLocaleReady).resolves.toBe(true)
    expect(mod.getLocale()).toBe('zh-CN')
    expect(localStorage.getItem('locale')).toBe('zh-CN')
    expect(document.documentElement.getAttribute('lang')).toBe('zh-CN')
    expect(Object.keys(mod.default.global.getLocaleMessage('zh-CN')).length).toBeGreaterThan(0)
  })

  test('重复切换到失败语言不会污染 previousLocale，store 也保持中文', async () => {
    vi.doMock(EN_LOCALE, () => {
      throw new Error('offline en chunk')
    })
    vi.spyOn(console, 'error').mockImplementation(() => {})
    const mod = await loadI18n()
    await mod.initialLocaleReady
    setActivePinia(createPinia())
    const { useAppStore } = await import('@/store/app')
    const store = useAppStore()
    await store.setLanguage('zh-CN')

    const [first, second] = await Promise.all([
      store.setLanguage('en-US'),
      store.setLanguage('en-US'),
    ])
    expect([first, second]).toEqual([false, false])
    expect(store.language).toBe('zh-CN')
    expect(mod.getLocale()).toBe('zh-CN')
    expect(localStorage.getItem('locale')).toBe('zh-CN')
    expect(document.documentElement.getAttribute('lang')).toBe('zh-CN')
  })

  test('旧语言请求后完成也不能覆盖用户最新选择', async () => {
    let resolveEn
    vi.doMock(
      EN_LOCALE,
      () =>
        new Promise((resolve) => {
          resolveEn = resolve
        })
    )
    const mod = await loadI18n()
    await mod.initialLocaleReady
    await vi.waitFor(() => expect(resolveEn).toBeTypeOf('function'))

    const staleEnglish = mod.setLocale('en-US')
    await mod.setLocale('zh-CN')
    resolveEn({ default: { common: { save: 'Save' } } })
    await expect(staleEnglish).resolves.toBe(false)
    expect(mod.getLocale()).toBe('zh-CN')
    expect(localStorage.getItem('locale')).toBe('zh-CN')
  })

  test('双语词表都失败时展示独立恢复界面，main 不再无条件挂载', async () => {
    vi.doMock(EN_LOCALE, () => {
      throw new Error('en unavailable')
    })
    vi.doMock('@/i18n/locales/zh-CN.js', () => {
      throw new Error('zh unavailable')
    })
    vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const mod = await loadI18n({ saved: 'en-US', lang: 'en-US' })
      await expect(mod.initialLocaleReady).resolves.toBe(false)
    } finally {
      vi.doUnmock('@/i18n/locales/zh-CN.js')
    }

    document.body.innerHTML = '<div id="app"></div>'
    showLocaleBootstrapFailure()
    expect(document.querySelector('[data-testid="locale-bootstrap-failure"]')).toBeTruthy()
    expect(document.querySelector('[data-testid="locale-bootstrap-retry"]').textContent).toBe(
      '重新加载'
    )
    const main = readFileSync(resolve(process.cwd(), 'src/main.js'), 'utf8')
    expect(main).toContain('if (!ready)')
    expect(main).not.toContain('.finally(() =>')
  })
})
