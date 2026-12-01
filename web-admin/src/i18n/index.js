import { createI18n } from 'vue-i18n'

/**
 * 支持的 locale 白名单（P3）。
 * sessionStorage 里保存的值与运行期传入的值都不可信（可被手工改写/拼接），
 * 非白名单值一律回落——否则 <html lang> 与词表查找都会落到未知 locale 上。
 */
export const SUPPORTED_LOCALES = ['zh-CN', 'en-US']
const DEFAULT_FALLBACK_LOCALE = 'zh-CN'

/**
 * 读取持久化的语言偏好（P3-08）：localStorage 优先；旧版本把偏好存在
 * sessionStorage（新开标签页即回退浏览器语言），读到旧值时回填 localStorage
 * 完成一次性迁移。非白名单值一律视为未设置。
 */
export const readStoredLocale = () => {
  try {
    const local = localStorage.getItem('locale')
    if (SUPPORTED_LOCALES.includes(local)) return local
  } catch (_) {}
  try {
    const legacy = sessionStorage.getItem('locale')
    if (SUPPORTED_LOCALES.includes(legacy)) {
      try {
        localStorage.setItem('locale', legacy)
      } catch (_) {}
      return legacy
    }
  } catch (_) {}
  return null
}

/**
 * 默认语言推断的单一来源（2026-11-17 审计「一致性」项）。
 * 规则：持久化偏好 > 浏览器语言（zh* 前缀 → zh-CN，其余 → en-US）。
 * 此前 store/app.js 镜像侧重复实现了这段推断，且 navigator.language 为空时
 * 兜底成 en-US，与 i18n 实际生效的 zh-CN 口径不一致；现统一从这里导出，
 * 空值兜底定为 zh-CN（与本项目用户主体及 fallbackLocale 一致）。
 */
export const resolveDefaultLocale = () => {
  const stored = readStoredLocale()
  if (stored) return stored
  const browserLang = (typeof navigator !== 'undefined' && navigator.language) || 'zh-CN'
  return browserLang.startsWith('zh') ? 'zh-CN' : 'en-US'
}

const defaultLocale = resolveDefaultLocale()

/**
 * 自定义消息编译器
 * 替换 vue-i18n 默认的 JIT 编译器（compileToFunction 内部使用 new Function），
 * 否则 CSP 缺少 'unsafe-eval' 时登录等页面渲染会抛出 EvalError。
 * 本项目消息为纯文本，仅需支持 {name} 具名插值 / 位置插值，无需函数求值。
 * 说明：v9 的 ctx.named 为函数（其 .name 会干扰取参），
 *       真实具名/位置插值参数统一存放在 ctx.values 中。
 *
 * 前导 `$` 排除（本轮修复）：词表历史欠账混入了后端 JS 模板字符串的源码形态
 * （如 ${check.invalid.join(...)}），它们是**文案值**的一部分而非插值占位符。
 * 旧实现 /\{([^}]+)\}/g 会把 ${x} 中的 {x} 当占位符替换，产出「$ + 参数值」
 * 这类破相文案（参数未命中时则原样直出模板源码）。本实现显式跳过前导 `$` 的
 * 花括号，只解析 {name} 语义；词表侧同步改写，两侧共同保证文案完整。
 */
const messageCompiler = (message) => {
  if (typeof message !== 'string') return message
  return (ctx) => {
    if (!/[{}]/.test(message)) return message
    const values = (ctx && typeof ctx === 'object' && ctx.values) || {}
    let listIdx = 0
    return message.replace(/\{([^}]+)\}/g, (match, key, offset, whole) => {
      // 前导 `$`：${...} 是模板字符串源码残留，不是 {name} 插值，原样保留
      if (offset > 0 && whole[offset - 1] === '$') return match
      if (Object.prototype.hasOwnProperty.call(values, key)) {
        return String(values[key])
      }
      if (listIdx < (Array.isArray(ctx.list) ? ctx.list.length : 0)) {
        return String(ctx.list[listIdx++])
      }
      return match
    })
  }
}

// P2-2（2026-11-17 审计 §3.2）：入口词表按 locale 懒加载。此前 zh-CN / en-US
// 双语词表（合计约 70KB gzip）经静态 import 全量打进首屏 chunk，运行时永远
// 只用其一，登录页同样承担。改为 import.meta.glob 动态 import 后，首屏不再
// 背词表，当前语言的词表在挂载前按需拉取（main.js await initialLocaleReady）。
// 只匹配入口词表两文件：attackAlerts / attackProfile / stuffingProfile 词典
// 仍随各自视图 chunk 静态注入（见各词典头注释与 AttackAlertsView.vue 的
// mergeLocaleMessage），机制不变，也不在此处抢加载。
const localeLoaders = import.meta.glob(['./locales/zh-CN.js', './locales/en-US.js'])

const i18n = createI18n({
  legacy: false,
  locale: defaultLocale,
  fallbackLocale: 'zh-CN',
  // 词表懒加载：实例创建时为空，由 loadLocaleMessages 按需并入。
  // 必须用 mergeLocaleMessage 而非 setLocaleMessage——视图 chunk 里
  // merge 进来的词典命名空间（attackAlerts 等）不能被入口词表补载覆盖掉。
  messages: {},
  messageCompiler,
})

const loadedLocales = new Set()
const localeLoads = new Map()
let localeSwitchSeq = 0

/**
 * 按需加载某语言的入口词表并并入 i18n 实例。
 * @returns {Promise<boolean>} 词表是否就位（已加载过 / 本次加载成功为 true）
 */
export const loadLocaleMessages = (locale) => {
  if (loadedLocales.has(locale)) return Promise.resolve(true)
  if (localeLoads.has(locale)) return localeLoads.get(locale)
  const loader = localeLoaders[`./locales/${locale}.js`]
  if (!loader) return Promise.resolve(false)
  const request = Promise.resolve()
    .then(() => loader())
    .then((mod) => {
      i18n.global.mergeLocaleMessage(locale, mod.default)
      loadedLocales.add(locale)
      return true
    })
    .finally(() => {
      if (localeLoads.get(locale) === request) localeLoads.delete(locale)
    })
  localeLoads.set(locale, request)
  return request
}

// 首屏加载在 setLocale 定义后启动：首选语言失败时还要显式尝试中文 fallback。

// 测试环境兜底：组件测试普遍经 mountComponent 直接赋值 locale.value 切语言
// （默认 zh-CN），并不走 setLocale 的补载链路；若词表未就位会大面积裸键红。
// 生产路径不受影响——仍只加载当前语言这一份词表。
if (import.meta.env.VITEST) {
  SUPPORTED_LOCALES.forEach((l) => loadLocaleMessages(l).catch(() => {}))
}

// 创建即同步 <html lang>：index.html 的 lang 是构建期硬编码（SSG 场景无法预知
// 用户语言），而 setLocale 只在登录后主布局被调用——登录/注册页以浏览器语言
// 初始化时，lang 属性与实际界面语言不一致，影响屏幕阅读器发音与浏览器翻译提示。
// 此处在 i18n 实例创建（应用入口最早）时对齐一次，后续切换仍由 setLocale 维护
document.documentElement.setAttribute('lang', defaultLocale)

export async function setLocale(locale) {
  if (!SUPPORTED_LOCALES.includes(locale)) {
    console.warn('[i18n] 忽略未支持的语言切换请求:', locale)
    return false
  }
  const requestId = ++localeSwitchSeq
  try {
    // 先备齐词表再提交语言；失败时当前 locale/storage/html lang 均未改变。
    const loaded = await loadLocaleMessages(locale)
    if (!loaded) return false
  } catch (error) {
    console.error('[i18n] 词表加载失败，保持当前语言:', locale, error)
    return false
  }
  // 快速连点或重复调用时，旧请求即使后完成也不能覆盖最新选择。
  if (requestId !== localeSwitchSeq) return false
  i18n.global.locale.value = locale
  try {
    localStorage.setItem('locale', locale)
  } catch (_) {}
  document.documentElement.setAttribute('lang', locale)
  return true
}

export function getLocale() {
  return i18n.global.locale.value
}

// main.js 在挂载前等待：首选语言失败可回退中文；两者都失败返回 false 并进入恢复界面。
export const initialLocaleReady = (async () => {
  if (await setLocale(defaultLocale)) return true
  if (defaultLocale !== DEFAULT_FALLBACK_LOCALE) return setLocale(DEFAULT_FALLBACK_LOCALE)
  return false
})()

export default i18n
