/** 初始词表完全不可用时的恢复界面；刻意不依赖 Vue/i18n，避免再次受 chunk 故障影响。 */
export function showLocaleBootstrapFailure() {
  if (typeof document === 'undefined') return
  const root = document.getElementById('app') || document.body
  root.replaceChildren()

  const main = document.createElement('main')
  main.setAttribute('role', 'alert')
  main.setAttribute('data-testid', 'locale-bootstrap-failure')

  const title = document.createElement('h1')
  title.textContent = '界面语言资源加载失败'
  const detail = document.createElement('p')
  detail.textContent = '请检查网络连接，或确认系统已完成更新后重试。'
  const retry = document.createElement('button')
  retry.type = 'button'
  retry.textContent = '重新加载'
  retry.setAttribute('data-testid', 'locale-bootstrap-retry')
  retry.addEventListener('click', () => window.location.reload())

  main.append(title, detail, retry)
  root.append(main)
}
