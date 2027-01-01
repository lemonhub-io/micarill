// SPDX-License-Identifier: GPL-3.0-or-later
import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import {
  Activity, ArrowRight, CircleCheck, CircleAlert, CircleHelp, ClipboardList, DatabaseZap,
  Gauge, LayoutDashboard, LoaderCircle, Plug, Route, Settings2, X,
  type LucideIcon,
} from 'lucide-react'
import { api, isPreview } from './lib/api'
import { errorText, type Config, type Status, type Health, type CacheStats, type CacheEntry,
  type LogEntry, type IntegrationSnippets, type Report, type View } from './lib/types'
import { OverviewView } from './components/OverviewView'
import { OptimizerView } from './components/OptimizerView'
import { RoutingView } from './components/RoutingView'
import { DiagnosticsView } from './components/DiagnosticsView'
import { IntegrationView } from './components/IntegrationView'
import { LogsView } from './components/LogsView'
import { SettingsView } from './components/SettingsView'

interface Snapshot {
  config: Config
  status: Status
  health: Health[]
  cacheStats: CacheStats
  cache: CacheEntry[]
  logs: LogEntry[]
  snippets: IntegrationSnippets
}
interface NavigationItem { id: View; label: string; subtitle: string; icon: LucideIcon; tone: string }
const navigation: { label: string; items: NavigationItem[] }[] = [
  { label: '工作台', items: [
    { id: 'overview', label: '概览', subtitle: '查看本地代理的运行状态', icon: LayoutDashboard, tone: 'blue' },
    { id: 'optimizer', label: '网络优化', subtitle: '加密 DNS、端点探测与 IP 优选', icon: Gauge, tone: 'indigo' },
    { id: 'routing', label: '域名路由', subtitle: '为每个 GitHub 域名选择连接方式', icon: Route, tone: 'teal' },
    { id: 'diagnostics', label: '网络诊断', subtitle: '检查本机到 GitHub 的连接质量', icon: Activity, tone: 'green' },
  ] },
  { label: '管理', items: [
    { id: 'integration', label: '接入配置', subtitle: '在浏览器和开发工具中使用 MicaRill', icon: Plug, tone: 'purple' },
    { id: 'logs', label: '运行日志', subtitle: '查看近期连接和故障回退记录', icon: ClipboardList, tone: 'orange' },
    { id: 'settings', label: '设置', subtitle: '调整代理、探测和外观偏好', icon: Settings2, tone: 'gray' },
  ] },
]
const pages = navigation.flatMap(group => group.items)

interface Notice { kind: 'success' | 'error'; text: string }
function Sidebar({ view, onSelect, status, preview }: {
  view: View; onSelect: (view: View) => void; status: Status | undefined; preview: boolean
}) {
  return (
    <aside className="sidebar" aria-label="应用导航">
      <div className="brand">
        <span className="brand-mark" aria-hidden="true"><Route size={25} strokeWidth={2.15} /></span>
        <div className="brand-copy"><div className="brand-name">MicaRill</div><div className="brand-tagline">从本机，直连 GitHub</div></div>
      </div>
      <nav className="sidebar-nav">
        {navigation.map(group => (
          <div className="nav-group" key={group.label}>
            <h2 className="nav-group-label">{group.label}</h2>
            {group.items.map(item => {
              const Icon = item.icon
              return (
                <button key={item.id} type="button" className={'nav-item' + (view === item.id ? ' active' : '')}
                  aria-current={view === item.id ? 'page' : undefined} aria-label={item.label} title={item.label}
                  onClick={() => onSelect(item.id)}>
                  <span className={'nav-icon tone-' + item.tone}><Icon size={16} strokeWidth={2.05} /></span>
                  <span className="nav-text">{item.label}</span>
                </button>
              )
            })}
          </div>
        ))}
      </nav>
      <div className="sidebar-bottom">
        <div className="sidebar-status">
          <span className={'status-dot ' + (status?.running ? 'positive' : 'neutral')} />
          <div><strong>{!status ? '读取状态' : status.running ? '代理运行中' : '代理未启动'}</strong>
            <small>{status?.listenAddr ?? '本地连接'}</small></div>
        </div>
        <div className="sidebar-foot"><span>{preview ? '浏览器预览' : '仅在本机运行'}</span><span>v0.1.2</span></div>
      </div>
    </aside>
  )
}

export default function App() {
  const [view, setView] = useState<View>('overview')
  const [data, setData] = useState<Snapshot | null>(null)
  const [loadError, setLoadError] = useState('')
  const [notice, setNotice] = useState<Notice | null>(null)
  const [busy, setBusy] = useState(false)
  const [diagnosticBusy, setDiagnosticBusy] = useState(false)
  const [report, setReport] = useState<Report | null>(null)
  const seq = useRef(0)
  const mutating = useRef(false)
  const diagnosing = useRef(false)
  const scroll = useRef<HTMLElement | null>(null)
  const preview = isPreview()

  const refresh = useCallback(async () => {
    const id = ++seq.current
    try {
      const [config, status, health, cacheStats, cache, logs, snippets] = await Promise.all([
        api.GetConfig(), api.GetStatus(), api.GetHealth(), api.GetCacheStats(),
        api.ExportCache(), api.GetLogs(500), api.GetIntegrationSnippets(),
      ])
      if (id === seq.current) {
        setData(previous => ({
          config: previous && JSON.stringify(previous.config) === JSON.stringify(config) ? previous.config : config,
          status, health, cacheStats, cache, logs, snippets,
        }))
        setLoadError('')
      }
    } catch (error) {
      if (id === seq.current) setLoadError(errorText(error))
      throw error
    }
  }, [])

  useEffect(() => {
    let polling = false
    const poll = async () => {
      if (polling || mutating.current) return
      polling = true
      try { await refresh() } catch { /* Displayed in the shell. */ }
      finally { polling = false }
    }
    void poll()
    const timer = window.setInterval(() => { void poll() }, 4000)
    return () => { window.clearInterval(timer); ++seq.current }
  }, [refresh])

  const theme = data?.config.theme
  useEffect(() => {
    const root = document.documentElement
    if (theme === 'light' || theme === 'dark') root.dataset.theme = theme
    else delete root.dataset.theme
  }, [theme])
  useEffect(() => { scroll.current?.scrollTo({ top: 0 }) }, [view])
  useEffect(() => {
    if (notice?.kind !== 'success') return
    const timer = window.setTimeout(() => setNotice(null), 4200)
    return () => window.clearTimeout(timer)
  }, [notice])

  async function mutate<T>(action: () => Promise<T>, success: string): Promise<T> {
    if (mutating.current) throw new Error('请等待当前操作完成')
    mutating.current = true
    setBusy(true)
    setNotice(null)
    try {
      const value = await action()
      try { await refresh() } catch { /* Successful action; status error remains visible. */ }
      setNotice({ kind: 'success', text: success })
      return value
    } catch (error) {
      setNotice({ kind: 'error', text: errorText(error) })
      void refresh().catch(() => {})
      throw error
    } finally {
      mutating.current = false
      setBusy(false)
    }
  }

  async function runDiagnostics(): Promise<Report> {
    if (diagnosing.current) throw new Error('诊断正在进行')
    diagnosing.current = true
    setDiagnosticBusy(true)
    try {
      const result = await api.RunDiagnostics()
      setReport(result)
      void refresh().catch(() => {})
      return result
    } catch (error) {
      setNotice({ kind: 'error', text: errorText(error) })
      throw error
    } finally {
      diagnosing.current = false
      setDiagnosticBusy(false)
    }
  }

  const page = pages.find(p => p.id === view)!
  let content: ReactNode
  if (!data) {
    content = (
      <div className="card startup-card" role="status">
        {loadError ? <CircleAlert className="color-negative" size={32} /> : <LoaderCircle className="spinner color-accent" size={32} />}
        <h2>{loadError ? '无法读取本地状态' : '正在连接 MicaRill'}</h2>
        <p className="muted">{loadError || '正在读取配置与服务状态'}</p>
        {loadError && <button type="button" className="button primary" onClick={() => { void refresh().catch(() => {}) }}>重试</button>}
      </div>
    )
  } else {
    const save = (next: Config) => mutate(() => api.SaveConfig(next), '配置已保存')
    switch (view) {
      case 'overview':
        content = <OverviewView config={data.config} status={data.status} health={data.health}
          cacheStats={data.cacheStats} logs={data.logs} busy={busy}
          onToggle={() => mutate(() => data.status.running ? api.Stop() : api.Start(), data.status.running ? '代理已停止' : '代理已启动')}
          onNavigate={setView} />
        break
      case 'optimizer':
        content = <OptimizerView config={data.config} health={data.health} cacheStats={data.cacheStats} cache={data.cache}
          busy={busy} onResolve={async host => { const r = await api.ResolveHost(host); void refresh().catch(() => {}); return r }}
          onProbe={async (host, head) => { const r = await api.ProbeHost(host, head); void refresh().catch(() => {}); return r }}
          onClearCache={() => mutate(() => api.ClearCache(), 'DNS 缓存已清空')} />
        break
      case 'routing':
        content = <RoutingView config={data.config} busy={busy} onSave={save} />
        break
      case 'diagnostics':
        content = <DiagnosticsView status={data.status} report={report} busy={diagnosticBusy} onRun={runDiagnostics} />
        break
      case 'integration':
        content = <IntegrationView status={data.status} snippets={data.snippets} />
        break
      case 'logs':
        content = <LogsView logs={data.logs} busy={busy}
          onClear={() => mutate(() => api.ClearLogs(), '日志已清空')} onRefresh={refresh} />
        break
      case 'settings':
        content = <SettingsView config={data.config} busy={busy} onSave={save}
          onReset={() => mutate(() => api.ResetConfig(), '已恢复默认配置')} />
        break
    }
  }

  return (
    <div className="app-shell">
      <Sidebar view={view} onSelect={setView} status={data?.status} preview={preview} />
      <main className="main-scroll" ref={scroll}>
        <div className="main-content">
          <header className="page-header">
            <div>
              <div className="page-eyebrow"><DatabaseZap size={13} /> 本地网络</div>
              <h1>{page.label}</h1><p>{page.subtitle}</p>
            </div>
            <div className="header-actions">
              {preview && <span className="pill neutral preview-pill" title="此处使用示例数据，不访问真实网络"><CircleHelp size={13} /> 浏览器预览</span>}
              <span className={'pill status-pill ' + (data?.status.running ? 'positive' : 'neutral')}>
                <span className="status-dot" />{!data ? '读取中' : data.status.running ? '运行中' : '已停止'}
              </span>
            </div>
          </header>
          {loadError && data && <div className="notice negative" role="alert"><CircleAlert size={17} /><span>刷新失败：{loadError}</span>
            <button type="button" className="button ghost small" onClick={() => { void refresh().catch(() => {}) }}>重试 <ArrowRight size={14} /></button>
          </div>}
          <div className="view-body">{content}</div>
          <footer className="page-footer"><span>Local-first</span><span>GPL-3.0-or-later</span></footer>
        </div>
      </main>
      {notice && <div className={'toast ' + (notice.kind === 'error' ? 'toast-error' : '')} role={notice.kind === 'error' ? 'alert' : 'status'}>
        {notice.kind === 'success' ? <CircleCheck size={19} className="color-positive" /> : <CircleAlert size={19} className="color-negative" />}
        <span>{notice.text}</span><button type="button" className="icon-button" aria-label="关闭提示" onClick={() => setNotice(null)}><X size={16} /></button>
      </div>}
    </div>
  )
}
