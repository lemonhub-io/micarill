// SPDX-License-Identifier: GPL-3.0-or-later
import { ArrowRight, ArrowUpRight, Cable, CircleAlert, Database, Globe2, Laptop,
  LoaderCircle, Power, Route, ShieldCheck, SlidersHorizontal, Waypoints } from 'lucide-react'
import { formatTime, percent, type OverviewViewProps } from '../lib/types'

export function OverviewView({ config, status, health, cacheStats, logs, busy, onToggle, onNavigate }: OverviewViewProps) {
  const enabled = config.rules.filter(rule => rule.mode === 'optimize').length
  const healthy = health.filter(item => item.ip !== 'system-dns' && item.failures === 0 && item.state === 'closed').length
  const cooling = health.filter(item => item.ip !== 'system-dns' && item.state === 'open').length
  const ratio = percent(cacheStats.hitRate)

  return (
    <div className="stack overview-view">
      <section className={'connection-card ' + (status.running ? 'connected' : '')}>
        <div className="connection-main">
          <span className={'pill ' + (status.running ? 'positive' : 'neutral')}><span className="status-dot" />{status.running ? '代理已启动' : '代理已停止'}</span>
          <h2>{status.running ? '本地代理运行中' : '从本机开始直连'}</h2>
          <p>{status.running ? '已在本机监听，等待浏览器或 Git 客户端接入。' : '启动代理，在自己的网络上优化 GitHub 连接。'}</p>
          <div className="connection-actions">
            <button type="button" className={'button ' + (status.running ? 'secondary' : 'primary')} disabled={busy}
              onClick={() => { void onToggle().catch(() => {}) }}>
              {busy ? <LoaderCircle size={17} className="spinner" /> : <Power size={17} />}
              {status.running ? '停止代理' : '启动代理'}
            </button>
            <span className="address-chip mono"><Cable size={15} />{status.listenAddr}</span>
          </div>
        </div>
        <div className="connection-visual" aria-hidden="true">
          <div className="orbit orbit-outer" /><div className="orbit orbit-inner" />
          <div className="connection-symbol"><Route size={46} strokeWidth={1.85} /></div>
          <span className={'connection-lamp ' + (status.running ? 'lit' : '')} />
        </div>
        {status.lastError && <div className="connection-error"><CircleAlert size={16} /><span>{status.lastError}</span></div>}
      </section>

      <div className="metric-grid">
        <article className="card metric-card">
          <div className="metric-top"><span>健康端点</span><span className="metric-icon tone-green"><ShieldCheck size={18} /></span></div>
          <div className="metric-number">{healthy}<small> 个</small></div>
          <p>{cooling ? <span className="color-warning">{cooling} 个端点冷却中</span> : health.length ? '近期探测或连接成功' : '等待首次探测'}</p>
          <button type="button" className="text-button" onClick={() => onNavigate('optimizer')}>查看端点 <ArrowUpRight size={14} /></button>
        </article>
        <article className="card metric-card">
          <div className="metric-top"><span>DNS 缓存命中率</span><span className="metric-icon tone-blue"><Database size={18} /></span></div>
          <div className="metric-number">{cacheStats.hits + cacheStats.misses ? ratio : '—'}</div>
          <div className="progress-track" aria-hidden="true"><div style={{ width: ratio }} /></div>
          <p>{cacheStats.hits} 次命中 · {cacheStats.entries} 条缓存</p>
        </article>
        <article className="card metric-card">
          <div className="metric-top"><span>优化域名</span><span className="metric-icon tone-indigo"><Waypoints size={18} /></span></div>
          <div className="metric-number">{enabled}<small> / {config.rules.length}</small></div>
          <p>{config.preferIp ? 'IP 优选已启用' : 'IP 优选已停用'}</p>
          <button type="button" className="text-button" onClick={() => onNavigate('routing')}>管理域名 <ArrowUpRight size={14} /></button>
        </article>
      </div>

      <section className="card">
        <div className="card-header">
          <div><h2>连接路径</h2><p className="muted">优化地址选择，保留自己的公网出口</p></div>
          <span className="pill neutral"><ShieldCheck size={14} /> Local-first</span>
        </div>
        <div className="path-diagram">
          <div className="path-node"><span className="path-icon"><Laptop size={23} strokeWidth={1.8} /></span><strong>客户端</strong><small>浏览器 / Git</small></div>
          <div className="path-link" aria-hidden="true"><span /><ArrowRight size={18} /></div>
          <div className="path-node"><span className="path-icon path-icon-accent"><Route size={23} strokeWidth={1.8} /></span><strong>MicaRill</strong><small>本地 TCP 透传</small></div>
          <div className="path-link" aria-hidden="true"><span /><ArrowRight size={18} /></div>
          <div className="path-node"><span className="path-icon"><Globe2 size={23} strokeWidth={1.8} /></span><strong>GitHub</strong><small>原始 TLS 链路</small></div>
        </div>
        <div className="card-foot">
          <span className="muted">不提供远程中继或 TLS 解密</span>
          <button className="button ghost small" type="button" onClick={() => onNavigate('integration')}>接入配置 <ArrowRight size={15} /></button>
        </div>
      </section>

      <div className="grid-2 overview-lower">
        <section className="card">
          <div className="card-header"><div><h2>当前策略</h2><p className="muted">本地网络优化偏好</p></div><SlidersHorizontal size={18} className="muted" /></div>
          <div className="detail-list">
            <div className="detail-row"><span>加密 DNS</span><strong className="truncate" title={config.dohUrl}>{(() => { try { return new URL(config.dohUrl).hostname } catch { return config.dohUrl } })()}</strong></div>
            <div className="detail-row"><span>故障回退</span><span className={'pill ' + (config.autoFallback ? 'positive' : 'neutral')}>{config.autoFallback ? '已启用' : '已停用'}</span></div>
            <div className="detail-row"><span>刷新间隔</span><strong className="tabular">{config.refreshSeconds} 秒</strong></div>
          </div>
          <button type="button" className="text-button" onClick={() => onNavigate('settings')}>调整设置 <ArrowUpRight size={14} /></button>
        </section>
        <section className="card">
          <div className="card-header"><div><h2>近期活动</h2><p className="muted">最近的运行记录</p></div><button className="text-button" type="button" onClick={() => onNavigate('logs')}>全部 <ArrowRight size={14} /></button></div>
          {logs.length ? <div className="activity-list">
            {logs.slice(0, 3).map((log, index) => (
              <div className="activity-row" key={log.time + index}>
                <span className={'status-dot ' + (log.level === 'error' ? 'negative' : log.level === 'warn' ? 'warning' : 'positive')} />
                <div><strong title={log.message}>{log.message}</strong><small>{log.host || '本地服务'}</small></div>
                <time className="muted">{formatTime(log.time)}</time>
              </div>
            ))}
          </div> : <div className="empty-state compact"><Cable size={21} /><span>暂无连接记录</span></div>}
        </section>
      </div>
    </div>
  )
}
