// SPDX-License-Identifier: GPL-3.0-or-later
import { useState } from 'react'
import { Activity, ArrowLeft, ArrowRight, CircleAlert, Database, Gauge, LoaderCircle,
  Network, Search, ShieldCheck, Trash2 } from 'lucide-react'
import { errorText, formatTime, milliseconds, percent, type OptimizerViewProps, type ResolveResult,
  type ProbeReport, type Health } from '../lib/types'

const sourceName: Record<string, string> = { 'doh': 'DoH', 'seed': '种子 IP', 'doh+seed': 'DoH + 种子' }
const diagnosticNames: Record<string, string> = {
  system_dns_unavailable: '系统 DNS 未返回有效结果',
  system_dns_nonpublic: '系统 DNS 返回非公网地址',
  doh_nonpublic_or_invalid: 'DoH 返回异常地址',
  partial_family_failure: '部分地址族解析失败',
}
function dnsSource(value: string) {
  if (!value) return '—'
  return value.split(',').map(item => { try { return new URL(item).hostname } catch { return item } }).join(' / ')
}
function diagnosticText(value: string) {
  return value.split(',').filter(Boolean).map(item => diagnosticNames[item] || item).join('、')
}
function healthBadge(h: Health) {
  if (h.state === 'open') return { tone: 'negative', label: '冷却中' }
  if (h.state === 'half-open') return { tone: 'warning', label: '待恢复' }
  if (h.failures) return { tone: 'warning', label: '观察中' }
  return { tone: 'positive', label: '正常' }
}

export function OptimizerView({ config, health, cacheStats, cache, busy, onResolve, onProbe, onClearCache }: OptimizerViewProps) {
  const targets = config.rules.filter(rule => rule.mode === 'optimize').map(rule => rule.host)
  const [selected, setSelected] = useState('github.com')
  const host = targets.includes(selected) ? selected : targets[0] ?? ''
  const [head, setHead] = useState(false)
  const [resolutions, setResolutions] = useState<Record<string, ResolveResult>>({})
  const [probes, setProbes] = useState<Record<string, ProbeReport>>({})
  const [pending, setPending] = useState<'resolve' | 'probe' | 'clear' | null>(null)
  const [error, setError] = useState('')
  const [page, setPage] = useState(0)
  const [query, setQuery] = useState('')
  const locked = busy || pending !== null
  const resolve = resolutions[host]
  const report = probes[host]
  const rows = (report?.results ?? []).slice().sort((a, b) =>
    Number(b.ok) - Number(a.ok) || a.scoreMs - b.scoreMs || a.ip.localeCompare(b.ip))
  const hostHealth = health.filter(h => h.host === host)
  const shownCache = cache.filter(entry => entry.result.host.toLowerCase().includes(query.trim().toLowerCase()))
  const pages = Math.max(1, Math.ceil(shownCache.length / 10))
  const current = Math.min(page, pages - 1)
  const cacheRows = shownCache.slice(current * 10, current * 10 + 10)

  async function run(kind: 'resolve' | 'probe' | 'clear') {
    if (locked || (kind !== 'clear' && !host)) return
    setPending(kind); setError('')
    try {
      if (kind === 'resolve') {
        const result = await onResolve(host)
        setResolutions(old => ({ ...old, [host]: result }))
      } else if (kind === 'probe') {
        const result = await onProbe(host, head)
        setProbes(old => ({ ...old, [host]: result }))
      } else { await onClearCache(); setPage(0) }
    } catch (e) { setError(errorText(e)) }
    finally { setPending(null) }
  }

  return (
    <div className="stack optimizer-view">
      <section className="card">
        <div className="card-header">
          <div><h2>端点检测</h2><p className="muted">选择一个优化域名，检查 DNS 与 HTTPS 连接质量</p></div>
          <span className="metric-icon tone-indigo"><Gauge size={20} /></span>
        </div>
        <div className="optimizer-controls">
          <label className="field host-field"><span className="field-label">目标域名</span>
            <select className="select" aria-label="目标域名" value={host} disabled={locked || !targets.length}
              onChange={event => { setSelected(event.target.value); setError('') }}>
              {!targets.length && <option value="">暂无优化域名</option>}
              {targets.map(target => <option value={target} key={target}>{target}</option>)}
            </select>
          </label>
          <div className="optimizer-action-row">
            <button type="button" className="button secondary" disabled={locked || !host} onClick={() => { void run('resolve') }}>
              {pending === 'resolve' ? <LoaderCircle size={16} className="spinner" /> : <Database size={16} />} 解析 DNS
            </button>
            <button type="button" className="button primary" disabled={locked || !host || !config.preferIp} onClick={() => { void run('probe') }}>
              {pending === 'probe' ? <LoaderCircle size={16} className="spinner" /> : <Activity size={16} />} 开始探测
            </button>
          </div>
        </div>
        <div className="setting-row optimizer-head">
          <div><strong>HTTP HEAD 检测</strong><p className="muted">在 TCP 与 TLS 验证之后，额外检查 HTTPS 响应</p></div>
          <button type="button" role="switch" aria-checked={head} aria-label="HTTP HEAD 检测"
            className="switch" disabled={locked || !config.preferIp} onClick={() => setHead(value => !value)}><span /></button>
        </div>
        {(!config.preferIp || !targets.length) && <div className="notice warning"><CircleAlert size={16} /><span>{!targets.length ? '请在域名路由中添加优化规则' : 'IP 优选已关闭，仍可手动解析 DNS'}</span></div>}
        {error && <div className="notice negative" role="alert"><CircleAlert size={16} /><span>{error}</span></div>}
        {pending && <div className="subtle-progress" role="status"><LoaderCircle size={15} className="spinner" /> <span>{pending === 'probe' ? '正在验证候选 IP 的 TCP 与 TLS 连接' : pending === 'resolve' ? '正在查询加密 DNS' : '正在清空缓存'}</span></div>}
      </section>

      <section className="card">
        <div className="card-header">
          <div><h2>DNS 解析</h2><p className="muted">{host || '等待选择域名'}</p></div>
          {resolve && !resolve.error && <span className={'pill ' + (resolve.fromCache ? 'neutral' : 'positive')}>{resolve.fromCache ? '缓存命中' : '实时查询'}</span>}
        </div>
        {!resolve ? <div className="empty-state"><Database size={27} /><strong>尚未解析</strong><span>点击「解析 DNS」查看地址、TTL 与数据来源</span></div>
          : <>
            {resolve.error && <div className="notice negative" role="alert"><CircleAlert size={16} /><span>{resolve.error}</span></div>}
            {!resolve.error && !resolve.ips.length && <div className="empty-state compact"><Network size={22} /><span>未返回可用地址</span></div>}
            {!!resolve.ips.length && <div className="dns-result">
              <div className="dns-metrics">
                <div><small>来源</small><strong className="truncate" title={resolve.source}>{dnsSource(resolve.source)}</strong></div>
                <div><small>TTL</small><strong>{resolve.ttl} 秒</strong></div>
                <div><small>耗时</small><strong>{milliseconds(resolve.rttMs)}</strong></div>
              </div>
              <div className="ip-list">{resolve.ips.map(ip => <span className="ip-chip mono" key={ip}><Network size={14} />{ip}</span>)}</div>
            </div>}
            {(resolve.suspectedPollution || resolve.diagnostic) && <div className="notice warning"><CircleAlert size={16} />
              <div><strong>{resolve.suspectedPollution ? '疑似 DNS 异常' : 'DNS 诊断信息'}</strong><p>{diagnosticText(resolve.diagnostic) || '检测到可疑结果'}。此为启发式提示，非确定性结论。</p></div>
            </div>}
          </>}
      </section>

      <section className="card">
        <div className="card-header">
          <div><h2>优选结果</h2><p className="muted">TLS 证书与原始 SNI 验证通过的端点优先排序</p></div>
          {report && <span className={'pill ' + (rows.some(row => row.ok) ? 'positive' : 'warning')}><ShieldCheck size={14} />{rows.filter(row => row.ok).length} / {rows.length} 可用</span>}
        </div>
        {!report ? <div className="empty-state"><Gauge size={28} /><strong>等待探测</strong><span>综合 TCP、TLS 延迟和健康记录选择连接端点</span></div>
          : <>
            {report.error && <div className="notice warning" role="alert"><CircleAlert size={16} /><span>{report.error}</span></div>}
            {rows.length > 0 && <div className="table-wrap"><table className="data-table probe-table">
              <thead><tr><th>IP 地址</th><th>结果</th><th>TCP</th><th>TLS</th><th>HEAD</th><th>综合分</th></tr></thead>
              <tbody>{rows.map((row, index) => (
                <tr className={index === 0 && row.ok ? 'best-row' : ''} key={row.ip}>
                  <td><div className="table-main mono">{row.ip}</div><span className="table-sub">{sourceName[row.source] || row.source}{index === 0 && row.ok ? ' · 首选' : ''}</span></td>
                  <td><span className={'pill ' + (row.ok ? 'positive' : 'negative')}>{row.ok ? '通过' : '失败'}</span>{row.error && <span className="table-sub row-error" title={row.error}>{row.error}</span>}</td>
                  <td className="tabular">{row.tcpMs > 0 ? milliseconds(row.tcpMs) : '—'}</td>
                  <td className="tabular">{row.tlsMs > 0 ? milliseconds(row.tlsMs) : '—'}</td>
                  <td className="tabular">{row.headMs > 0 ? milliseconds(row.headMs) : '—'}{row.httpStatus > 0 && <span className="table-sub">HTTP {row.httpStatus}</span>}</td>
                  <td className="tabular">{row.ok ? milliseconds(row.scoreMs) : '—'}</td>
                </tr>
              ))}</tbody>
            </table></div>}
          </>}
      </section>

      <section className="card">
        <div className="card-header"><div><h2>连接健康</h2><p className="muted">当前域名的连续失败次数、延迟与恢复状态</p></div><span className="pill neutral">{hostHealth.length} 条</span></div>
        {hostHealth.length ? <div className="table-wrap"><table className="data-table">
          <thead><tr><th>端点</th><th>状态</th><th>连续失败</th><th>平滑延迟</th><th>恢复时间</th></tr></thead>
          <tbody>{hostHealth.map(h => { const badge = healthBadge(h); return (
            <tr key={h.ip}><td className="mono">{h.ip === 'system-dns' ? '系统 DNS（聚合）' : h.ip}</td>
              <td><span className={'pill ' + badge.tone}>{badge.label}</span></td>
              <td className="tabular">{h.failures}</td><td className="tabular">{h.ewmaMs > 0 ? milliseconds(h.ewmaMs) : '—'}</td>
              <td className="tabular">{formatTime(h.retryAt)}</td></tr>
          ) })}</tbody>
        </table></div> : <div className="empty-state compact"><Activity size={22} /><span>暂无此域名的连接健康记录</span></div>}
      </section>

      <section className="card">
        <div className="card-header">
          <div><h2>DNS 缓存</h2><p className="muted">{cacheStats.entries} 条记录 · {cacheStats.hits} 次命中 · {cacheStats.misses} 次未命中</p></div>
          <button className="button secondary small" type="button" disabled={locked || (!cacheStats.entries && !cacheStats.hits && !cacheStats.misses)}
            onClick={() => { void run('clear') }}>{pending === 'clear' ? <LoaderCircle className="spinner" size={15} /> : <Trash2 size={15} />} 清空缓存</button>
        </div>
        <div className="cache-toolbar">
          <div className="cache-meter"><span>命中率 <strong>{percent(cacheStats.hitRate)}</strong></span>
            <div className="progress-track"><div style={{ width: percent(cacheStats.hitRate) }} /></div></div>
          <label className="search-field"><Search size={16} /><input className="input" value={query} placeholder="搜索域名" aria-label="搜索缓存域名"
            onChange={event => { setQuery(event.target.value); setPage(0) }} /></label>
        </div>
        {!cacheRows.length ? <div className="empty-state compact"><Database size={22} /><span>{query ? '没有匹配的缓存记录' : '缓存为空'}</span></div>
          : <div className="table-wrap"><table className="data-table">
            <thead><tr><th>域名</th><th>IP 地址</th><th>剩余 TTL</th><th>过期时间</th></tr></thead>
            <tbody>{cacheRows.map(entry => <tr key={entry.result.host}>
              <td className="table-main">{entry.result.host}</td><td className="mono">{entry.result.ips.join(' / ') || '—'}</td>
              <td className="tabular">{entry.result.ttl} 秒</td><td className="tabular">{formatTime(entry.expiresAt, true)}</td>
            </tr>)}</tbody>
          </table></div>}
        {pages > 1 && <div className="pagination"><button type="button" className="icon-button" aria-label="上一页" disabled={current === 0} onClick={() => setPage(current - 1)}><ArrowLeft size={17} /></button>
          <span>{current + 1} / {pages}</span><button type="button" className="icon-button" aria-label="下一页" disabled={current + 1 >= pages} onClick={() => setPage(current + 1)}><ArrowRight size={17} /></button></div>}
      </section>
    </div>
  )
}
