// SPDX-License-Identifier: GPL-3.0-or-later
import { useState } from 'react'
import { ArrowLeft, ArrowRight, CircleAlert, ClipboardList, LoaderCircle, RefreshCw, Search, Trash2 } from 'lucide-react'
import { errorText, formatTime, levelLabel, milliseconds, modeLabel, type LogLevel, type LogsViewProps, type Mode } from '../lib/types'

const levels = ['debug', 'info', 'warn', 'error'] as const
const levelTone: Record<LogLevel, string> = { debug: 'neutral', info: 'accent', warn: 'warning', error: 'negative' }
export function LogsView({ logs, busy, onClear, onRefresh }: LogsViewProps) {
  const [filter, setFilter] = useState<LogLevel | 'all'>('all')
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(0)
  const [pending, setPending] = useState<'refresh' | 'clear' | null>(null)
  const [confirming, setConfirming] = useState(false)
  const [error, setError] = useState('')
  const locked = busy || pending !== null
  const term = query.trim().toLowerCase()
  const filtered = logs.filter(log => (filter === 'all' || log.level === filter)
    && (!term || (log.host + ' ' + log.message + ' ' + log.mode).toLowerCase().includes(term)))
  const pages = Math.max(1, Math.ceil(filtered.length / 15))
  const current = Math.min(page, pages - 1)
  const rows = filtered.slice(current * 15, current * 15 + 15)
  async function action(kind: 'refresh' | 'clear') {
    if (locked) return
    setPending(kind); setError('')
    try {
      if (kind === 'clear') { await onClear(); setPage(0); setConfirming(false) }
      else await onRefresh()
    } catch (e) { setError(errorText(e)) }
    finally { setPending(null) }
  }
  return (
    <div className="stack">
      <section className="card">
        <div className="card-header">
          <div><h2>近期运行记录</h2><p className="muted">仅保留本机最近 500 条事件，不记录请求内容和 URL 查询参数</p></div>
          <span className="metric-icon tone-orange"><ClipboardList size={19} /></span>
        </div>
        <div className="toolbar">
          <div className="row">
            <span className="pill neutral">{logs.length} 条记录</span>
            {logs.some(log => log.level === 'warn') && <span className="pill warning">{logs.filter(log => log.level === 'warn').length} 条警告</span>}
            {logs.some(log => log.level === 'error') && <span className="pill negative">{logs.filter(log => log.level === 'error').length} 条错误</span>}
          </div>
          <div className="inline-actions">
            <button type="button" className="button secondary small" disabled={locked} onClick={() => { void action('refresh') }}>
              {pending === 'refresh' ? <LoaderCircle size={15} className="spinner" /> : <RefreshCw size={15} />} 刷新
            </button>
            <button type="button" className="button danger small" disabled={locked || !logs.length} onClick={() => setConfirming(true)}><Trash2 size={15} /> 清空日志</button>
          </div>
        </div>
        {confirming && <div className="notice warning" role="alert">
          <CircleAlert size={17} /><div><strong>清空所有当前日志？</strong><p>此操作不会影响代理或 DNS 缓存。</p>
            <div className="inline-actions" style={{ marginTop: 9 }}>
              <button type="button" className="button secondary small" disabled={locked} onClick={() => setConfirming(false)}>取消</button>
              <button type="button" className="button danger small" disabled={locked} onClick={() => { void action('clear') }}>
                {pending === 'clear' && <LoaderCircle className="spinner" size={14} />} 确认清空
              </button>
            </div>
          </div>
        </div>}
        {error && <div className="notice negative" role="alert"><CircleAlert size={16} /><span>{error}</span></div>}
      </section>

      <section className="card">
        <div className="toolbar" style={{ marginBottom: 13 }}>
          <div className="segment-control" role="group" aria-label="日志级别">
            {(['all', ...levels] as const).map(level => <button type="button" key={level}
              className={'segment' + (filter === level ? ' active' : '')} aria-pressed={filter === level}
              onClick={() => { setFilter(level); setPage(0) }}>{level === 'all' ? '全部' : levelLabel[level]}</button>)}
          </div>
          <label className="search-field" style={{ flex: '0 1 220px' }}><Search size={16} />
            <input className="input" aria-label="搜索日志" placeholder="搜索域名或消息" value={query} onChange={event => { setQuery(event.target.value); setPage(0) }} />
          </label>
        </div>
        {rows.length ? <div className="table-wrap"><table className="data-table">
          <thead><tr><th>时间</th><th>级别</th><th>域名 / 模式</th><th>消息</th><th>耗时</th></tr></thead>
          <tbody>{rows.map((log, index) => (
            <tr key={log.time + ':' + (current * 15 + index)}>
              <td className="tabular" style={{ whiteSpace: 'nowrap' }}>{formatTime(log.time, true)}</td>
              <td><span className={'pill ' + (levelTone[log.level] ?? 'neutral')}>{levelLabel[log.level] ?? log.level}</span></td>
              <td><div className="table-main">{log.host || '本地服务'}</div>{log.host && <span className="table-sub">{modeLabel[log.mode as Mode] ?? (log.mode || '—')}</span>}</td>
              <td style={{ minWidth: 135, overflowWrap: 'anywhere' }}>{log.message}</td>
              <td className="tabular" style={{ whiteSpace: 'nowrap' }}>{milliseconds(log.durationMs)}</td>
            </tr>
          ))}</tbody>
        </table></div> : <div className="empty-state" style={{ minHeight: 180 }}><ClipboardList size={29} /><strong>{logs.length ? '没有匹配的日志' : '暂无运行记录'}</strong>
          <span>{logs.length ? '尝试其他筛选条件' : '后续连接事件将在此显示'}</span></div>}
        <div className="card-foot">
          <span className="muted">显示 {filtered.length} / {logs.length} 条</span>
          {pages > 1 && <div className="pagination" style={{ padding: 0 }}>
            <button type="button" className="icon-button" aria-label="上一页" disabled={!current} onClick={() => setPage(current - 1)}><ArrowLeft size={17} /></button>
            <span>{current + 1} / {pages}</span>
            <button type="button" className="icon-button" aria-label="下一页" disabled={current + 1 >= pages} onClick={() => setPage(current + 1)}><ArrowRight size={17} /></button>
          </div>}
        </div>
      </section>
    </div>
  )
}
