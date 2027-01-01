// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState } from 'react'
import { ArrowLeft, ArrowRight, CircleAlert, Globe2, LoaderCircle, Plus, Route, Save, Search, ShieldCheck, Trash2, Undo2 } from 'lucide-react'
import { errorText, modeLabel, type Mode, type Rule, type RoutingViewProps } from '../lib/types'

const modes = ['optimize', 'direct', 'bypass'] as const
const modeTone: Record<Mode, string> = { optimize: 'accent', direct: 'positive', bypass: 'neutral' }
const normalize = (host: string) => host.trim().toLowerCase().replace(/\.$/, '')
function validHost(host: string): boolean {
  return host.length <= 253 && host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
    && ['github.com', 'githubusercontent.com', 'githubassets.com'].some(zone => host === zone || host.endsWith('.' + zone))
}

export function RoutingView({ config, busy, onSave }: RoutingViewProps) {
  const [rules, setRules] = useState<Rule[]>(() => config.rules.map(rule => ({ ...rule })))
  const [host, setHost] = useState('')
  const [newMode, setNewMode] = useState<Mode>('optimize')
  const [filter, setFilter] = useState<Mode | 'all'>('all')
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(0)
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  useEffect(() => { setRules(config.rules.map(rule => ({ ...rule }))); setError('') }, [config.rules])
  const locked = busy || saving
  const dirty = JSON.stringify(rules) !== JSON.stringify(config.rules)
  const filtered = rules.filter(rule => (filter === 'all' || rule.mode === filter) && rule.host.includes(query.trim().toLowerCase()))
  const pageCount = Math.max(1, Math.ceil(filtered.length / 12))
  const currentPage = Math.min(page, pageCount - 1)
  const visible = filtered.slice(currentPage * 12, currentPage * 12 + 12)

  function add() {
    const value = normalize(host)
    if (!validHost(value)) { setError('请输入有效的 GitHub 域名，不含协议、端口、通配符或路径'); return }
    if (rules.some(rule => rule.host === value)) { setError('该域名的规则已存在'); return }
    if (rules.length >= 256) { setError('最多支持 256 条规则'); return }
    setRules(previous => [...previous, { host: value, mode: newMode }])
    setHost(''); setFilter('all'); setQuery(''); setPage(Math.floor(rules.length / 12)); setError('')
  }
  async function save() {
    if (!dirty || locked) return
    setSaving(true); setError('')
    try { await onSave({ ...config, rules: rules.map(rule => ({ ...rule })) }) }
    catch (e) { setError(errorText(e)) }
    finally { setSaving(false) }
  }
  function discard() {
    setRules(config.rules.map(rule => ({ ...rule })))
    setPage(0); setError('')
  }
  return (
    <div className="stack">
      <div className="grid-3">
        <section className="card metric-card">
          <div className="metric-top"><span>优化</span><span className="metric-icon tone-blue"><Route size={18} /></span></div>
          <div className="metric-number">{rules.filter(rule => rule.mode === 'optimize').length}</div>
          <p>加密 DNS 与可用 IP 选择</p>
        </section>
        <section className="card metric-card">
          <div className="metric-top"><span>直连</span><span className="metric-icon tone-green"><Globe2 size={18} /></span></div>
          <div className="metric-number">{rules.filter(rule => rule.mode === 'direct').length}</div>
          <p>使用系统 DNS，保留原始连接</p>
        </section>
        <section className="card metric-card">
          <div className="metric-top"><span>绕过</span><span className="metric-icon tone-gray"><ShieldCheck size={18} /></span></div>
          <div className="metric-number">{rules.filter(rule => rule.mode === 'bypass').length}</div>
          <p>不做 DNS 或 IP 优化</p>
        </section>
      </div>
      <section className="card">
        <div className="card-header">
          <div><h2>域名规则</h2><p className="muted">仅匹配完整域名，未匹配的请求不会被优化</p></div>
          <span className={'pill ' + (dirty ? 'warning' : 'neutral')}>{dirty ? '有未保存的更改' : rules.length + ' 条规则'}</span>
        </div>
        <form className="toolbar" onSubmit={event => { event.preventDefault(); if (!locked) add() }}>
          <label className="field" style={{ flex: '1 1 220px' }}>
            <span className="field-label">添加域名</span>
            <input className="input mono" value={host} disabled={locked} placeholder="api.github.com" aria-label="添加域名"
              onChange={event => { setHost(event.target.value); setError('') }} />
          </label>
          <label className="field" style={{ flex: '0 1 128px' }}><span className="field-label">连接方式</span>
            <select className="select" value={newMode} disabled={locked} onChange={event => setNewMode(event.target.value as Mode)}>
              {modes.map(mode => <option key={mode} value={mode}>{modeLabel[mode]}</option>)}
            </select>
          </label>
          <button className="button primary" type="submit" disabled={locked || !host.trim()} style={{ alignSelf: 'flex-end' }}><Plus size={16} /> 添加</button>
        </form>
        {error && <div className="notice negative" role="alert"><CircleAlert size={16} /><span>{error}</span></div>}
        <div className="divider" />
        <div className="toolbar" style={{ marginBottom: 12 }}>
          <div className="segment-control" role="group" aria-label="按连接方式筛选">
            {(['all', ...modes] as const).map(mode => (
              <button type="button" className={'segment' + (filter === mode ? ' active' : '')} aria-pressed={filter === mode} key={mode}
                onClick={() => { setFilter(mode); setPage(0) }}>{mode === 'all' ? '全部' : modeLabel[mode]}</button>
            ))}
          </div>
          <label className="search-field" style={{ flex: '0 1 200px' }}><Search size={15} />
            <input className="input" placeholder="搜索域名" aria-label="搜索规则" value={query} onChange={event => { setQuery(event.target.value); setPage(0) }} />
          </label>
        </div>
        {visible.length ? <div className="table-wrap"><table className="data-table">
          <thead><tr><th>域名</th><th>连接方式</th><th>操作</th></tr></thead>
          <tbody>{visible.map(rule => (
            <tr key={rule.host}>
              <td><div className="table-main mono">{rule.host}</div><span className={'pill ' + modeTone[rule.mode]} style={{ marginTop: 4 }}>{modeLabel[rule.mode]}</span></td>
              <td><select className="select" style={{ width: 112 }} value={rule.mode} aria-label={rule.host + ' 连接方式'} disabled={locked}
                onChange={event => { const mode = event.target.value as Mode; setRules(previous => previous.map(item => item.host === rule.host ? { ...item, mode } : item)); setError('') }}>
                {modes.map(mode => <option value={mode} key={mode}>{modeLabel[mode]}</option>)}
              </select></td>
              <td><button type="button" className="icon-button" aria-label={'删除 ' + rule.host} title="删除规则" disabled={locked}
                onClick={() => { setRules(previous => previous.filter(item => item.host !== rule.host)); setError('') }}><Trash2 size={16} /></button></td>
            </tr>
          ))}</tbody>
        </table></div> : <div className="empty-state"><Route size={27} /><strong>没有匹配的规则</strong><span>更改筛选条件或添加域名</span></div>}
        {pageCount > 1 && <div className="pagination">
          <button type="button" className="icon-button" aria-label="上一页" disabled={!currentPage} onClick={() => setPage(currentPage - 1)}><ArrowLeft size={17} /></button>
          <span>{currentPage + 1} / {pageCount}</span>
          <button type="button" className="icon-button" aria-label="下一页" disabled={currentPage + 1 >= pageCount} onClick={() => setPage(currentPage + 1)}><ArrowRight size={17} /></button>
        </div>}
        <div className="card-foot">
          <span className="muted">{dirty ? '保存后应用新规则，现有连接可能结束' : '更改已保存'}</span>
          <div className="inline-actions">
            <button type="button" className="button secondary" disabled={locked || !dirty} onClick={discard}><Undo2 size={15} /> 撤销更改</button>
            <button type="button" className="button primary" disabled={locked || !dirty} onClick={() => { void save() }}>
              {saving ? <LoaderCircle size={16} className="spinner" /> : <Save size={16} />} 保存规则
            </button>
          </div>
        </div>
      </section>
      <div className="notice accent"><ShieldCheck size={17} /><span>PAC 仅将优化域名交给本地代理。直连与绕过模式均使用系统网络；关闭 IP 优选时，优化域名也会使用系统 DNS。</span></div>
    </div>
  )
}
