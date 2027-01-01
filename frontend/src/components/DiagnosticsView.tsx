// SPDX-License-Identifier: GPL-3.0-or-later
import { useState } from 'react'
import { Activity, CircleAlert, CircleCheck, Clock3, Database, Globe2, LoaderCircle, ShieldCheck } from 'lucide-react'
import { checkLabel, errorText, formatTime, milliseconds, type Check, type DiagnosticsViewProps } from '../lib/types'

const names: Record<string, string> = {
  listener: '本地代理 / PAC', systemDNS: '系统 DNS', directTLS: '原生直连 TLS', doh: '加密 DNS', selection: 'IP 优选',
}
const tone: Record<Check['status'], string> = { ok: 'positive', warn: 'warning', error: 'negative', skip: 'neutral' }
const hints: Record<string, string> = {
  system_dns_unavailable: '系统 DNS 未返回有效结果',
  system_dns_nonpublic: '系统 DNS 返回非公网地址',
  doh_nonpublic_or_invalid: 'DoH 返回异常地址',
  partial_family_failure: '部分地址族解析失败',
}
export function DiagnosticsView({ status, report, busy, onRun }: DiagnosticsViewProps) {
  const [error, setError] = useState('')
  async function run() {
    if (busy) return
    setError('')
    try { await onRun() } catch (e) { setError(errorText(e)) }
  }
  const checks = report?.checks ?? []
  const probes = (report?.probes ?? []).slice().sort((a, b) => Number(b.ok) - Number(a.ok) || a.scoreMs - b.scoreMs)
  const good = checks.filter(check => check.status === 'ok').length
  const active = checks.filter(check => check.status !== 'skip').length
  const best = probes.find(row => row.ok)
  return (
    <div className="stack">
      <section className="card">
        <div className="card-header">
          <div><h2>连接诊断</h2><p className="muted">逐项检查系统 DNS、原生 TLS、DoH 和本地代理</p></div>
          <span className={'pill ' + (status.running ? 'positive' : 'neutral')}><span className="status-dot" />{status.running ? '代理运行中' : '代理已停止'}</span>
        </div>
        <div className="toolbar">
          <div className="row"><span className="metric-icon tone-green"><Activity size={19} /></span><div><strong>{busy ? '正在诊断本地连接' : report ? '最近一次诊断' : '准备就绪'}</strong>
            <p className="muted" style={{ fontSize: 12 }}>{report ? formatTime(report.generatedAt, true) + ' · ' + report.host : '将直接连接目标站点，不使用远程中继'}</p></div></div>
          <button type="button" className="button primary" onClick={() => { void run() }} disabled={busy}>
            {busy ? <LoaderCircle className="spinner" size={17} /> : <Activity size={17} />} {busy ? '诊断中' : '运行诊断'}
          </button>
        </div>
        {!status.running && <div className="notice"><Globe2 size={17} /><span>代理未启动时仍可检查原生网络，PAC 检查将跳过。</span></div>}
        {busy && <div className="notice accent" role="status"><LoaderCircle className="spinner" size={16} /><span>正在等待 DNS、TCP 与 TLS 的实际结果。诊断可能需要一段时间。</span></div>}
        {error && <div className="notice negative" role="alert"><CircleAlert size={16} /><span>{error}</span></div>}
      </section>
      {!report ? <section className="card"><div className="empty-state" style={{ minHeight: 220 }}><ShieldCheck size={35} /><strong>尚未运行诊断</strong><span>结果会区分原生网络、加密 DNS 与优选端点的问题</span></div></section>
        : <>
          <section className="card">
            <div className="card-header"><div><h2>诊断结果</h2><p className="muted">{report.host} · {good} / {active} 项通过</p></div>
              <span className={'pill ' + tone[report.status]}>{report.status === 'ok' ? <CircleCheck size={14} /> : <CircleAlert size={14} />}{checkLabel[report.status]}</span>
            </div>
            <div className="table-wrap"><table className="data-table">
              <thead><tr><th>检查项目</th><th>状态</th><th>详情</th><th>耗时</th></tr></thead>
              <tbody>{checks.map((check, index) => (
                <tr key={check.id + index}>
                  <td className="table-main">{names[check.id] ?? check.label}</td>
                  <td><span className={'pill ' + tone[check.status]}>{checkLabel[check.status]}</span></td>
                  <td className="muted">{check.detail || '—'}</td>
                  <td className="tabular" style={{ whiteSpace: 'nowrap' }}>{milliseconds(check.durationMs)}</td>
                </tr>
              ))}</tbody>
            </table></div>
            {!checks.length && <div className="empty-state compact"><Activity size={22} /><span>没有检查记录</span></div>}
          </section>
          <div className="grid-2">
            <section className="card">
              <div className="card-header"><div><h2>DNS 结果</h2><p className="muted">加密解析记录</p></div><span className="metric-icon tone-blue"><Database size={18} /></span></div>
              {report.resolve.error ? <div className="notice warning"><CircleAlert size={16} /><span>{report.resolve.error}</span></div> :
                report.resolve.ips.length ? <><div className="detail-list">
                  <div className="detail-row"><span>TTL</span><strong>{report.resolve.ttl} 秒</strong></div>
                  <div className="detail-row"><span>查询耗时</span><strong>{milliseconds(report.resolve.rttMs)}</strong></div>
                  <div className="detail-row"><span>来源</span><strong className="truncate" title={report.resolve.source}>{report.resolve.fromCache ? 'DNS 缓存' : report.resolve.source || '—'}</strong></div>
                </div><div className="row">{report.resolve.ips.map(ip => <span className="pill accent mono" key={ip}>{ip}</span>)}</div></>
                : <div className="empty-state compact"><Database size={22} /><span>无有效 DNS 结果或该项已跳过</span></div>}
              {(report.resolve.suspectedPollution || report.resolve.diagnostic) && <div className="notice warning"><CircleAlert size={16} /><div><strong>{report.resolve.suspectedPollution ? '疑似 DNS 异常' : 'DNS 提示'}</strong><p>{report.resolve.diagnostic.split(',').filter(Boolean).map(value => hints[value] ?? value).join('、') || '启发式检测提示'}，不代表确定存在污染。</p></div></div>}
            </section>
            <section className="card">
              <div className="card-header"><div><h2>可用端点</h2><p className="muted">通过独立 HTTPS 验证</p></div><span className="metric-icon tone-green"><ShieldCheck size={18} /></span></div>
              {best ? <><div className="metric-number">{probes.filter(row => row.ok).length}<small> / {probes.length}</small></div>
                <div className="detail-list">
                  <div className="detail-row"><span>首选 IP</span><strong className="mono">{best.ip}</strong></div>
                  <div className="detail-row"><span>综合分</span><strong>{milliseconds(best.scoreMs)}</strong></div>
                  <div className="detail-row"><span>HTTP 响应</span><strong>{best.httpStatus || '—'}</strong></div>
                </div></> : <div className="empty-state compact"><ShieldCheck size={23} /><span>{probes.length ? '没有通过验证的端点' : 'IP 探测未执行'}</span></div>}
            </section>
          </div>
          {probes.length > 0 && <section className="card">
            <div className="card-header"><div><h2>探测明细</h2><p className="muted">综合分越低越优先，仅通过的端点可用</p></div><Clock3 className="muted" size={17} /></div>
            <div className="table-wrap"><table className="data-table">
              <thead><tr><th>IP 地址</th><th>结果</th><th>TCP</th><th>TLS</th><th>HEAD</th><th>综合分</th></tr></thead>
              <tbody>{probes.map(row => <tr key={row.ip}>
                <td className="mono">{row.ip}</td><td><span className={'pill ' + (row.ok ? 'positive' : 'negative')}>{row.ok ? '通过' : '失败'}</span>
                  {row.error && <span className="table-sub row-error" title={row.error}>{row.error}</span>}</td>
                <td className="tabular">{row.tcpMs ? milliseconds(row.tcpMs) : '—'}</td>
                <td className="tabular">{row.tlsMs ? milliseconds(row.tlsMs) : '—'}</td>
                <td className="tabular">{row.headMs ? milliseconds(row.headMs) : '—'}</td>
                <td className="tabular">{row.ok ? milliseconds(row.scoreMs) : '—'}</td>
              </tr>)}</tbody>
            </table></div>
          </section>}
        </>}
    </div>
  )
}
