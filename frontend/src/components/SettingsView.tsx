// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState } from 'react'
import { CircleAlert, Database, Gauge, Laptop, LoaderCircle, Moon, Power, RotateCcw, Save, ShieldAlert, Sun, Undo2 } from 'lucide-react'
import { errorText, levelLabel, type Config, type LogLevel, type SettingsViewProps, type Theme } from '../lib/types'

const copy = (config: Config): Config => ({ ...config, rules: config.rules.map(rule => ({ ...rule })), fallbackDoh: [...config.fallbackDoh] })
type NumberKey = 'minTtl' | 'maxTtl' | 'cacheLimit' | 'concurrency' | 'probeTimeoutMs' | 'refreshSeconds' | 'failureThreshold'
const fields: Record<NumberKey, { label: string; min: number; max: number; hint: string }> = {
  minTtl: { label: '最短 TTL（秒）', min: 1, max: 86400, hint: '至少 1 秒' },
  maxTtl: { label: '最长 TTL（秒）', min: 1, max: 86400, hint: '最多 86400 秒，且不小于最短 TTL' },
  cacheLimit: { label: '缓存条目上限', min: 1, max: 8192, hint: '1–8192 条' },
  concurrency: { label: '并发探测数', min: 1, max: 16, hint: '1–16 个端点' },
  probeTimeoutMs: { label: '单次探测超时（毫秒）', min: 100, max: 30000, hint: '100–30000 ms' },
  refreshSeconds: { label: '刷新间隔（秒）', min: 10, max: 86400, hint: '10–86400 秒' },
  failureThreshold: { label: '连续失败阈值', min: 1, max: 32, hint: '1–32 次' },
}
function validate(config: Config): string {
  const addr = config.listenAddr.match(/^(127(?:\.\d{1,3}){3}|\[[0-9A-Fa-f:.]+\]):([1-9]\d{0,4})$/)
  if (!addr || Number(addr[2]) > 65535) return '监听地址必须为数字回环地址与有效端口'
  if (addr[1].startsWith('127.')) {
    if (addr[1].split('.').some(part => Number(part) > 255 || String(Number(part)) !== part)) return 'IPv4 回环地址无效'
  } else {
    try { if (new URL('http://' + config.listenAddr).hostname !== '[::1]') return 'IPv6 监听地址必须为回环地址' }
    catch { return 'IPv6 回环地址无效' }
  }
  const urls = [config.dohUrl, ...config.fallbackDoh]
  if (config.fallbackDoh.length > 4 || new Set(urls).size !== urls.length) return '备用 DoH 地址最多四个，且不得重复'
  if (urls.some(value => {
    try { const url = new URL(value); return url.protocol !== 'https:' || !url.hostname || !!url.username || !!url.password || !!url.search || !!url.hash }
    catch { return true }
  })) return 'DoH 地址必须为无凭据、查询参数或片段的 HTTPS URL'
  for (const key of Object.keys(fields) as NumberKey[]) {
    const { label, min, max } = fields[key], value = config[key]
    if (!Number.isInteger(value) || value < min || value > max) return label + '超出允许范围'
  }
  if (config.minTtl > config.maxTtl) return '最长 TTL 不得小于最短 TTL'
  return ''
}
function Toggle({ label, hint, checked, disabled, onChange }: {
  label: string; hint: string; checked: boolean; disabled: boolean; onChange: () => void
}) {
  return <div className="setting-row"><div><strong>{label}</strong><p className="muted">{hint}</p></div>
    <button type="button" role="switch" aria-label={label} aria-checked={checked} className="switch" disabled={disabled} onClick={onChange}><span /></button>
  </div>
}
const themes = [{ value: 'system', label: '跟随系统', icon: Laptop }, { value: 'light', label: '浅色', icon: Sun }, { value: 'dark', label: '深色', icon: Moon }] as const

export function SettingsView({ config, busy, onSave, onReset }: SettingsViewProps) {
  const [draft, setDraft] = useState<Config>(() => copy(config))
  const [pending, setPending] = useState<'save' | 'reset' | null>(null)
  const [confirming, setConfirming] = useState(false)
  const [error, setError] = useState('')
  useEffect(() => { setDraft(copy(config)); setError('') }, [config])
  const locked = busy || pending !== null
  const dirty = JSON.stringify(draft) !== JSON.stringify(config)
  function change<K extends keyof Config>(key: K, value: Config[K]) {
    setDraft(old => ({ ...old, [key]: value })); setError('')
  }
  function discard() { setDraft(copy(config)); setError('') }
  function numberField(key: NumberKey) {
    const field = fields[key], value = draft[key]
    return <label className="field" key={key}><span className="field-label">{field.label}</span>
      <input className="input tabular" type="number" min={field.min} max={field.max} step={1} value={Number.isFinite(value) ? value : ''}
        disabled={locked} onChange={event => change(key, event.target.value === '' ? Number.NaN : Number(event.target.value))} />
      <span className="field-hint">{field.hint}</span>
    </label>
  }
  async function save() {
    if (locked || !dirty) return
    const next = { ...copy(draft), listenAddr: draft.listenAddr.trim(), dohUrl: draft.dohUrl.trim(),
      fallbackDoh: draft.fallbackDoh.map(value => value.trim()).filter(Boolean), rules: config.rules.map(rule => ({ ...rule })) }
    const invalid = validate(next)
    if (invalid) { setError(invalid); return }
    setPending('save'); setError('')
    try { await onSave(next); setDraft(copy(next)) }
    catch (e) { setError(errorText(e)) }
    finally { setPending(null) }
  }
  async function reset() {
    if (locked) return
    setPending('reset'); setError('')
    try { const result = await onReset(); setDraft(copy(result)); setConfirming(false) }
    catch (e) { setError(errorText(e)) }
    finally { setPending(null) }
  }
  return (
    <div className="stack">
      <section className="card">
        <div className="toolbar">
          <div><h2>应用偏好</h2><p className="muted" style={{ fontSize: 12, marginTop: 4 }}>{dirty ? '保存后生效，正在运行的连接可能结束' : '当前设置已保存'}</p></div>
          <div className="inline-actions">
            <button type="button" className="button secondary" disabled={locked || !dirty} onClick={discard}><Undo2 size={15} /> 撤销更改</button>
            <button type="button" className="button primary" disabled={!dirty || locked} onClick={() => { void save() }}>
              {pending === 'save' ? <LoaderCircle size={16} className="spinner" /> : <Save size={16} />} 保存设置
            </button>
          </div>
        </div>
        {error && <div className="notice negative" role="alert"><CircleAlert size={16} /><span>{error}</span></div>}
      </section>

      <section className="card">
        <div className="card-header"><div><h2>代理监听</h2><p className="muted">仅支持本机回环地址，不向局域网开放</p></div><span className="metric-icon tone-blue"><Power size={18} /></span></div>
        <label className="field"><span className="field-label">监听地址</span>
          <input className="input mono" style={{ maxWidth: 340 }} value={draft.listenAddr} disabled={locked} placeholder="127.0.0.1:17890"
            onChange={event => change('listenAddr', event.target.value)} />
          <span className="field-hint">例如 127.0.0.1:17890 或 [::1]:17890</span>
        </label>
      </section>

      <section className="card">
        <div className="card-header"><div><h2>加密 DNS</h2><p className="muted">主 DoH 服务、备用端点与内存缓存</p></div><span className="metric-icon tone-indigo"><Database size={18} /></span></div>
        <div className="form-grid">
          <label className="field full"><span className="field-label">主 DoH 地址</span>
            <input className="input mono" type="url" value={draft.dohUrl} disabled={locked} onChange={event => change('dohUrl', event.target.value)} />
          </label>
          <label className="field full"><span className="field-label">备用 DoH 地址（每行一个）</span>
            <textarea className="textarea mono" rows={3} value={draft.fallbackDoh.join('\n')} disabled={locked} placeholder="https://dns.google/resolve"
              onChange={event => change('fallbackDoh', event.target.value.split('\n'))} />
            <span className="field-hint">最多四个备用端点，需支持 DNS JSON API</span>
          </label>
          {numberField('minTtl')}{numberField('maxTtl')}{numberField('cacheLimit')}
        </div>
      </section>

      <section className="card">
        <div className="card-header"><div><h2>网络优化</h2><p className="muted">调整优选探测与自动故障回退</p></div><span className="metric-icon tone-green"><Gauge size={18} /></span></div>
        <Toggle label="IP 优选" hint="验证 HTTPS 端点并选择健康地址；关闭后使用系统 DNS" checked={draft.preferIp} disabled={locked}
          onChange={() => change('preferIp', !draft.preferIp)} />
        <Toggle label="自动故障回退" hint="优选 TCP 拨号失败时回退到系统 DNS，不关闭 TLS 证书校验" checked={draft.autoFallback} disabled={locked}
          onChange={() => change('autoFallback', !draft.autoFallback)} />
        <div className="divider" />
        <div className="form-grid">{numberField('concurrency')}{numberField('probeTimeoutMs')}{numberField('refreshSeconds')}{numberField('failureThreshold')}</div>
      </section>

      <section className="card">
        <div className="card-header"><div><h2>TLS 中间人与 SNI</h2><p className="muted">在本机终结 GitHub HTTPS，并以不带 SNI 的上游 TLS 连接</p></div><span className="metric-icon tone-orange"><ShieldAlert size={18} /></span></div>
        <Toggle label="本地 TLS 中间人" hint="仅处理规则中非绕过域名的 443 端口；上游仍执行证书链和主机名校验" checked={draft.tlsMitm} disabled={locked}
          onChange={() => change('tlsMitm', !draft.tlsMitm)} />
        {draft.tlsMitm && <div className="notice warning" role="alert"><CircleAlert size={16} /><span>启用后，经代理访问的 GitHub HTTPS 会由本地 CA 签发证书。保存后请在「接入配置」信任本地 CA 并导入到浏览器信任库，否则客户端会报证书错误。</span></div>}
      </section>

      <section className="card">
        <div className="card-header"><div><h2>外观</h2><p className="muted">主题将在保存设置后应用</p></div><span className="metric-icon tone-purple"><Sun size={18} /></span></div>
        <div className="segment-control" role="group" aria-label="应用主题">
          {themes.map(({ value, label, icon: Icon }) => <button type="button" key={value} disabled={locked}
            className={'segment' + (draft.theme === value ? ' active' : '')} aria-pressed={draft.theme === value}
            onClick={() => change('theme', value as Theme)}><Icon size={15} /> {label}</button>)}
        </div>
      </section>

      <section className="card">
        <div className="card-header"><div><h2>运行偏好</h2><p className="muted">窗口启动行为和本地日志</p></div><span className="metric-icon tone-gray"><Laptop size={18} /></span></div>
        <Toggle label="登录时启动偏好" hint="仅保存此偏好，当前版本不自动注册系统启动项" checked={draft.launchAtLogin} disabled={locked}
          onChange={() => change('launchAtLogin', !draft.launchAtLogin)} />
        <Toggle label="启动时最小化" hint="下次打开桌面应用时生效" checked={draft.startMinimized} disabled={locked}
          onChange={() => change('startMinimized', !draft.startMinimized)} />
        <div className="setting-row">
          <div><strong>日志级别</strong><p className="muted">只记录不低于所选级别的本地事件</p></div>
          <select className="select" aria-label="日志级别" value={draft.logLevel} disabled={locked} style={{ width: 120 }}
            onChange={event => change('logLevel', event.target.value as LogLevel)}>
            {(Object.keys(levelLabel) as LogLevel[]).map(level => <option key={level} value={level}>{levelLabel[level]}</option>)}
          </select>
        </div>
      </section>

      <section className="card">
        <div className="card-header"><div><h2>恢复默认配置</h2><p className="muted">重新加载默认代理参数、域名规则与外观</p></div>
          <button type="button" className="button danger" disabled={locked || confirming} onClick={() => setConfirming(true)}><RotateCcw size={16} /> 恢复默认</button>
        </div>
        {confirming && <div className="notice warning" role="alert"><CircleAlert size={17} /><div>
          <strong>恢复全部默认配置？</strong><p>当前设置、域名规则与未保存的修改将被替换。</p>
          <div className="inline-actions" style={{ marginTop: 9 }}>
            <button type="button" className="button secondary small" disabled={locked} onClick={() => setConfirming(false)}>取消</button>
            <button type="button" className="button danger small" disabled={locked} onClick={() => { void reset() }}>
              {pending === 'reset' && <LoaderCircle size={14} className="spinner" />} 确认恢复
            </button>
          </div>
          {error && <p className="color-negative" role="alert">{error}</p>}
        </div></div>}
      </section>
    </div>
  )
}
