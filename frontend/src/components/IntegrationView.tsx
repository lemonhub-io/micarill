// SPDX-License-Identifier: GPL-3.0-or-later
import { useEffect, useState, type ReactNode } from 'react'
import { Braces, Cable, Check, CircleAlert, Copy, GitBranch, Globe2, ShieldAlert, ShieldCheck, Terminal } from 'lucide-react'
import { errorText, type IntegrationViewProps } from '../lib/types'

type ClipboardRuntime = Window & { runtime?: { ClipboardSetText?: (text: string) => Promise<boolean> } }
async function copyToClipboard(text: string) {
  const runtime = (window as ClipboardRuntime).runtime
  if (runtime?.ClipboardSetText) {
    try { if (await runtime.ClipboardSetText(text)) return } catch { /* Try the web clipboard below. */ }
  }
  if (navigator.clipboard?.writeText) {
    try { await navigator.clipboard.writeText(text); return } catch { /* WebView permission may be unavailable. */ }
  }
  const focus = document.activeElement instanceof HTMLElement ? document.activeElement : null
  const field = document.createElement('textarea')
  field.value = text; field.readOnly = true
  field.style.position = 'fixed'; field.style.opacity = '0'; field.style.pointerEvents = 'none'
  document.body.appendChild(field); field.focus(); field.select()
  try { if (!document.execCommand('copy')) throw new Error('无法访问剪贴板，请手动选择并复制文本') }
  finally { field.remove(); focus?.focus() }
}

interface CopyBlockProps {
  id: string
  title: string
  text: string
  copied: string
  onCopy: (id: string, text: string) => void
  children?: ReactNode
}
function CopyBlock({ id, title, text, copied, onCopy, children }: CopyBlockProps) {
  return (
    <div className="stack" style={{ gap: 8 }}>
      <div className="toolbar">
        <h3>{title}</h3>
        <button className="button secondary small" type="button" aria-label={'复制' + title} disabled={!text.trim()}
          onClick={() => onCopy(id, text)}>
          {copied === id ? <Check size={14} className="color-positive" /> : <Copy size={14} />}
          {copied === id ? '已复制' : '复制'}
        </button>
      </div>
      <pre className="code-block" style={{ maxHeight: 235 }}><code>{text.trim() ? text : '没有适用的配置命令'}</code></pre>
      {children}
    </div>
  )
}

export function IntegrationView({ status, snippets }: IntegrationViewProps) {
  const [terminal, setTerminal] = useState<'shell' | 'powershell'>('shell')
  const [caOS, setCaOS] = useState<'linux' | 'mac' | 'win'>('linux')
  const [copied, setCopied] = useState('')
  const [error, setError] = useState('')
  const [showPAC, setShowPAC] = useState(false)
  useEffect(() => {
    if (!copied) return
    const timer = window.setTimeout(() => setCopied(''), 2200)
    return () => window.clearTimeout(timer)
  }, [copied])
  function copy(id: string, text: string) {
    setError('')
    void copyToClipboard(text).then(() => setCopied(id)).catch(e => setError(errorText(e)))
  }
  const cmd = terminal === 'shell' ? snippets.shell : snippets.powerShell
  const undo = terminal === 'shell' ? snippets.shellUndo : snippets.powerShellUndo
  const caCommand = caOS === 'linux' ? snippets.mitmTrustLinux : caOS === 'mac' ? snippets.mitmTrustMac : snippets.mitmTrustWin
  return (
    <div className="stack">
      <section className="card">
        <div className="card-header"><div><h2>本地代理地址</h2><p className="muted">仅供当前设备上的应用连接</p></div>
          <span className={'pill ' + (status.running ? 'positive' : 'neutral')}><span className="status-dot" />{status.running ? '可接入' : '已停止'}</span></div>
        <div className="toolbar" style={{ background: 'var(--surface)', borderRadius: 10, padding: 12 }}>
          <span className="row mono" style={{ overflowWrap: 'anywhere' }}><Cable size={17} /> {snippets.proxyUrl}</span>
          <button type="button" className="button secondary small" aria-label="复制代理地址" onClick={() => copy('proxy', snippets.proxyUrl)}>
            {copied === 'proxy' ? <Check size={15} className="color-positive" /> : <Copy size={15} />}{copied === 'proxy' ? '已复制' : '复制地址'}
          </button>
        </div>
        {!status.running && <div className="notice warning"><CircleAlert size={16} /><span>请先在概览启动代理。停止代理之前，请还原客户端原有设置。</span></div>}
        {error && <div className="notice negative" role="alert"><CircleAlert size={16} /><span>{error}</span></div>}
        <span className="muted" role="status" style={{ fontSize: 11 }}>{copied ? '已复制到剪贴板' : '命令仅供复制，不会自动修改系统设置'}</span>
      </section>

      {snippets.tlsMitm && <section className="card">
        <div className="card-header"><div><h2>TLS 中间人 CA</h2><p className="muted">开启本地 TLS 终结后，客户端必须信任此 CA 才能访问 GitHub HTTPS</p></div><span className="metric-icon tone-orange"><ShieldAlert size={18} /></span></div>
        <div className="notice warning" role="alert"><CircleAlert size={16} /><span>MicaRill 仅对规则中非绕过的 GitHub 域名 443 端口终结 TLS，并以不带 SNI 的上游连接访问 GitHub。请妥善保管私钥文件，不要分享。</span></div>
        <div className="toolbar" style={{ background: 'var(--surface)', borderRadius: 10, padding: 12 }}>
          <span className="row mono" style={{ overflowWrap: 'anywhere' }}><ShieldAlert size={17} /> {snippets.mitmCaPath}</span>
          <button type="button" className="button secondary small" aria-label="复制 CA 路径" onClick={() => copy('mitm-path', snippets.mitmCaPath)}>
            {copied === 'mitm-path' ? <Check size={15} className="color-positive" /> : <Copy size={15} />}{copied === 'mitm-path' ? '已复制' : '复制路径'}
          </button>
        </div>
        <div className="segment-control" role="group" aria-label="选择 CA 信任方式" style={{ marginBottom: 13 }}>
          {([['linux', 'Linux'], ['mac', 'macOS'], ['win', 'Windows']] as const).map(([value, label]) => (
            <button type="button" key={value} className={'segment' + (caOS === value ? ' active' : '')} aria-pressed={caOS === value}
              onClick={() => setCaOS(value)}>{label}</button>
          ))}
        </div>
        <CopyBlock id={'mitm-' + caOS} title="信任本地 CA" text={caCommand} copied={copied} onCopy={copy}>
          <p className="muted" style={{ fontSize: 12 }}>Firefox 等使用独立证书库的客户端可能需要在浏览器设置中手动导入同一 CA 证书。移除信任后请重启相关客户端。</p>
        </CopyBlock>
      </section>}

      <section className="card">
        <div className="card-header"><div><h2>浏览器</h2><p className="muted">推荐使用 PAC，仅接管精确匹配的优化域名</p></div><span className="metric-icon tone-blue"><Globe2 size={18} /></span></div>
        <CopyBlock id="pac-url" title="PAC URL" text={snippets.browserPacUrl} copied={copied} onCopy={copy}>
          <p className="muted" style={{ fontSize: 12 }}>在浏览器或系统网络设置中选择自动代理配置，粘贴该 URL。其他域名保持 DIRECT。</p>
        </CopyBlock>
        <div className="divider" />
        <CopyBlock id="manual" title="手动代理" text={snippets.browserManual} copied={copied} onCopy={copy}>
          <p className="muted" style={{ fontSize: 12 }}>若客户端不支持 PAC，可手动设置 HTTP 与 HTTPS 代理。非优化域名会正常透传。</p>
        </CopyBlock>
        <div className="card-foot"><span className="muted">PAC 由本地服务实时生成</span>
          <button type="button" className="button ghost small" aria-expanded={showPAC} onClick={() => setShowPAC(value => !value)}>{showPAC ? '收起 PAC' : '查看 PAC'}</button>
        </div>
        {showPAC && <CopyBlock id="pac" title="PAC 脚本" text={snippets.pac} copied={copied} onCopy={copy} />}
      </section>

      <section className="card">
        <div className="card-header"><div><h2>Git CLI 与 Git LFS</h2><p className="muted">HTTPS 仓库可通过 URL 范围的 Git 代理配置接入</p></div><span className="metric-icon tone-indigo"><GitBranch size={18} /></span></div>
        <CopyBlock id="git" title="Git CLI" text={snippets.gitCli} copied={copied} onCopy={copy}>
          <p className="muted" style={{ fontSize: 12 }}>先检查既有 Git 配置，再执行适用的命令。SSH 远程地址不使用 HTTP 代理。</p>
        </CopyBlock>
        <div className="divider" />
        <CopyBlock id="lfs" title="Git LFS" text={snippets.gitLfs} copied={copied} onCopy={copy}>
          <p className="muted" style={{ fontSize: 12 }}>Git LFS 使用 Git 的 HTTP 代理配置，仓库级覆盖项可能优先。可用 <code className="mono">git lfs env</code> 检查实际配置。</p>
        </CopyBlock>
      </section>

      <section className="card">
        <div className="card-header"><div><h2>终端与 GitHub API</h2><p className="muted">临时设置当前终端进程的代理环境变量</p></div><span className="metric-icon tone-gray"><Terminal size={18} /></span></div>
        <div className="segment-control" role="group" aria-label="选择终端" style={{ marginBottom: 13 }}>
          <button type="button" className={'segment' + (terminal === 'shell' ? ' active' : '')} aria-pressed={terminal === 'shell'} onClick={() => setTerminal('shell')}>Shell</button>
          <button type="button" className={'segment' + (terminal === 'powershell' ? ' active' : '')} aria-pressed={terminal === 'powershell'} onClick={() => setTerminal('powershell')}>PowerShell</button>
        </div>
        <CopyBlock id={terminal} title={terminal === 'shell' ? 'Shell 环境变量' : 'PowerShell 环境变量'} text={cmd} copied={copied} onCopy={copy} />
        <div className="divider" />
        <CopyBlock id="api" title="GitHub API" text={(terminal === 'powershell' ? 'curl.exe' : 'curl') + ' --proxy "' + snippets.proxyUrl + '" https://api.github.com/rate_limit'} copied={copied} onCopy={copy}>
          <p className="muted" style={{ fontSize: 12 }}><Braces size={14} /> 仅为本次请求显式指定代理，也可使用支持 HTTP 代理的 API 客户端。</p>
        </CopyBlock>
      </section>

      <section className="card">
        <div className="card-header"><div><h2>恢复直连</h2><p className="muted">停止服务前取消相关客户端代理设置</p></div><span className="metric-icon tone-orange"><ShieldCheck size={18} /></span></div>
        <div className="notice warning" style={{ margin: '0 0 15px' }}><CircleAlert size={16} /><span>以下命令会移除对应配置，不能恢复之前的代理值。如果原本已有代理，请先记录并手动恢复原值。</span></div>
        <CopyBlock id="git-undo" title="移除 Git 代理" text={snippets.gitUndo} copied={copied} onCopy={copy} />
        <div className="divider" />
        <CopyBlock id={terminal + '-undo'} title="清除终端代理" text={undo} copied={copied} onCopy={copy} />
        <p className="muted" style={{ fontSize: 12, marginTop: 12 }}>浏览器中移除 PAC URL 或恢复原来的自动 / 手动代理设置。</p>
      </section>
    </div>
  )
}
