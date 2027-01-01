// SPDX-License-Identifier: GPL-3.0-or-later
import type {
  Backend, CacheEntry, CacheStats, Config, Health, IntegrationSnippets,
  LogEntry, Mode, ProbeReport, Report, ResolveResult, Result, Status,
} from './types'

type BridgeWindow = Window & { go?: { main?: { App?: Partial<Backend> } } }
const bridge = (): Partial<Backend> | undefined => (window as BridgeWindow).go?.main?.App
export const isPreview = (): boolean => !bridge()
const array = <T>(value: T[] | null | undefined): T[] => Array.isArray(value) ? value : []
const clone = <T>(value: T): T => JSON.parse(JSON.stringify(value)) as T
const normalConfig = (c: Config): Config => ({ ...c, fallbackDoh: array(c.fallbackDoh), rules: array(c.rules) })
const normalResolve = (r: ResolveResult): ResolveResult => ({ ...r, ips: array(r.ips) })
const normalCache = (rows: CacheEntry[] | null): CacheEntry[] =>
  array(rows).map(row => ({ ...row, result: normalResolve(row.result) }))
const normalReport = (r: Report): Report => ({
  ...r, checks: array(r.checks), probes: array(r.probes), resolve: normalResolve(r.resolve),
})
const normalProbe = (r: ProbeReport): ProbeReport => ({ ...r, results: array(r.results) })
const delay = (ms = 180) => new Promise<void>(resolve => window.setTimeout(resolve, ms))
const zero = '0001-01-01T00:00:00Z'
const now = () => new Date().toISOString()
const key = 'micarill-preview-config-v1'

export const defaultConfig = (): Config => ({
  listenAddr: '127.0.0.1:17890',
  dohUrl: 'https://cloudflare-dns.com/dns-query',
  fallbackDoh: ['https://doh.pub/dns-query', 'https://dns.alidns.com/resolve', 'https://dns.google/resolve'],
  minTtl: 15, maxTtl: 600, cacheLimit: 512,
  preferIp: true, concurrency: 4, probeTimeoutMs: 2500, refreshSeconds: 600,
  autoFallback: true, failureThreshold: 3, logLevel: 'info',
  launchAtLogin: false, startMinimized: false, theme: 'system', tlsMitm: false,
  rules: [
    { host: 'github.com', mode: 'optimize' },
    { host: 'api.github.com', mode: 'optimize' },
    { host: 'raw.githubusercontent.com', mode: 'optimize' },
    { host: 'objects.githubusercontent.com', mode: 'optimize' },
    { host: 'codeload.github.com', mode: 'optimize' },
    { host: 'github.githubassets.com', mode: 'optimize' },
    { host: 'uploads.github.com', mode: 'optimize' },
    { host: 'gist.github.com', mode: 'optimize' },
    { host: 'ssh.github.com', mode: 'bypass' },
    { host: 'lfs.github.com', mode: 'direct' },
    { host: 'collector.github.com', mode: 'bypass' },
    { host: 'avatars.githubusercontent.com', mode: 'optimize' },
    { host: 'release-assets.githubusercontent.com', mode: 'optimize' },
  ],
})

const canonical = (host: string) => host.toLowerCase().replace(/\.$/, '')
const validHost = (host: string): boolean => {
  if (!host || host.length > 253 || canonical(host) !== host) return false
  if (!host.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return false
  return ['github.com', 'githubusercontent.com', 'githubassets.com'].some(
    zone => host === zone || host.endsWith('.' + zone),
  )
}
function validate(c: Config): void {
  const addr = c.listenAddr.match(/^((?:127(?:\.\d{1,3}){3})|\[(?:::1|0:0:0:0:0:0:0:1)\]):([1-9]\d{0,4})$/)
  if (!addr || Number(addr[2]) > 65535 || (addr[1].startsWith('127.') && addr[1].split('.').some(n => Number(n) > 255)))
    throw new Error('监听地址必须是有效的数字回环地址和端口')
  const urls = [c.dohUrl, ...c.fallbackDoh]
  if (c.fallbackDoh.length > 4 || new Set(urls).size !== urls.length || urls.some(s => {
    try { const u = new URL(s); return u.protocol !== 'https:' || !u.hostname || !!u.username || !!u.password || !!u.search || !!u.hash }
    catch { return true }
  })) throw new Error('DoH 地址必须为互不相同且无凭据、查询参数或片段的 HTTPS URL，最多四个备用地址')
  const int = (n: number, low: number, high: number) => Number.isInteger(n) && n >= low && n <= high
  if (!int(c.minTtl, 1, 86400) || !int(c.maxTtl, c.minTtl, 86400) || !int(c.cacheLimit, 1, 8192))
    throw new Error('DNS 缓存参数超出范围')
  if (!int(c.concurrency, 1, 16) || !int(c.probeTimeoutMs, 100, 30000) ||
      !int(c.refreshSeconds, 10, 86400) || !int(c.failureThreshold, 1, 32))
    throw new Error('探测或回退参数超出范围')
  if (!['system', 'light', 'dark'].includes(c.theme) || !['debug', 'info', 'warn', 'error'].includes(c.logLevel))
    throw new Error('主题或日志级别无效')
  if (c.rules.length > 256 || new Set(c.rules.map(r => r.host)).size !== c.rules.length ||
      c.rules.some(r => !validHost(r.host) || !['optimize', 'direct', 'bypass'].includes(r.mode)))
    throw new Error('域名规则必须是不重复的规范 GitHub 域名')
}
function readPreview(): Config {
  try {
    const saved = localStorage.getItem(key)
    if (saved) {
      const c = normalConfig({ ...defaultConfig(), ...JSON.parse(saved) })
      validate(c)
      return c
    }
  } catch { /* Invalid or unavailable local storage: use in-memory defaults. */ }
  return defaultConfig()
}
function persistPreview(c: Config) {
  try { localStorage.setItem(key, JSON.stringify(c)) } catch { /* Preview can run without storage. */ }
}

let config = readPreview()
let status: Status = { running: true, listenAddr: config.listenAddr, lastError: '', startedAt: now() }
let hits = 24
let misses = 8
let health: Health[] = []
const cache = new Map<string, CacheEntry>()
let logs: LogEntry[] = []
const modeFor = (host: string): Mode => config.rules.find(r => r.host === canonical(host))?.mode ?? 'bypass'

function exampleIPs(host: string): string[] {
  if (host === 'api.github.com') return ['140.82.112.6', '140.82.114.6', '140.82.113.6']
  if (host.endsWith('githubusercontent.com')) return ['185.199.108.133', '185.199.109.133', '185.199.110.133']
  if (host.endsWith('githubassets.com')) return ['185.199.108.154', '185.199.109.154', '185.199.110.154']
  return ['140.82.112.3', '140.82.114.3', '140.82.113.3']
}
function sampleResolve(host: string): ResolveResult {
  return {
    host, ips: exampleIPs(host).slice(0, 2), ttl: Math.max(config.minTtl, Math.min(180, config.maxTtl)),
    source: config.dohUrl, fromCache: false, rttMs: 43, suspectedPollution: false, diagnostic: '', error: '',
  }
}
function blankResolve(host: string, error: string): ResolveResult {
  return { host, ips: [], ttl: 0, source: '', fromCache: false, rttMs: 0, suspectedPollution: false, diagnostic: '', error }
}
function sampleProbe(host: string, head: boolean): Result[] {
  return exampleIPs(host).map((ip, n) => {
    const ok = n < 2
    return {
      host, ip, source: n === 0 ? 'doh+seed' : n === 1 ? 'doh' : 'seed', ok,
      tcpMs: ok ? 34 + n * 21 : config.probeTimeoutMs,
      tlsMs: ok ? 42 + n * 11 : 0,
      headMs: ok && head ? 26 + n * 12 : 0, httpStatus: ok && head ? 200 : 0,
      scoreMs: ok ? 76 + n * 32 + (head ? 26 + n * 12 : 0) : 0,
      error: ok ? '' : '示例：连接超时',
    }
  })
}
function updateHealth(rows: Result[]) {
  for (const v of rows) {
    const old = health.find(h => h.host === v.host && h.ip === v.ip)
    const failures = v.ok ? 0 : (old?.failures ?? 0) + 1
    const opened = !v.ok && config.autoFallback && failures >= config.failureThreshold
    const entry: Health = {
      host: v.host, ip: v.ip, failures,
      ewmaMs: v.ok ? v.scoreMs : old?.ewmaMs ?? 0,
      state: opened ? 'open' : 'closed',
      retryAt: opened ? new Date(Date.now() + 30_000).toISOString() : zero,
    }
    health = health.filter(h => h.host !== v.host || h.ip !== v.ip)
    health.push(entry)
  }
}
function prune(): void {
  for (const [host, entry] of cache) if (Date.parse(entry.expiresAt) <= Date.now()) cache.delete(host)
}
function put(r: ResolveResult): void {
  prune()
  if (!cache.has(r.host) && cache.size >= config.cacheLimit) {
    const first = [...cache.entries()].sort((a, b) => a[1].expiresAt.localeCompare(b[1].expiresAt))[0]
    if (first) cache.delete(first[0])
  }
  cache.set(r.host, { result: clone(r), expiresAt: new Date(Date.now() + r.ttl * 1000).toISOString() })
}
function cachedRows(): CacheEntry[] {
  prune()
  return [...cache.values()].map(v => ({
    result: { ...clone(v.result), ttl: Math.max(0, Math.ceil((Date.parse(v.expiresAt) - Date.now()) / 1000)) },
    expiresAt: v.expiresAt,
  })).sort((a, b) => a.result.host.localeCompare(b.result.host))
}
function addLog(level: LogEntry['level'], host: string, message: string, durationMs = 0) {
  if (['debug', 'info', 'warn', 'error'].indexOf(level) < ['debug', 'info', 'warn', 'error'].indexOf(config.logLevel)) return
  logs = [{ time: now(), level, host, mode: modeFor(host), message, durationMs }, ...logs].slice(0, 500)
}
function resetData() { cache.clear(); health = []; hits = 0; misses = 0 }
const demoHosts = config.rules.filter(r => r.mode === 'optimize').slice(0, 3)
for (const r of demoHosts) {
  put(sampleResolve(r.host))
  if (config.preferIp) updateHealth(sampleProbe(r.host, false))
}
addLog('info', 'github.com', '示例：CONNECT 连接已建立', 64)
addLog('info', 'api.github.com', '示例：已选择可用端点', 81)
addLog('info', '', '示例：本地代理已启动')

function snippets(c: Config): IntegrationSnippets {
  const url = 'http://' + c.listenAddr
  const rules = c.rules.filter(r => r.mode !== 'bypass')
  const command = (host: string) => 'git config --global http.https://' + host + '/.proxy ' + url
  const hosts = c.rules.filter(r => r.mode === 'optimize').map(r => r.host)
  const pac = [
    'function FindProxyForURL(url, host) {',
    '  host = host.toLowerCase().replace(/\\.$/, "");',
    '  var hosts = ' + JSON.stringify(hosts) + ';',
    '  for (var i = 0; i < hosts.length; i++) { if (host === hosts[i]) return "PROXY ' + c.listenAddr + '"; }',
    '  return "DIRECT";',
    '}',
    '',
  ].join('\n')
  const cut = c.listenAddr.lastIndexOf(':')
  const caPath = '/home/user/.config/micarill/mitm-ca.crt'
  return {
    proxyUrl: url, gitCli: rules.map(r => command(r.host)).join('\n'),
    gitLfs: rules.filter(r => r.host === 'github.com' || r.host === 'lfs.github.com').map(r => command(r.host)).join('\n'),
    gitUndo: rules.map(r => 'git config --global --unset-all http.https://' + r.host + '/.proxy').join('\n'),
    shell: "export HTTPS_PROXY='" + url + "' HTTP_PROXY='" + url + "'",
    shellUndo: 'unset HTTPS_PROXY HTTP_PROXY',
    powerShell: "$env:HTTPS_PROXY = '" + url + "'\n$env:HTTP_PROXY = '" + url + "'",
    powerShellUndo: 'Remove-Item Env:HTTPS_PROXY, Env:HTTP_PROXY -ErrorAction SilentlyContinue',
    browserPacUrl: url + '/pac',
    browserManual: 'HTTP/HTTPS proxy: ' + c.listenAddr.slice(0, cut).replace(/^\[|\]$/g, '') + '  Port: ' + c.listenAddr.slice(cut + 1),
    pac,
    notes: '先启动 MicaRill。PAC 仅选择精确匹配的优化域名，其余直接连接。命令仅供复制，自行核对原有代理设置；停止服务前请恢复客户端配置。预览模式不会修改系统。',
    tlsMitm: c.tlsMitm,
    mitmCaPath: caPath,
    mitmTrustLinux: 'sudo cp "' + caPath + '" /usr/local/share/ca-certificates/micarill.crt && sudo update-ca-certificates',
    mitmTrustMac: 'sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "' + caPath + '"',
    mitmTrustWin: 'certutil -user -addstore Root "' + caPath + '"',
  }
}

const mock: Backend = {
  async GetConfig() { return clone(config) },
  async SaveConfig(next) {
    await delay()
    next = normalConfig(clone(next))
    validate(next)
    config = next
    status = { ...status, listenAddr: config.listenAddr, lastError: '' }
    persistPreview(config)
    resetData()
    addLog('info', '', '示例：配置已保存')
  },
  async ResetConfig() { await mock.SaveConfig(defaultConfig()); return clone(config) },
  async Start() {
    await delay(300)
    if (!status.running) {
      status = { running: true, startedAt: now(), lastError: '', listenAddr: config.listenAddr }
      addLog('info', '', '示例：本地代理已启动')
      for (const rule of config.rules.filter(r => r.mode === 'optimize').slice(0, 3)) {
        put(sampleResolve(rule.host))
        if (config.preferIp) updateHealth(sampleProbe(rule.host, false))
      }
    }
  },
  async Stop() {
    await delay(220)
    if (status.running) {
      status = { ...status, running: false, startedAt: zero, lastError: '' }
      addLog('info', '', '示例：本地代理已停止')
    }
  },
  async GetStatus() { return clone(status) },
  async ResolveHost(host) {
    await delay(320)
    host = canonical(host)
    if (modeFor(host) !== 'optimize') return blankResolve(host, '该域名不是优化规则')
    prune()
    const v = cache.get(host)
    if (v) {
      hits++
      return { ...clone(v.result), ttl: Math.max(0, Math.ceil((Date.parse(v.expiresAt) - Date.now()) / 1000)), fromCache: true, rttMs: 0 }
    }
    misses++
    const r = sampleResolve(host)
    put(r)
    addLog('info', host, '示例：DoH 已解析', r.rttMs)
    return clone(r)
  },
  async ProbeHost(host, head) {
    await delay(720)
    host = canonical(host)
    if (!config.preferIp || modeFor(host) !== 'optimize') return { results: [], error: '此域名的 IP 优选未启用' }
    const rows = sampleProbe(host, head)
    updateHealth(rows)
    addLog('info', host, '示例：端点探测完成', Math.round(rows[0].scoreMs))
    return { results: rows, error: '' }
  },
  async GetHealth() {
    return clone(health.map(h => h.state === 'open' && Date.parse(h.retryAt) <= Date.now()
      ? { ...h, state: 'half-open' as const } : h))
  },
  async GetCacheStats() {
    prune()
    return { hits, misses, entries: cache.size, hitRate: hits + misses ? hits / (hits + misses) : 0 }
  },
  async ExportCache() { return cachedRows() },
  async ClearCache() { await delay(); cache.clear(); hits = 0; misses = 0 },
  async RunDiagnostics() {
    await delay(900)
    const host = modeFor('github.com') === 'optimize' ? 'github.com' : config.rules.find(r => r.mode === 'optimize')?.host ?? 'github.com'
    const enabled = modeFor(host) === 'optimize'
    const resolve = enabled ? await mock.ResolveHost(host) : blankResolve(host, '')
    const probes = enabled && config.preferIp ? (await mock.ProbeHost(host, true)).results : []
    return {
      generatedAt: now(), host, status: 'ok',
      checks: [
        { id: 'listener', label: '本地代理 / PAC', status: status.running ? 'ok' : 'skip', detail: status.running ? '示例：监听地址可用' : '代理未启动', durationMs: 1 },
        { id: 'systemDNS', label: '系统 DNS', status: 'ok', detail: '示例：返回两个公网地址', durationMs: 22 },
        { id: 'directTLS', label: '原生直连 TLS', status: 'ok', detail: '示例：证书验证成功', durationMs: 96 },
        { id: 'doh', label: '加密 DNS', status: enabled ? 'ok' : 'skip', detail: enabled ? '示例：取得有效记录' : '无优化规则', durationMs: 43 },
        { id: 'selection', label: 'IP 优选', status: probes.length ? 'ok' : 'skip', detail: probes.length ? '示例：两个端点通过验证' : '未启用优选', durationMs: 126 },
      ],
      resolve, probes,
    }
  },
  async GetLogs(limit) { return clone(limit > 0 ? logs.slice(0, limit) : logs) },
  async ClearLogs() { await delay(); logs = [] },
  async GetIntegrationSnippets() { return snippets(config) },
}

async function invoke<K extends keyof Backend>(name: K, ...args: Parameters<Backend[K]>): Promise<Awaited<ReturnType<Backend[K]>>> {
  const target = bridge() ?? mock
  const fn = target[name]
  if (typeof fn !== 'function') throw new Error('Wails 接口不可用：' + name)
  // Do not hide real native errors behind mock data.
  const method = fn as (...values: Parameters<Backend[K]>) => ReturnType<Backend[K]>
  return await method.apply(target, args) as Awaited<ReturnType<Backend[K]>>
}

export const api: Backend = {
  async GetConfig() { return normalConfig(await invoke('GetConfig')) },
  async SaveConfig(next) { await invoke('SaveConfig', normalConfig(next)) },
  async ResetConfig() { return normalConfig(await invoke('ResetConfig')) },
  Start: () => invoke('Start'),
  Stop: () => invoke('Stop'),
  GetStatus: () => invoke('GetStatus'),
  async ResolveHost(host) { return normalResolve(await invoke('ResolveHost', host)) },
  async ProbeHost(host, head) { return normalProbe(await invoke('ProbeHost', host, head)) },
  async GetHealth() { return array(await invoke('GetHealth')) },
  GetCacheStats: () => invoke('GetCacheStats'),
  async ExportCache() { return normalCache(await invoke('ExportCache')) },
  ClearCache: () => invoke('ClearCache'),
  async RunDiagnostics() { return normalReport(await invoke('RunDiagnostics')) },
  async GetLogs(limit) { return array(await invoke('GetLogs', limit)) },
  ClearLogs: () => invoke('ClearLogs'),
  GetIntegrationSnippets: () => invoke('GetIntegrationSnippets'),
}
