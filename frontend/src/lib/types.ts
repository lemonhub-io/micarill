// SPDX-License-Identifier: GPL-3.0-or-later
export type Theme = 'system' | 'light' | 'dark'
export type Mode = 'optimize' | 'direct' | 'bypass'
export type LogLevel = 'debug' | 'info' | 'warn' | 'error'
export type View = 'overview' | 'optimizer' | 'routing' | 'diagnostics' | 'integration' | 'logs' | 'settings'

export interface Rule { host: string; mode: Mode }
export interface Config {
  listenAddr: string
  dohUrl: string
  fallbackDoh: string[]
  minTtl: number
  maxTtl: number
  cacheLimit: number
  preferIp: boolean
  concurrency: number
  probeTimeoutMs: number
  refreshSeconds: number
  autoFallback: boolean
  failureThreshold: number
  rules: Rule[]
  logLevel: LogLevel
  launchAtLogin: boolean
  startMinimized: boolean
  theme: Theme
  tlsMitm: boolean
}
export interface Status {
  running: boolean
  listenAddr: string
  lastError: string
  startedAt: string
}
export interface ResolveResult {
  host: string
  ips: string[]
  ttl: number
  source: string
  fromCache: boolean
  rttMs: number
  suspectedPollution: boolean
  diagnostic: string
  error: string
}
export interface Result {
  host: string
  ip: string
  source: string
  ok: boolean
  tcpMs: number
  tlsMs: number
  headMs: number
  httpStatus: number
  scoreMs: number
  error: string
}
export interface ProbeReport { results: Result[]; error: string }
export interface Health {
  host: string
  ip: string
  failures: number
  ewmaMs: number
  state: 'closed' | 'open' | 'half-open'
  retryAt: string
}
export interface CacheStats { hits: number; misses: number; entries: number; hitRate: number }
export interface CacheEntry { result: ResolveResult; expiresAt: string }
export interface Check {
  id: string
  label: string
  status: 'ok' | 'warn' | 'error' | 'skip'
  detail: string
  durationMs: number
}
export interface Report {
  generatedAt: string
  host: string
  status: 'ok' | 'warn' | 'error'
  checks: Check[]
  resolve: ResolveResult
  probes: Result[]
}
export interface LogEntry {
  time: string
  level: LogLevel
  host: string
  mode: Mode | string
  message: string
  durationMs: number
}
export interface IntegrationSnippets {
  proxyUrl: string
  gitCli: string
  gitLfs: string
  gitUndo: string
  shell: string
  shellUndo: string
  powerShell: string
  powerShellUndo: string
  browserPacUrl: string
  browserManual: string
  pac: string
  notes: string
  tlsMitm: boolean
  mitmCaPath: string
  mitmTrustLinux: string
  mitmTrustMac: string
  mitmTrustWin: string
}
export interface Backend {
  GetConfig(): Promise<Config>
  SaveConfig(next: Config): Promise<void>
  ResetConfig(): Promise<Config>
  Start(): Promise<void>
  Stop(): Promise<void>
  GetStatus(): Promise<Status>
  ResolveHost(host: string): Promise<ResolveResult>
  ProbeHost(host: string, head: boolean): Promise<ProbeReport>
  GetHealth(): Promise<Health[]>
  GetCacheStats(): Promise<CacheStats>
  ExportCache(): Promise<CacheEntry[]>
  ClearCache(): Promise<void>
  RunDiagnostics(): Promise<Report>
  GetLogs(limit: number): Promise<LogEntry[]>
  ClearLogs(): Promise<void>
  GetIntegrationSnippets(): Promise<IntegrationSnippets>
}

export interface OverviewViewProps {
  config: Config
  status: Status
  health: Health[]
  cacheStats: CacheStats
  logs: LogEntry[]
  busy: boolean
  onToggle: () => Promise<void>
  onNavigate: (view: View) => void
}
export interface OptimizerViewProps {
  config: Config
  health: Health[]
  cacheStats: CacheStats
  cache: CacheEntry[]
  busy: boolean
  onResolve: (host: string) => Promise<ResolveResult>
  onProbe: (host: string, head: boolean) => Promise<ProbeReport>
  onClearCache: () => Promise<void>
}
export interface RoutingViewProps {
  config: Config
  busy: boolean
  onSave: (next: Config) => Promise<void>
}
export interface DiagnosticsViewProps {
  status: Status
  report: Report | null
  busy: boolean
  onRun: () => Promise<Report>
}
export interface IntegrationViewProps {
  status: Status
  snippets: IntegrationSnippets
}
export interface LogsViewProps {
  logs: LogEntry[]
  busy: boolean
  onClear: () => Promise<void>
  onRefresh: () => Promise<void>
}
export interface SettingsViewProps {
  config: Config
  busy: boolean
  onSave: (next: Config) => Promise<void>
  onReset: () => Promise<Config>
}

export const modeLabel: Record<Mode, string> = {
  optimize: '优化', direct: '直连', bypass: '绕过',
}
export const levelLabel: Record<LogLevel, string> = {
  debug: '调试', info: '信息', warn: '警告', error: '错误',
}
export const checkLabel: Record<Check['status'], string> = {
  ok: '正常', warn: '注意', error: '异常', skip: '跳过',
}
export function errorText(error: unknown): string {
  return error instanceof Error ? error.message : typeof error === 'string' ? error : String(error)
}
export function formatTime(value: string, withDate = false): string {
  if (!value || value.startsWith('0001-')) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  return date.toLocaleString('zh-CN', withDate
    ? { month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false }
    : { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false })
}
export function milliseconds(value: number): string {
  return Number.isFinite(value) ? `${Math.round(value)} ms` : '—'
}
export function percent(value: number): string {
  return `${Math.round(Math.max(0, Math.min(1, Number.isFinite(value) ? value : 0)) * 100)}%`
}
