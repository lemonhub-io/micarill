// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"context"

	"github.com/lemonhub-io/micarill/internal/config"
	"github.com/lemonhub-io/micarill/internal/diagnostics"
	"github.com/lemonhub-io/micarill/internal/doh"
	"github.com/lemonhub-io/micarill/internal/probe"
	"github.com/lemonhub-io/micarill/internal/proxy"
	"github.com/lemonhub-io/micarill/internal/service"
)

// App is the single Wails binding. Network operations are canceled when the
// service shuts down or its configuration generation is replaced.
type App struct{ svc *service.Service }

func NewApp(s *service.Service) *App               { return &App{svc: s} }
func (a *App) shutdown(context.Context)            { a.svc.Close() }
func (a *App) GetConfig() config.Config            { return a.svc.GetConfig() }
func (a *App) SaveConfig(next config.Config) error { return a.svc.SaveConfig(next) }
func (a *App) ResetConfig() (config.Config, error) { return a.svc.ResetConfig() }
func (a *App) Start() error                        { return a.svc.Start() }
func (a *App) Stop() error                         { return a.svc.Stop() }
func (a *App) GetStatus() service.Status           { return a.svc.GetStatus() }
func (a *App) ResolveHost(host string) doh.ResolveResult {
	return a.svc.ResolveHost(context.Background(), host)
}
func (a *App) ProbeHost(host string, head bool) service.ProbeReport {
	return a.svc.ProbeHost(context.Background(), host, head)
}
func (a *App) GetHealth() []probe.Health          { return a.svc.GetHealth() }
func (a *App) GetCacheStats() doh.CacheStats      { return a.svc.GetCacheStats() }
func (a *App) ExportCache() []doh.CacheEntry      { return a.svc.ExportCache() }
func (a *App) ClearCache()                        { a.svc.ClearCache() }
func (a *App) RunDiagnostics() diagnostics.Report { return a.svc.RunDiagnostics(context.Background()) }
func (a *App) GetLogs(limit int) []proxy.LogEntry { return a.svc.GetLogs(limit) }
func (a *App) ClearLogs()                         { a.svc.ClearLogs() }
func (a *App) GetIntegrationSnippets() service.IntegrationSnippets {
	return a.svc.GetIntegrationSnippets()
}
