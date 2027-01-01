// SPDX-License-Identifier: GPL-3.0-or-later
package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/lemonhub-io/micarill/internal/config"
	"github.com/lemonhub-io/micarill/internal/diagnostics"
	"github.com/lemonhub-io/micarill/internal/doh"
	"github.com/lemonhub-io/micarill/internal/mitm"
	"github.com/lemonhub-io/micarill/internal/probe"
	"github.com/lemonhub-io/micarill/internal/proxy"
)

type Status struct {
	Running    bool      `json:"running"`
	ListenAddr string    `json:"listenAddr"`
	LastError  string    `json:"lastError"`
	StartedAt  time.Time `json:"startedAt"`
}
type ProbeReport struct {
	Results []probe.Result `json:"results"`
	Error   string         `json:"error"`
}
type IntegrationSnippets struct {
	ProxyURL       string `json:"proxyUrl"`
	GitCLI         string `json:"gitCli"`
	GitLFS         string `json:"gitLfs"`
	GitUndo        string `json:"gitUndo"`
	Shell          string `json:"shell"`
	ShellUndo      string `json:"shellUndo"`
	PowerShell     string `json:"powerShell"`
	PowerShellUndo string `json:"powerShellUndo"`
	BrowserPACURL  string `json:"browserPacUrl"`
	BrowserManual  string `json:"browserManual"`
	PAC            string `json:"pac"`
	Notes          string `json:"notes"`
	TLSMitm        bool   `json:"tlsMitm"`
	MitmCaPath     string `json:"mitmCaPath"`
	MitmTrustLinux string `json:"mitmTrustLinux"`
	MitmTrustMac   string `json:"mitmTrustMac"`
	MitmTrustWin   string `json:"mitmTrustWin"`
}

type MitmCAInfo struct {
	CertPath string `json:"certPath"`
	CertPEM  string `json:"certPem"`
}

type generation struct {
	cfg    config.Config
	dns    *doh.Client
	probe  *probe.Prober
	router *proxy.Router
	ctx    context.Context
	cancel context.CancelFunc
}

func newGeneration(cfg config.Config, logs *proxy.LogBuffer) (*generation, error) {
	c, e := doh.New(cfg)
	if e != nil {
		return nil, e
	}
	p, e := probe.New(cfg, c)
	if e != nil {
		c.Close()
		return nil, e
	}
	r, e := proxy.NewRouter(cfg, p, p.Health(), logs)
	if e != nil {
		c.Close()
		return nil, e
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &generation{cfg.Clone(), c, p, r, ctx, cancel}, nil
}
func (g *generation) close() { g.cancel(); g.router.Close(); g.dns.Close() }
func (g *generation) link(parent context.Context) (context.Context, func()) {
	c, cancel := context.WithCancel(parent)
	stop := context.AfterFunc(g.ctx, cancel)
	if g.ctx.Err() != nil {
		cancel()
	}
	return c, func() { stop(); cancel() }
}
func (g *generation) refresh(ctx context.Context) {
	if !g.cfg.PreferIP {
		return
	}
	// Warm once, then refresh at a bounded cadence without overlapping rounds.
	step := func() {
		for _, r := range g.cfg.Rules {
			if ctx.Err() != nil {
				return
			}
			if r.Mode == "optimize" {
				g.router.Rank(ctx, r.Host, false, true)
			}
		}
	}
	step()
	timer := time.NewTicker(time.Duration(g.cfg.RefreshSeconds) * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			step()
		}
	}
}

type Service struct {
	mu            sync.Mutex
	g             *generation
	logs          *proxy.LogBuffer
	server        *proxy.Server
	refreshCancel context.CancelFunc
	started       time.Time
	lastError     string
	closed        bool
}

func New(cfg config.Config) (*Service, error) {
	logs := proxy.NewLogBuffer(500)
	g, e := newGeneration(cfg, logs)
	if e != nil {
		return nil, e
	}
	return &Service{g: g, logs: logs}, nil
}
func Open() (*Service, error) {
	c, e := config.Load()
	if e != nil {
		return nil, e
	}
	return New(c)
}
func (s *Service) snapshot() *generation    { s.mu.Lock(); defer s.mu.Unlock(); return s.g }
func (s *Service) GetConfig() config.Config { return s.snapshot().cfg.Clone() }
func (s *Service) setError(e error) error {
	if e == nil {
		s.lastError = ""
	} else {
		s.lastError = e.Error()
	}
	return e
}
func (s *Service) running() bool {
	if s.server == nil {
		return false
	}
	select {
	case <-s.server.Done():
		if e := s.server.Err(); e != nil {
			s.lastError = e.Error()
		}
		return false
	default:
		return true
	}
}
func (s *Service) stopRefresh() {
	if s.refreshCancel != nil {
		s.refreshCancel()
		s.refreshCancel = nil
	}
}
func (s *Service) startRefresh() {
	s.stopRefresh()
	ctx, cancel := context.WithCancel(s.g.ctx)
	s.refreshCancel = cancel
	srv := s.server
	go s.g.refresh(ctx)
	go func() {
		select {
		case <-ctx.Done():
		case <-srv.Done():
			cancel()
		}
	}()
}
func (s *Service) stopServer() {
	s.stopRefresh()
	if s.server != nil {
		s.server.Close()
		s.server = nil
	}
	s.started = time.Time{}
}
func (s *Service) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("service closed")
	}
	if s.running() {
		return nil
	}
	s.stopServer()
	srv, e := proxy.Start(s.g.cfg.ListenAddr, s.g.router)
	if e != nil {
		return s.setError(e)
	}
	s.server = srv
	s.started = time.Now().UTC()
	s.startRefresh()
	return s.setError(nil)
}
func (s *Service) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopServer()
	return s.setError(nil)
}
func (s *Service) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return
	}
	s.closed = true
	s.stopServer()
	s.g.close()
}
func (s *Service) GetStatus() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	running := s.running()
	started := s.started
	if !running {
		started = time.Time{}
	}
	return Status{running, s.g.cfg.ListenAddr, s.lastError, started}
}
func (s *Service) SaveConfig(next config.Config) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("service closed")
	}
	if e := next.Validate(); e != nil {
		return s.setError(e)
	}
	g, e := newGeneration(next, s.logs)
	if e != nil {
		return s.setError(e)
	}
	old := s.g
	running := s.running()
	var replacement *proxy.Server
	if running && next.ListenAddr != old.cfg.ListenAddr {
		replacement, e = proxy.Start(next.ListenAddr, g.router)
		if e != nil {
			g.close()
			return s.setError(e)
		}
	}
	if e = next.Save(); e != nil {
		if replacement != nil {
			replacement.Close()
		}
		g.close()
		return s.setError(e)
	}
	s.stopRefresh()
	if replacement != nil {
		s.server.Close()
		s.server = replacement
		s.started = time.Now().UTC()
	} else if running {
		if e = s.server.Replace(g.router); e != nil {
			s.stopServer()
			s.g = g
			old.close()
			return s.setError(fmt.Errorf("config saved but listener stopped: %w", e))
		}
	} else {
		s.stopServer()
	}
	s.g = g
	old.close()
	if running {
		s.startRefresh()
	}
	return s.setError(nil)
}
func (s *Service) ResetConfig() (config.Config, error) {
	d := config.Default()
	if e := s.SaveConfig(d); e != nil {
		return s.GetConfig(), e
	}
	return s.GetConfig(), nil
}
func (s *Service) ResolveHost(ctx context.Context, host string) doh.ResolveResult {
	g := s.snapshot()
	c, done := g.link(ctx)
	defer done()
	c, cancel := context.WithTimeout(c, 22*time.Second)
	defer cancel()
	return g.dns.Resolve(c, host)
}
func (s *Service) ProbeHost(ctx context.Context, host string, head bool) ProbeReport {
	g := s.snapshot()
	c, done := g.link(ctx)
	defer done()
	rows, e := g.router.Rank(c, host, head, true)
	if rows == nil {
		rows = []probe.Result{}
	}
	r := ProbeReport{Results: rows}
	if e != nil {
		r.Error = e.Error()
	}
	return r
}
func (s *Service) GetHealth() []probe.Health     { return s.snapshot().probe.Health().Snapshot() }
func (s *Service) GetCacheStats() doh.CacheStats { return s.snapshot().dns.Stats() }
func (s *Service) ExportCache() []doh.CacheEntry { return s.snapshot().dns.Snapshot() }
func (s *Service) ClearCache()                   { s.snapshot().dns.Clear() }
func (s *Service) RunDiagnostics(ctx context.Context) diagnostics.Report {
	s.mu.Lock()
	g, running := s.g, s.running()
	s.mu.Unlock()
	c, done := g.link(ctx)
	defer done()
	c, cancel := context.WithTimeout(c, 80*time.Second)
	defer cancel()
	return diagnostics.Run(c, g.cfg, running, g.dns, g.router.Rank)
}
func (s *Service) GetLogs(limit int) []proxy.LogEntry { return s.logs.Entries(limit) }
func (s *Service) ClearLogs()                         { s.logs.Clear() }

func (s *Service) GetIntegrationSnippets() IntegrationSnippets {
	cfg := s.GetConfig()
	url := "http://" + cfg.ListenAddr
	var git, undo, lfs []string
	// Git's URL-specific HTTP config applies to the original remote, not just github.com.
	for _, r := range cfg.Rules {
		if r.Mode == "bypass" {
			continue
		}
		key := "http.https://" + r.Host + "/.proxy"
		cmd := "git config --global " + key + " " + url
		git = append(git, cmd)
		undo = append(undo, "git config --global --unset-all "+key)
		if r.Host == "github.com" || r.Host == "lfs.github.com" {
			lfs = append(lfs, cmd)
		}
	}
	host, port, _ := net.SplitHostPort(cfg.ListenAddr)
	caPath := "mitm-ca.crt"
	if dir, e := config.Dir(); e == nil {
		caPath = filepath.Join(dir, "mitm-ca.crt")
	}
	quoted := `"` + caPath + `"`
	return IntegrationSnippets{ProxyURL: url, GitCLI: strings.Join(git, "\n"), GitLFS: strings.Join(lfs, "\n"), GitUndo: strings.Join(undo, "\n"),
		Shell: "export HTTPS_PROXY='" + url + "' HTTP_PROXY='" + url + "'", ShellUndo: "unset HTTPS_PROXY HTTP_PROXY",
		PowerShell: "$env:HTTPS_PROXY = '" + url + "'\n$env:HTTP_PROXY = '" + url + "'", PowerShellUndo: "Remove-Item Env:HTTPS_PROXY, Env:HTTP_PROXY -ErrorAction SilentlyContinue",
		BrowserPACURL: url + "/pac", BrowserManual: "HTTP/HTTPS proxy: " + host + "  Port: " + port, PAC: proxy.PAC(cfg.ListenAddr, cfg.Rules),
		Notes:          "Start MicaRill before using these settings. PAC selects exact optimize rules; other hosts are DIRECT. Git LFS honors the URL-scoped Git HTTP proxy; repository-specific overrides may take precedence. Environment variables affect all requests in that shell; non-target hosts use system DNS. Review existing proxy settings before replacing them; undo removes the listed settings, not a previous value. Unset or restore settings before stopping the proxy. No system settings are changed automatically.",
		TLSMitm:        cfg.TLSMitm,
		MitmCaPath:     caPath,
		MitmTrustLinux: "sudo cp " + quoted + " /usr/local/share/ca-certificates/micarill.crt && sudo update-ca-certificates",
		MitmTrustMac:   "sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain " + quoted,
		MitmTrustWin:   "certutil -user -addstore Root " + quoted,
	}
}

func (s *Service) GetMitmCA() (MitmCAInfo, error) {
	dir, e := config.Dir()
	if e != nil {
		return MitmCAInfo{}, e
	}
	a, e := mitm.LoadOrCreate(dir)
	if e != nil {
		return MitmCAInfo{}, e
	}
	return MitmCAInfo{CertPath: a.CertPath(), CertPEM: string(a.CertPEM())}, nil
}
