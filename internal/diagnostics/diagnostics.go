// SPDX-License-Identifier: GPL-3.0-or-later
package diagnostics

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/lemonhub-io/micarill/internal/config"
	"github.com/lemonhub-io/micarill/internal/doh"
	"github.com/lemonhub-io/micarill/internal/mitm"
	"github.com/lemonhub-io/micarill/internal/probe"
)

type Check struct {
	ID         string `json:"id"`
	Label      string `json:"label"`
	Status     string `json:"status"`
	Detail     string `json:"detail"`
	DurationMs int64  `json:"durationMs"`
}
type Report struct {
	GeneratedAt time.Time         `json:"generatedAt"`
	Host        string            `json:"host"`
	Status      string            `json:"status"`
	Checks      []Check           `json:"checks"`
	Resolve     doh.ResolveResult `json:"resolve"`
	Probes      []probe.Result    `json:"probes"`
}
type Resolver interface {
	Resolve(context.Context, string) doh.ResolveResult
}
type Rank func(context.Context, string, bool, bool) ([]probe.Result, error)

func Run(ctx context.Context, cfg config.Config, running bool, resolver Resolver, rank Rank) Report {
	out := Report{GeneratedAt: time.Now().UTC(), Host: "github.com", Status: "ok", Checks: []Check{}, Resolve: doh.ResolveResult{IPs: []string{}}, Probes: []probe.Result{}}
	if cfg.ModeFor(out.Host) != "optimize" {
		for _, rule := range cfg.Rules {
			if rule.Mode == "optimize" {
				out.Host = rule.Host
				break
			}
		}
	}
	out.Resolve.Host = out.Host
	run := func(id, label string, timeout time.Duration, f func(context.Context) (string, string)) {
		start := time.Now()
		c, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		status, detail := f(c)
		out.Checks = append(out.Checks, Check{id, label, status, detail, time.Since(start).Milliseconds()})
		if status == "error" || status == "warn" && out.Status == "ok" {
			out.Status = status
		}
	}
	run("listener", "Local proxy / PAC", 3*time.Second, func(c context.Context) (string, string) {
		if !running {
			return "skip", "Proxy is stopped"
		}
		tr := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: time.Second}).DialContext}
		defer tr.CloseIdleConnections()
		client := &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		req, e := http.NewRequestWithContext(c, http.MethodGet, "http://"+cfg.ListenAddr+"/pac", nil)
		if e != nil {
			return "error", e.Error()
		}
		res, e := client.Do(req)
		if e != nil {
			return "error", e.Error()
		}
		defer res.Body.Close()
		if res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/x-ns-proxy-autoconfig" {
			return "error", "Unexpected PAC response"
		}
		return "ok", "Local PAC served on " + cfg.ListenAddr
	})
	run("systemDNS", "System DNS", 4*time.Second, func(c context.Context) (string, string) {
		ips, e := net.DefaultResolver.LookupIPAddr(c, out.Host+".")
		if e != nil {
			return "warn", e.Error()
		}
		if len(ips) == 0 {
			return "warn", "No system DNS answers"
		}
		for _, v := range ips {
			a, ok := netip.AddrFromSlice(v.IP)
			if !ok || !doh.CandidateIP(a) {
				return "warn", "Non-public or reserved DNS answer (heuristic)"
			}
		}
		return "ok", fmt.Sprintf("%d public address(es)", len(ips))
	})
	run("directTLS", "Native direct TLS", 7*time.Second, func(c context.Context) (string, string) {
		tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: out.Host}
		detail := "Verified origin TLS over the system network"
		if cfg.TLSMitm && cfg.ModeFor(out.Host) != "bypass" {
			tlsCfg = mitm.UpstreamTLSConfig(out.Host, nil)
			detail = "Verified no-SNI origin TLS over the system network"
		}
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: tlsCfg}
		conn, e := d.DialContext(c, "tcp", net.JoinHostPort(out.Host, "443"))
		if e != nil {
			return "warn", e.Error()
		}
		defer conn.Close()
		return "ok", detail
	})
	run("doh", "Encrypted DNS", 22*time.Second, func(c context.Context) (string, string) {
		if cfg.ModeFor(out.Host) != "optimize" {
			return "skip", "No optimized rule configured"
		}
		out.Resolve = resolver.Resolve(c, out.Host)
		if out.Resolve.Error != "" {
			return "warn", out.Resolve.Error
		}
		if out.Resolve.SuspectedPollution {
			return "warn", "DNS heuristic: " + out.Resolve.Diagnostic
		}
		if out.Resolve.Diagnostic != "" {
			return "warn", out.Resolve.Diagnostic
		}
		return "ok", fmt.Sprintf("%d usable address(es)", len(out.Resolve.IPs))
	})
	run("selection", "Verified IP selection", 40*time.Second, func(c context.Context) (string, string) {
		if !cfg.PreferIP || cfg.ModeFor(out.Host) != "optimize" {
			return "skip", "IP selection disabled"
		}
		rows, e := rank(c, out.Host, true, true)
		if rows != nil {
			out.Probes = rows
		}
		if e != nil {
			return "warn", e.Error()
		}
		n := 0
		for _, v := range rows {
			if v.OK {
				n++
			}
		}
		if n == 0 {
			return "warn", "No verified candidate"
		}
		return "ok", fmt.Sprintf("%d HTTPS origin candidate(s) passed", n)
	})
	return out
}
