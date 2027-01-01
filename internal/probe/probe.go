// SPDX-License-Identifier: GPL-3.0-or-later
package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/lemonhub-io/micarill/internal/config"
	"github.com/lemonhub-io/micarill/internal/doh"
	"github.com/lemonhub-io/micarill/internal/mitm"
)

// Bootstrap hints, never authorities; exact origin, port 443, verified TLS.
var seeds = map[string][]string{
	"web":         {"140.82.113.4", "140.82.112.4", "140.82.114.4", "140.82.121.4", "140.82.112.3", "140.82.114.3", "20.205.243.166"},
	"api":         {"140.82.113.6", "140.82.112.6", "140.82.114.6", "140.82.121.6", "20.205.243.168"},
	"usercontent": {"185.199.108.133", "185.199.109.133", "185.199.110.133", "185.199.111.133"},
	"assets":      {"185.199.108.154", "185.199.109.154", "185.199.110.154", "185.199.111.154"},
}
var families = map[string]string{"github.com": "web", "gist.github.com": "web", "api.github.com": "api", "raw.githubusercontent.com": "usercontent", "avatars.githubusercontent.com": "usercontent", "github.githubassets.com": "assets"}

type Health struct {
	Host     string    `json:"host"`
	IP       string    `json:"ip"`
	Failures int       `json:"failures"`
	EWMAMs   float64   `json:"ewmaMs"`
	State    string    `json:"state"`
	RetryAt  time.Time `json:"retryAt"`
}
type entry struct {
	Health
	busy    bool
	updated time.Time
}
type HealthTracker struct {
	mu        sync.Mutex
	m         map[string]*entry
	threshold int
	enabled   bool
	cooldown  time.Duration
}

func NewHealthTracker(threshold int, cooldown time.Duration, enabled bool) *HealthTracker {
	if threshold < 1 {
		threshold = 1
	}
	if cooldown <= 0 {
		cooldown = 30 * time.Second
	}
	return &HealthTracker{m: make(map[string]*entry), threshold: threshold, enabled: enabled, cooldown: cooldown}
}
func (t *HealthTracker) entry(h, ip string) *entry {
	k := h + "/" + ip
	if e := t.m[k]; e != nil {
		return e
	}
	if len(t.m) >= 4096 {
		var victim string
		var oldest time.Time
		for k, v := range t.m {
			if !v.busy && (victim == "" || v.updated.Before(oldest)) {
				victim = k
				oldest = v.updated
			}
		}
		if victim != "" {
			delete(t.m, victim)
		}
	}
	e := &entry{Health: Health{Host: h, IP: ip}, updated: time.Now()}
	t.m[k] = e
	return e
}
func (t *HealthTracker) begin(h, ip string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entry(h, ip)
	if e.busy || time.Now().Before(e.RetryAt) {
		return false
	}
	e.busy = true
	return true
}
func (t *HealthTracker) release(h, ip string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.entry(h, ip).busy = false
}
func (t *HealthTracker) view(e *entry, now time.Time) Health {
	s := e.Health
	s.State = "closed"
	if !s.RetryAt.IsZero() {
		s.State = "half-open"
		if now.Before(s.RetryAt) {
			s.State = "open"
		}
	}
	return s
}

// Record also accepts observations from real origin connections, not just probes.
func (t *HealthTracker) Record(h, ip string, latency time.Duration, ok bool) Health {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.entry(h, ip)
	e.updated = time.Now()
	if ok {
		ms := max(0.001, float64(latency)/float64(time.Millisecond))
		if e.EWMAMs == 0 {
			e.EWMAMs = ms
		} else {
			e.EWMAMs = .75*e.EWMAMs + .25*ms
		}
		e.Failures = 0
		e.RetryAt = time.Time{}
	} else {
		e.Failures++
		if t.enabled && e.Failures >= t.threshold {
			e.RetryAt = e.updated.Add(t.cooldown)
		}
	}
	return t.view(e, e.updated)
}
func (t *HealthTracker) Snapshot() []Health {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	rows := make([]Health, 0, len(t.m))
	for _, v := range t.m {
		rows = append(rows, t.view(v, now))
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Host != rows[j].Host {
			return rows[i].Host < rows[j].Host
		}
		return rows[i].IP < rows[j].IP
	})
	return rows
}

type Result struct {
	Host       string  `json:"host"`
	IP         string  `json:"ip"`
	Source     string  `json:"source"`
	OK         bool    `json:"ok"`
	TCPMs      float64 `json:"tcpMs"`
	TLSMs      float64 `json:"tlsMs"`
	HeadMs     float64 `json:"headMs"`
	HTTPStatus int     `json:"httpStatus"`
	ScoreMs    float64 `json:"scoreMs"`
	Error      string  `json:"error"`
}
type Resolver interface {
	Resolve(context.Context, string) doh.ResolveResult
}
type Prober struct {
	cfg      config.Config
	resolver Resolver
	tracker  *HealthTracker
	slots    chan struct{}
	dial     func(context.Context, string, string) (net.Conn, error)
	roots    *x509.CertPool
}

func New(cfg config.Config, resolver Resolver) (*Prober, error) {
	if e := cfg.Validate(); e != nil {
		return nil, e
	}
	if resolver == nil {
		return nil, errors.New("resolver required")
	}
	return &Prober{cfg: cfg.Clone(), resolver: resolver, tracker: NewHealthTracker(cfg.FailureThreshold, 30*time.Second, cfg.AutoFallback), slots: make(chan struct{}, cfg.Concurrency), dial: (&net.Dialer{}).DialContext}, nil
}
func (p *Prober) Health() *HealthTracker { return p.tracker }
func ms(d time.Duration) float64         { return float64(d) / float64(time.Millisecond) }
func (p *Prober) measure(ctx context.Context, r *Result, head bool) error {
	t := time.Now()
	raw, e := p.dial(ctx, "tcp", net.JoinHostPort(r.IP, "443"))
	r.TCPMs = ms(time.Since(t))
	if e != nil {
		return e
	}
	defer raw.Close()
	stop := context.AfterFunc(ctx, func() { raw.Close() })
	defer stop()
	if until, ok := ctx.Deadline(); ok {
		if e = raw.SetDeadline(until); e != nil {
			return e
		}
	}
	cfg := &tls.Config{ServerName: r.Host, MinVersion: tls.VersionTLS12, RootCAs: p.roots, NextProtos: []string{"http/1.1"}}
	if p.cfg.TLSMitm {
		cfg = mitm.UpstreamTLSConfig(r.Host, p.roots)
	}
	s := tls.Client(raw, cfg)
	t = time.Now()
	e = s.HandshakeContext(ctx)
	r.TLSMs = ms(time.Since(t))
	if e != nil {
		return e
	}
	if !head {
		return nil
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodHead, "https://"+r.Host+"/", nil)
	if e != nil {
		return e
	}
	req.Close = true
	t = time.Now()
	if e = req.Write(s); e != nil {
		return e
	}
	res, e := http.ReadResponse(bufio.NewReader(io.LimitReader(s, 32<<10)), req)
	r.HeadMs = ms(time.Since(t))
	if e != nil {
		return e
	}
	defer res.Body.Close()
	r.HTTPStatus = res.StatusCode
	if res.StatusCode < 200 || res.StatusCode == 421 || res.StatusCode == 429 || res.StatusCode >= 500 {
		return fmt.Errorf("origin returned %s", res.Status)
	}
	return nil // Auth-required / missing resource still verifies the endpoint.
}
func (p *Prober) one(ctx context.Context, h, ip, source string, head bool) Result {
	r := Result{Host: h, IP: ip, Source: source}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	case <-ctx.Done():
		r.Error = ctx.Err().Error()
		return r
	}
	if !p.tracker.begin(h, ip) {
		r.Error = "cooldown or check in progress"
		return r
	}
	defer p.tracker.release(h, ip)
	c, cancel := context.WithTimeout(ctx, time.Duration(p.cfg.ProbeTimeoutMs)*time.Millisecond)
	defer cancel()
	t := time.Now()
	err := p.measure(c, &r, head)
	d := time.Since(t)
	if ctx.Err() != nil {
		r.Error = ctx.Err().Error()
		return r
	}
	s := p.tracker.Record(h, ip, d, err == nil)
	if err != nil {
		r.Error = err.Error()
		return r
	}
	r.OK = true
	r.ScoreMs = .6*(r.TCPMs+r.TLSMs+r.HeadMs) + .4*s.EWMAMs
	return r
}

// Rank never follows redirects or accepts caller-supplied IPs, ports or paths.
func (p *Prober) Rank(ctx context.Context, host string, head bool) ([]Result, error) {
	h, e := config.CanonicalHost(host)
	if e != nil {
		return nil, e
	}
	if !p.cfg.PreferIP || p.cfg.ModeFor(h) != "optimize" {
		return nil, errors.New("IP selection disabled for this host")
	}
	dns := p.resolver.Resolve(ctx, h)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	candidates := map[string]string{}
	for _, ip := range seeds[families[h]] {
		candidates[ip] = "seed"
	}
	if dns.Error == "" {
		for _, s := range dns.IPs {
			a, e := netip.ParseAddr(s)
			if e != nil || !doh.CandidateIP(a) {
				continue
			}
			ip := a.Unmap().String()
			if candidates[ip] == "seed" {
				candidates[ip] = "doh+seed"
			} else if candidates[ip] == "" {
				candidates[ip] = "doh"
			}
		}
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("no candidates for %s: %s", h, dns.Error)
	}
	type job struct{ ip, source string }
	jobs := make(chan job, len(candidates))
	for ip, source := range candidates {
		jobs <- job{ip, source}
	}
	close(jobs)
	out := make(chan Result, len(candidates))
	var wg sync.WaitGroup
	for i := 0; i < min(len(candidates), p.cfg.Concurrency); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if ctx.Err() != nil {
					return
				}
				out <- p.one(ctx, h, j.ip, j.source, head)
			}
		}()
	}
	wg.Wait()
	close(out)
	rows := make([]Result, 0, len(candidates))
	for r := range out {
		rows = append(rows, r)
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.OK != b.OK {
			return a.OK
		}
		if a.ScoreMs != b.ScoreMs {
			return a.ScoreMs < b.ScoreMs
		}
		return a.IP < b.IP
	})
	if e := ctx.Err(); e != nil {
		return rows, e
	}
	if len(rows) == 0 || !rows[0].OK {
		return rows, errors.New("no verified healthy endpoint")
	}
	return rows, nil
}
