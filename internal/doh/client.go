// SPDX-License-Identifier: GPL-3.0-or-later
package doh

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lemonhub-io/micarill/internal/config"
)

type ResolveResult struct {
	Host               string   `json:"host"`
	IPs                []string `json:"ips"`
	TTL                int      `json:"ttl"`
	Source             string   `json:"source"`
	FromCache          bool     `json:"fromCache"`
	RTTMs              int64    `json:"rttMs"`
	SuspectedPollution bool     `json:"suspectedPollution"`
	Diagnostic         string   `json:"diagnostic"`
	Error              string   `json:"error"`
}
type CacheStats struct {
	Hits    uint64  `json:"hits"`
	Misses  uint64  `json:"misses"`
	Entries int     `json:"entries"`
	HitRate float64 `json:"hitRate"`
}
type CacheEntry struct {
	Result    ResolveResult `json:"result"`
	ExpiresAt time.Time     `json:"expiresAt"`
}
type Client struct {
	cfg                 config.Config
	http                *http.Client
	lookup              func(context.Context, string) ([]net.IPAddr, error)
	mu                  sync.Mutex
	cache               map[string]CacheEntry
	hits, misses, epoch uint64
}

func New(cfg config.Config) (*Client, error) {
	if e := cfg.Validate(); e != nil {
		return nil, e
	}
	tr := &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, IdleConnTimeout: 30 * time.Second, MaxIdleConns: 8, MaxResponseHeaderBytes: 32 << 10}
	hc := &http.Client{Transport: tr, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &Client{cfg: cfg.Clone(), http: hc, lookup: net.DefaultResolver.LookupIPAddr, cache: make(map[string]CacheEntry)}, nil
}
func (c *Client) Close() { c.http.CloseIdleConnections() }
func (c *Client) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	clear(c.cache)
	c.epoch++
	c.hits = 0
	c.misses = 0
}
func (c *Client) prune(now time.Time) {
	for k, v := range c.cache {
		if !now.Before(v.ExpiresAt) {
			delete(c.cache, k)
		}
	}
}
func remaining(end, now time.Time) int         { return max(0, int((end.Sub(now)+time.Second-1)/time.Second)) }
func copyResult(r ResolveResult) ResolveResult { r.IPs = slices.Clone(r.IPs); return r }
func (c *Client) Stats() CacheStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.prune(time.Now())
	s := CacheStats{Hits: c.hits, Misses: c.misses, Entries: len(c.cache)}
	if n := s.Hits + s.Misses; n > 0 {
		s.HitRate = float64(s.Hits) / float64(n)
	}
	return s
}
func (c *Client) Snapshot() []CacheEntry {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	c.prune(now)
	out := make([]CacheEntry, 0, len(c.cache))
	for _, v := range c.cache {
		v.Result = copyResult(v.Result)
		v.Result.TTL = remaining(v.ExpiresAt, now)
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Result.Host < out[j].Result.Host })
	return out
}

var special = func() []netip.Prefix {
	var p []netip.Prefix
	for _, s := range strings.Fields("0.0.0.0/8 100.64.0.0/10 192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4 2001::/23 2001:db8::/32 2002::/16 3fff::/20") {
		p = append(p, netip.MustParsePrefix(s))
	}
	return p
}()
var globalV6 = netip.MustParsePrefix("2000::/3")

// CandidateIP is deliberately conservative for public GitHub endpoints.
func CandidateIP(a netip.Addr) bool {
	a = a.Unmap()
	if a.Zone() != "" || !a.IsGlobalUnicast() || a.IsPrivate() || a.Is6() && !globalV6.Contains(a) {
		return false
	}
	for _, p := range special {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

type rr struct {
	Name string
	Type int
	TTL  int
	Data string
}
type question struct {
	Name string
	Type int
}
type packet struct {
	Status   *int
	TC       bool
	Question json.RawMessage
	Answer   []rr
}

func parseQuestions(raw json.RawMessage) ([]question, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, errors.New("missing Question")
	}
	if strings.HasPrefix(trimmed, "[") {
		var qs []question
		if e := json.Unmarshal(raw, &qs); e != nil {
			return nil, e
		}
		return qs, nil
	}
	var q question
	if e := json.Unmarshal(raw, &q); e != nil {
		return nil, e
	}
	return []question{q}, nil
}
type family struct {
	ips        []string
	ttl        int
	endpoint   string
	suspicious bool
	err        error
}

func normalize(n string) string { return strings.TrimSuffix(strings.ToLower(n), ".") }
func (c *Client) query(ctx context.Context, endpoint, host string, typ int) (family, error) {
	u, e := url.Parse(endpoint)
	if e != nil {
		return family{}, e
	}
	q := u.Query()
	q.Set("name", host)
	q.Set("type", map[int]string{1: "A", 28: "AAAA"}[typ])
	u.RawQuery = q.Encode()
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if e != nil {
		return family{}, e
	}
	req.Header.Set("Accept", "application/dns-json")
	resp, e := c.http.Do(req)
	if e != nil {
		return family{}, e
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return family{}, fmt.Errorf("HTTP status %d", resp.StatusCode)
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, (64<<10)+1))
	if e != nil {
		return family{}, e
	}
	if len(b) > 64<<10 {
		return family{}, errors.New("oversized DNS reply")
	}
	var m packet
	if e = json.Unmarshal(b, &m); e != nil {
		return family{}, e
	}
	qs, qe := parseQuestions(m.Question)
	if qe != nil || m.Status == nil || m.TC || len(qs) != 1 || normalize(qs[0].Name) != host || qs[0].Type != typ {
		return family{}, errors.New("incomplete or mismatched DNS reply")
	}
	if *m.Status != 0 {
		return family{}, fmt.Errorf("DNS status %d", *m.Status)
	}
	f := family{ttl: c.cfg.MaxTTL, endpoint: endpoint}
	cn := map[string]rr{}
	for _, r := range m.Answer {
		if r.Type == 5 {
			cn[normalize(r.Name)] = r
		}
	}
	owner := host
	seen := map[string]bool{}
	for {
		r, ok := cn[owner]
		if !ok {
			break
		}
		if seen[owner] || len(seen) >= 16 {
			return f, errors.New("CNAME cycle or excessive depth")
		}
		seen[owner] = true
		f.ttl = min(f.ttl, max(0, r.TTL))
		owner = normalize(r.Data)
	}
	ipSeen := map[string]bool{}
	for _, r := range m.Answer {
		if r.Type != typ || normalize(r.Name) != owner {
			continue
		}
		a, e := netip.ParseAddr(r.Data)
		if e != nil || a.Is4() != (typ == 1) || !CandidateIP(a) {
			f.suspicious = true
			continue
		}
		ip := a.Unmap().String()
		if !ipSeen[ip] {
			f.ips = append(f.ips, ip)
			ipSeen[ip] = true
		}
		f.ttl = min(f.ttl, max(0, r.TTL))
	}
	if len(f.ips) == 0 && f.suspicious {
		return f, errors.New("only invalid or non-public answers")
	}
	return f, nil
}
func (c *Client) resolveFamily(ctx context.Context, h string, typ int) family {
	var errs []error
	flag := false
	for _, u := range append([]string{c.cfg.DoHURL}, c.cfg.FallbackDoH...) {
		if ctx.Err() != nil {
			break
		}
		epCtx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		f, e := c.query(epCtx, u, h, typ)
		cancel()
		flag = flag || f.suspicious
		if e == nil {
			f.suspicious = flag
			return f
		}
		errs = append(errs, fmt.Errorf("%s: %w", u, e))
	}
	return family{suspicious: flag, err: errors.Join(errs...)}
}
func (c *Client) system(ctx context.Context, h string) string {
	ctx, cancel := context.WithTimeout(ctx, 1200*time.Millisecond)
	defer cancel()
	ips, e := c.lookup(ctx, h+".")
	if e != nil || len(ips) == 0 {
		return "system_dns_unavailable"
	}
	for _, v := range ips {
		a, ok := netip.AddrFromSlice(v.IP)
		if !ok || !CandidateIP(a) {
			return "system_dns_nonpublic"
		}
	}
	// Different public CDN answers are normal, not evidence of interference.
	return ""
}
func (c *Client) Resolve(ctx context.Context, host string) ResolveResult {
	start := time.Now()
	h, e := config.CanonicalHost(host)
	r := ResolveResult{Host: h, IPs: []string{}}
	if e != nil || c.cfg.ModeFor(h) != "optimize" {
		r.Error = "not an optimized GitHub rule"
		return r
	}
	if ctx.Err() != nil {
		r.Error = ctx.Err().Error()
		return r
	}
	c.mu.Lock()
	now := time.Now()
	v, ok := c.cache[h]
	if ok && now.Before(v.ExpiresAt) {
		c.hits++
		c.mu.Unlock()
		r = copyResult(v.Result)
		r.TTL = remaining(v.ExpiresAt, now)
		r.FromCache = true
		r.RTTMs = time.Since(start).Milliseconds()
		return r
	}
	delete(c.cache, h)
	c.misses++
	epoch := c.epoch
	c.mu.Unlock()
	sys := make(chan string, 1)
	go func() { sys <- c.system(ctx, h) }()
	ach := make(chan family, 1)
	go func() { ach <- c.resolveFamily(ctx, h, 1) }()
	aaaa := c.resolveFamily(ctx, h, 28)
	a := <-ach
	sysdiag := <-sys
	ttl := c.cfg.MaxTTL
	var sources, diag []string
	var errs []error
	for _, f := range []family{a, aaaa} {
		if f.suspicious {
			r.SuspectedPollution = true
			if !slices.Contains(diag, "doh_nonpublic_or_invalid") {
				diag = append(diag, "doh_nonpublic_or_invalid")
			}
		}
		if f.err != nil {
			errs = append(errs, f.err)
			continue
		}
		if len(f.ips) > 0 {
			for _, ip := range f.ips {
				if !slices.Contains(r.IPs, ip) {
					r.IPs = append(r.IPs, ip)
				}
			}
			ttl = min(ttl, f.ttl)
			if !slices.Contains(sources, f.endpoint) {
				sources = append(sources, f.endpoint)
			}
		}
	}
	if sysdiag != "" {
		diag = append(diag, sysdiag)
		if sysdiag == "system_dns_nonpublic" || len(r.IPs) > 0 {
			r.SuspectedPollution = true
		}
	}
	if len(errs) > 0 && len(r.IPs) > 0 {
		diag = append(diag, "partial_family_failure")
	}
	r.Source = strings.Join(sources, ",")
	r.Diagnostic = strings.Join(diag, ",")
	r.RTTMs = time.Since(start).Milliseconds()
	if ctx.Err() != nil {
		r.Error = ctx.Err().Error()
		return r
	}
	if len(r.IPs) == 0 {
		r.Error = "no usable A/AAAA records"
		if e := errors.Join(errs...); e != nil {
			r.Error += ": " + e.Error()
		}
		return r
	}
	r.TTL = max(c.cfg.MinTTL, ttl)
	if len(errs) > 0 {
		return r
	} // Retry a failed family on the next lookup.
	c.mu.Lock()
	defer c.mu.Unlock()
	if epoch == c.epoch {
		now := time.Now()
		c.prune(now)
		if _, ok := c.cache[h]; !ok && len(c.cache) >= c.cfg.CacheLimit {
			var key string
			var first time.Time
			for k, v := range c.cache {
				if key == "" || v.ExpiresAt.Before(first) || (v.ExpiresAt.Equal(first) && k < key) {
					key = k
					first = v.ExpiresAt
				}
			}
			delete(c.cache, key)
		}
		c.cache[h] = CacheEntry{copyResult(r), now.Add(time.Duration(r.TTL) * time.Second)}
	}
	return r
}
