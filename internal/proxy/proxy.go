// SPDX-License-Identifier: GPL-3.0-or-later
package proxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lemonhub-io/micarill/internal/config"
	"github.com/lemonhub-io/micarill/internal/doh"
	"github.com/lemonhub-io/micarill/internal/mitm"
	"github.com/lemonhub-io/micarill/internal/probe"
)

type LogEntry struct {
	Time       time.Time `json:"time"`
	Level      string    `json:"level"`
	Host       string    `json:"host"`
	Mode       string    `json:"mode"`
	Message    string    `json:"message"`
	DurationMs int64     `json:"durationMs"`
}
type LogBuffer struct {
	mu             sync.Mutex
	rows           []LogEntry
	capacity, next int
}

func NewLogBuffer(capacity int) *LogBuffer { return &LogBuffer{capacity: max(1, capacity)} }
func (b *LogBuffer) add(e LogEntry) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.rows) < b.capacity {
		b.rows = append(b.rows, e)
	} else {
		b.rows[b.next] = e
		b.next = (b.next + 1) % b.capacity
	}
}
func (b *LogBuffer) Entries(limit int) []LogEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(b.rows)
	if limit <= 0 || limit > n {
		limit = n
	}
	out := make([]LogEntry, 0, limit)
	for i := 0; i < limit; i++ {
		out = append(out, b.rows[(b.next+n-1-i)%n])
	}
	return out
}
func (b *LogBuffer) Clear() { b.mu.Lock(); defer b.mu.Unlock(); b.rows = nil; b.next = 0 }

type Ranker interface {
	Rank(context.Context, string, bool) ([]probe.Result, error)
}
type ranked struct {
	rows    []probe.Result
	expires time.Time
	err     error
}
type flight struct {
	done    chan struct{}
	value   ranked
	waiters int
	cancel  context.CancelFunc
}

// Router owns immutable configuration and a per-generation rank cache.
type Router struct {
	cfg           config.Config
	ranker        Ranker
	health        *probe.HealthTracker
	logs          *LogBuffer
	ctx           context.Context
	cancel        context.CancelFunc
	transport     *http.Transport
	mitmTransport *http.Transport
	authority     *mitm.Authority
	upstreamRoots *x509.CertPool
	mu            sync.Mutex
	cache         map[string]ranked
	flights       map[string]*flight
	dial          func(context.Context, string, string) (net.Conn, error)
}

func NewRouter(cfg config.Config, p Ranker, h *probe.HealthTracker, logs *LogBuffer) (*Router, error) {
	if e := cfg.Validate(); e != nil {
		return nil, e
	}
	if p == nil || h == nil || logs == nil {
		return nil, errors.New("router dependencies required")
	}
	var authority *mitm.Authority
	if cfg.TLSMitm {
		dir, e := config.Dir()
		if e != nil {
			return nil, e
		}
		authority, e = mitm.LoadOrCreate(dir)
		if e != nil {
			return nil, e
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &Router{cfg: cfg.Clone(), ranker: p, health: h, logs: logs, ctx: ctx, cancel: cancel, cache: make(map[string]ranked), flights: make(map[string]*flight), authority: authority, dial: (&net.Dialer{Timeout: 6 * time.Second, KeepAlive: 30 * time.Second}).DialContext}
	r.transport = &http.Transport{Proxy: nil, DialContext: r.DialContext, MaxIdleConns: 64, MaxIdleConnsPerHost: 4, MaxConnsPerHost: 32, IdleConnTimeout: 45 * time.Second, ResponseHeaderTimeout: 30 * time.Second, MaxResponseHeaderBytes: 1 << 20, ExpectContinueTimeout: time.Second, DisableCompression: true}
	if authority != nil {
		r.mitmTransport = &http.Transport{Proxy: nil, DialTLSContext: r.dialTLSUpstream, MaxIdleConns: 64, MaxIdleConnsPerHost: 4, MaxConnsPerHost: 32, IdleConnTimeout: 45 * time.Second, ResponseHeaderTimeout: 30 * time.Second, MaxResponseHeaderBytes: 1 << 20, ExpectContinueTimeout: time.Second, DisableCompression: true, TLSNextProto: make(map[string]func(string, *tls.Conn) http.RoundTripper)}
	}
	return r, nil
}
func (r *Router) Close() {
	r.cancel()
	r.transport.CloseIdleConnections()
	if r.mitmTransport != nil {
		r.mitmTransport.CloseIdleConnections()
	}
}
func (r *Router) log(level, host, mode, msg string, start time.Time) {
	levels := map[string]int{"debug": 0, "info": 1, "warn": 2, "error": 3}
	if levels[level] < levels[r.cfg.LogLevel] {
		return
	}
	r.logs.add(LogEntry{Time: time.Now().UTC(), Level: level, Host: host, Mode: mode, Message: msg, DurationMs: time.Since(start).Milliseconds()})
}
func (r *Router) linked(ctx context.Context) (context.Context, func()) {
	c, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(r.ctx, cancel)
	if r.ctx.Err() != nil {
		cancel()
	}
	return c, func() { stop(); cancel() }
}

// Rank shares one bounded selection job per exact rule. Caller cancellation does not
// poison selection for other clients; no remaining waiters cancels the job.
func (r *Router) Rank(ctx context.Context, host string, head, force bool) ([]probe.Result, error) {
	h, e := config.CanonicalHost(host)
	if e != nil {
		return nil, e
	}
	if !r.cfg.PreferIP || r.cfg.ModeFor(h) != "optimize" {
		return nil, errors.New("IP selection disabled for this host")
	}
	ctx, done := r.linked(ctx)
	defer done()
	if e = ctx.Err(); e != nil {
		return nil, e
	}
	// HEAD is an explicitly requested diagnostic and must not reuse a TCP-only sample.
	if head {
		c, cancel := context.WithTimeout(ctx, 40*time.Second)
		defer cancel()
		return r.ranker.Rank(c, h, true)
	}
	r.mu.Lock()
	if f := r.flights[h]; f != nil {
		f.waiters++
		r.mu.Unlock()
		return r.await(ctx, h, f)
	}
	if v, ok := r.cache[h]; !force && ok && time.Now().Before(v.expires) {
		r.mu.Unlock()
		return slices.Clone(v.rows), v.err
	}
	c, cancel := context.WithTimeout(r.ctx, 40*time.Second)
	f := &flight{done: make(chan struct{}), waiters: 1, cancel: cancel}
	r.flights[h] = f
	r.mu.Unlock()
	go func() {
		defer cancel()
		rows, e := r.ranker.Rank(c, h, false)
		ttl := time.Duration(min(r.cfg.RefreshSeconds, r.cfg.MaxTTL)) * time.Second
		if e != nil {
			ttl = min(ttl, 5*time.Second)
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		f.value = ranked{slices.Clone(rows), time.Now().Add(ttl), e}
		if r.flights[h] == f {
			r.cache[h] = f.value
			delete(r.flights, h)
		}
		close(f.done)
	}()
	return r.await(ctx, h, f)
}
func (r *Router) await(ctx context.Context, h string, f *flight) ([]probe.Result, error) {
	defer func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		f.waiters--
		if f.waiters == 0 && r.flights[h] == f {
			delete(r.flights, h)
			f.cancel()
		}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-f.done:
		return slices.Clone(f.value.rows), f.value.err
	}
}

func target(s string) (host, port string, err error) {
	h, p, e := net.SplitHostPort(s)
	if e != nil {
		return "", "", errors.New("expected host:port")
	}
	n, e := strconv.Atoi(p)
	if e != nil || n < 1 || n > 65535 || p != strconv.Itoa(n) {
		return "", "", errors.New("invalid destination port")
	}
	if a, e := netip.ParseAddr(h); e == nil {
		if a.Zone() != "" {
			return "", "", errors.New("scoped IP not supported")
		}
		return a.String(), p, nil
	}
	l := strings.ToLower(strings.TrimSuffix(h, "."))
	if len(l) == 0 || len(l) > 253 {
		return "", "", errors.New("invalid host")
	}
	for _, part := range strings.Split(l, ".") {
		if len(part) == 0 || len(part) > 63 || part[0] == '-' || part[len(part)-1] == '-' {
			return "", "", errors.New("invalid host")
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", "", errors.New("invalid host")
			}
		}
	}
	return l, p, nil
}
func (r *Router) dialOrigin(ctx context.Context, network, addr string) (net.Conn, error) {
	c, e := r.dial(ctx, network, addr)
	if e != nil {
		return nil, e
	}
	// Block self-proxy loops, including DNS aliases of the listening address.
	if actual, e := netip.ParseAddrPort(c.RemoteAddr().String()); e == nil {
		if local, e := netip.ParseAddrPort(r.cfg.ListenAddr); e == nil && actual.Port() == local.Port() && actual.Addr().Unmap() == local.Addr().Unmap() {
			c.Close()
			return nil, errors.New("proxy cannot connect to itself")
		}
	}
	return c, nil
}
func (r *Router) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	ctx, done := r.linked(ctx)
	defer done()
	ctx, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()
	h, p, e := target(addr)
	if e != nil {
		return nil, e
	}
	mode := r.cfg.ModeFor(h)
	start := time.Now()
	// Keep the original target for default DNS, including a caller's absolute DNS name.
	if mode != "optimize" || !r.cfg.PreferIP {
		return r.dialOrigin(ctx, network, addr)
	}
	selectCtx, finishSelection := context.WithTimeout(ctx, 42*time.Second)
	defer finishSelection()
	rows, rankErr := r.Rank(selectCtx, h, false, false)
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	states := map[string]string{}
	for _, v := range r.health.Snapshot() {
		if v.Host == h {
			states[v.IP] = v.State
		}
	}
	var failures []error
	if rankErr != nil {
		failures = append(failures, rankErr)
	}
	for _, v := range rows {
		if selectCtx.Err() != nil {
			break
		}
		a, e := netip.ParseAddr(v.IP)
		if e != nil || !doh.CandidateIP(a) || !v.OK || states[v.IP] == "open" {
			continue
		}
		t := time.Now()
		cctx, stop := context.WithTimeout(selectCtx, time.Duration(r.cfg.ProbeTimeoutMs)*time.Millisecond)
		c, e := r.dialOrigin(cctx, network, net.JoinHostPort(a.String(), p))
		stop()
		if ctx.Err() != nil {
			if c != nil {
				c.Close()
			}
			return nil, ctx.Err()
		}
		if selectCtx.Err() != nil {
			if c != nil {
				c.Close()
			}
			break
		}
		r.health.Record(h, a.String(), time.Since(t), e == nil)
		if e == nil {
			r.log("debug", h, mode, "selected IP connected", start)
			return c, nil
		}
		failures = append(failures, e)
	}
	finishSelection()
	if !r.cfg.AutoFallback {
		return nil, fmt.Errorf("no selected endpoint available: %w", errors.Join(append(failures, errors.New("fallback disabled"))...))
	}
	r.log("warn", h, mode, "selected endpoints unavailable; using system DNS", start)
	t := time.Now()
	c, e := r.dialOrigin(ctx, network, addr)
	if ctx.Err() == nil {
		if e == nil {
			r.health.Record(h, "system-dns", time.Since(t), true)
			if a, parseErr := netip.ParseAddrPort(c.RemoteAddr().String()); parseErr == nil {
				r.health.Record(h, a.Addr().Unmap().String(), time.Since(t), true)
			}
		} else {
			r.health.Record(h, "system-dns", time.Since(t), false)
		}
	}
	return c, e
}

func (r *Router) dialTLSUpstream(ctx context.Context, network, addr string) (net.Conn, error) {
	h, _, e := target(addr)
	if e != nil {
		return nil, e
	}
	raw, e := r.DialContext(ctx, network, addr)
	if e != nil {
		return nil, e
	}
	hctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn := tls.Client(raw, mitm.UpstreamTLSConfig(h, r.upstreamRoots))
	if e = conn.HandshakeContext(hctx); e != nil {
		raw.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, e
	}
	return conn, nil
}

// PAC routes exact optimized hosts only. All other destinations are DIRECT;
// an unavailable optimizer is not silently bypassed by this PAC.
func PAC(listenAddr string, rules []config.Rule) string {
	hosts := make([]string, 0, len(rules))
	for _, r := range rules {
		if h, e := config.CanonicalHost(r.Host); e == nil && r.Mode == "optimize" {
			hosts = append(hosts, h)
		}
	}
	js, _ := json.Marshal(hosts)
	proxy, _ := json.Marshal("PROXY " + listenAddr)
	return "function FindProxyForURL(url, host) {\n  host = host.toLowerCase().replace(/\\.$/, \"\");\n  var hosts = " + string(js) + ";\n  for (var i = 0; i < hosts.length; i++) { if (host === hosts[i]) return " + string(proxy) + "; }\n  return \"DIRECT\";\n}\n"
}

type Server struct {
	srv      *http.Server
	listener net.Listener
	router   atomic.Pointer[Router]
	mu       sync.Mutex
	closing  bool
	conns    map[net.Conn]struct{}
	done     chan struct{}
	err      error
	slots    chan struct{}
}

func Start(addr string, r *Router) (*Server, error) {
	if r == nil || addr != r.cfg.ListenAddr {
		return nil, errors.New("listener/config mismatch")
	}
	if e := r.cfg.Validate(); e != nil {
		return nil, e
	}
	ln, e := net.Listen("tcp", addr)
	if e != nil {
		return nil, e
	}
	s := &Server{listener: ln, conns: make(map[net.Conn]struct{}), done: make(chan struct{}), slots: make(chan struct{}, 256)}
	s.router.Store(r)
	s.srv = &http.Server{Handler: s, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 64 << 10}
	go func() {
		e := s.srv.Serve(ln)
		s.mu.Lock()
		if !errors.Is(e, http.ErrServerClosed) {
			s.err = e
		}
		close(s.done)
		s.mu.Unlock()
	}()
	return s, nil
}
func (s *Server) Replace(r *Router) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.router.Load()
	if s.closing || r == nil || r.cfg.ListenAddr != old.cfg.ListenAddr {
		return errors.New("cannot replace router")
	}
	s.router.Store(r)
	return nil
}
func (s *Server) Done() <-chan struct{} { return s.done }
func (s *Server) Err() error            { s.mu.Lock(); defer s.mu.Unlock(); return s.err }
func (s *Server) Close() {
	s.mu.Lock()
	if !s.closing {
		s.closing = true
		for c := range s.conns {
			c.Close()
		}
	}
	s.mu.Unlock()
	s.srv.Close()
	s.listener.Close()
	<-s.done
}
func (s *Server) add(c, up net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closing {
		return false
	}
	s.conns[c] = struct{}{}
	s.conns[up] = struct{}{}
	return true
}
func (s *Server) remove(c, up net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	delete(s.conns, up)
	s.mu.Unlock()
}
func loopback(remote string) bool {
	h, _, e := net.SplitHostPort(remote)
	if e != nil {
		return false
	}
	a, e := netip.ParseAddr(h)
	return e == nil && a.Unmap().IsLoopback()
}
func (s *Server) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if !loopback(req.RemoteAddr) {
		http.Error(w, "loopback only", http.StatusForbidden)
		return
	}
	r := s.router.Load()
	if req.Method == http.MethodGet && req.URL.Host == "" && req.URL.Path == "/pac" {
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		w.Header().Set("Cache-Control", "no-store")
		io.WriteString(w, PAC(r.cfg.ListenAddr, r.cfg.Rules))
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		http.Error(w, "proxy busy", http.StatusServiceUnavailable)
		return
	}
	ctx, done := r.linked(req.Context())
	defer done()
	if req.Method == http.MethodConnect {
		s.connect(ctx, w, req, r)
		return
	}
	s.forward(ctx, w, req, r)
}
func (s *Server) connect(ctx context.Context, w http.ResponseWriter, req *http.Request, r *Router) {
	addr := req.URL.Host
	h, port, e := target(addr)
	if e != nil || req.URL.Path != "" || req.URL.Scheme != "" || req.URL.RawQuery != "" || req.URL.User != nil || req.ContentLength != 0 || len(req.TransferEncoding) != 0 {
		http.Error(w, "invalid CONNECT authority", http.StatusBadRequest)
		return
	}
	start := time.Now()
	mode := r.cfg.ModeFor(h)
	if r.cfg.TLSMitm && r.authority != nil && r.mitmTransport != nil && port == "443" && mode != "bypass" {
		if _, e := config.CanonicalHost(h); e == nil {
			s.connectMITM(ctx, w, req, r, h, mode, start)
			return
		}
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "HTTP/1.1 CONNECT required", http.StatusHTTPVersionNotSupported)
		return
	}
	up, e := r.DialContext(ctx, "tcp", addr)
	if e != nil {
		r.log("warn", h, mode, "CONNECT dial failed", start)
		http.Error(w, "origin connection failed", http.StatusBadGateway)
		return
	}
	defer up.Close()
	c, buf, e := hj.Hijack()
	if e != nil {
		return
	}
	defer c.Close()
	if !s.add(c, up) {
		return
	}
	defer s.remove(c, up)
	cancel := context.AfterFunc(ctx, func() { c.Close(); up.Close() })
	defer cancel()
	c.SetDeadline(time.Time{})
	if _, e = buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); e != nil {
		return
	}
	if e = buf.Flush(); e != nil {
		return
	}
	r.log("info", h, mode, "CONNECT established (opaque TCP)", start)
	// Preserve bytes already buffered by the HTTP parser. Half-close directions
	// independently so a Git/LFS upload can finish while its response drains.
	finished := make(chan struct{}, 2)
	copyHalf := func(dst net.Conn, src io.Reader) {
		_, e := io.Copy(dst, src)
		if e != nil {
			c.Close()
			up.Close()
		} else if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		} else {
			dst.Close()
		}
		finished <- struct{}{}
	}
	go copyHalf(up, buf.Reader)
	go copyHalf(c, up)
	<-finished
	<-finished
}

type bufferedConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

var errHeaderTooLarge = errors.New("request headers too large")

type headerLimitReader struct {
	r         io.Reader
	remaining int64
	limited   bool
}

func (l *headerLimitReader) Read(p []byte) (int, error) {
	if l.limited {
		if l.remaining <= 0 {
			return 0, errHeaderTooLarge
		}
		if int64(len(p)) > l.remaining {
			p = p[:l.remaining]
		}
	}
	n, err := l.r.Read(p)
	if l.limited {
		l.remaining -= int64(n)
	}
	return n, err
}

func writeMITMError(conn net.Conn, req *http.Request, code int, message string) {
	body := message + "\n"
	res := &http.Response{
		StatusCode:    code,
		Status:        fmt.Sprintf("%d %s", code, http.StatusText(code)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": []string{"text/plain; charset=utf-8"}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Close:         true,
		Request:       req,
	}
	_ = res.Write(conn)
}

func requestHostFor(raw, expected string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return expected, nil
	}
	host := s
	if h, port, err := net.SplitHostPort(s); err == nil {
		if port != "443" {
			return "", errors.New("unexpected port")
		}
		host = h
	} else if strings.Contains(s, ":") {
		return "", errors.New("invalid host")
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host != expected {
		return "", errors.New("host mismatch")
	}
	return host, nil
}

func (s *Server) connectMITM(ctx context.Context, w http.ResponseWriter, req *http.Request, r *Router, host, mode string, start time.Time) {
	tlsCfg, e := r.authority.ServerConfig(host)
	if e != nil {
		http.Error(w, "local TLS setup failed", http.StatusInternalServerError)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "HTTP/1.1 CONNECT required", http.StatusHTTPVersionNotSupported)
		return
	}
	c, buf, e := hj.Hijack()
	if e != nil {
		return
	}
	defer c.Close()
	if !s.add(c, c) {
		return
	}
	defer s.remove(c, c)
	cancel := context.AfterFunc(ctx, func() { c.Close() })
	defer cancel()
	c.SetDeadline(time.Time{})
	if _, e = buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); e != nil {
		return
	}
	if e = buf.Flush(); e != nil {
		return
	}
	r.log("info", host, mode, "CONNECT established (local TLS termination)", start)
	client := tls.Server(&bufferedConn{Conn: c, r: buf.Reader}, tlsCfg)
	hctx, hcancel := context.WithTimeout(ctx, 15*time.Second)
	e = client.HandshakeContext(hctx)
	hcancel()
	if e != nil {
		r.log("warn", host, mode, "client TLS handshake failed", start)
		return
	}
	defer client.Close()
	s.serveMITM(ctx, client, host, mode, r, start)
}

func (s *Server) serveMITM(ctx context.Context, conn *tls.Conn, host, mode string, r *Router, start time.Time) {
	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	hr := &headerLimitReader{r: conn}
	reader := bufio.NewReader(hr)
	for {
		hr.remaining = 64 << 10
		hr.limited = true
		_ = conn.SetReadDeadline(time.Now().Add(60 * time.Second))
		in, e := http.ReadRequest(reader)
		hr.limited = false
		_ = conn.SetReadDeadline(time.Time{})
		if e != nil {
			if errors.Is(e, errHeaderTooLarge) {
				writeMITMError(conn, &http.Request{Method: http.MethodGet}, http.StatusRequestHeaderFieldsTooLarge, "request headers too large")
			}
			return
		}
		if _, e = requestHostFor(in.Host, host); e != nil {
			writeMITMError(conn, in, http.StatusMisdirectedRequest, "unexpected Host header for "+host)
			return
		}
		if in.URL.User != nil || in.URL.Fragment != "" {
			writeMITMError(conn, in, http.StatusBadRequest, "unsupported request target")
			return
		}
		if in.Method == http.MethodConnect {
			writeMITMError(conn, in, http.StatusMethodNotAllowed, "CONNECT is not supported in local TLS interception")
			return
		}
		if in.Header.Get("Upgrade") != "" {
			writeMITMError(conn, in, http.StatusNotImplemented, "HTTP Upgrade is not supported in local TLS interception")
			return
		}
		if expect := in.Header.Get("Expect"); expect != "" {
			if !strings.EqualFold(strings.TrimSpace(expect), "100-continue") {
				writeMITMError(conn, in, http.StatusExpectationFailed, "unsupported Expect header")
				return
			}
			if _, e = conn.Write([]byte("HTTP/1.1 100 Continue\r\n\r\n")); e != nil {
				return
			}
		}
		reqStart := time.Now()
		out := in.Clone(reqCtx)
		out.RequestURI = ""
		out.URL.Scheme = "https"
		out.URL.Host = host
		out.Host = host
		out.Close = false
		out.Header.Del("Expect")
		stripHop(out.Header)
		out.TransferEncoding = nil
		out.Trailer = in.Trailer
		res, e := r.mitmTransport.RoundTrip(out)
		if e != nil {
			if reqCtx.Err() != nil {
				return
			}
			r.log("warn", host, mode, "HTTPS origin request failed", reqStart)
			writeMITMError(conn, in, http.StatusBadGateway, "origin request failed")
			return
		}
		res.Request = out
		stripHop(res.Header)
		if in.Close || res.Close {
			res.Close = true
		}
		if res.Body == nil {
			res.Body = http.NoBody
		}
		e = res.Write(conn)
		res.Body.Close()
		if e != nil {
			if reqCtx.Err() == nil {
				r.log("warn", host, mode, "HTTPS response interrupted", reqStart)
			}
			return
		}
		r.log("debug", host, mode, "HTTPS response forwarded with no-SNI upstream", reqStart)
		if in.Close || res.Close {
			return
		}
	}
}
func stripHop(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, name := range strings.Split(v, ",") {
			h.Del(strings.TrimSpace(name))
		}
	}
	for _, name := range []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"} {
		h.Del(name)
	}
}
func (s *Server) forward(ctx context.Context, w http.ResponseWriter, req *http.Request, r *Router) {
	u := req.URL
	if u.Scheme != "http" || u.Host == "" || u.User != nil || u.Opaque != "" || u.Fragment != "" || req.Header.Get("Upgrade") != "" {
		http.Error(w, "absolute HTTP URL or HTTPS CONNECT required", http.StatusBadRequest)
		return
	}
	port := u.Port()
	if port == "" {
		port = "80"
	}
	h, _, e := target(net.JoinHostPort(u.Hostname(), port))
	if e != nil {
		http.Error(w, "invalid origin", http.StatusBadRequest)
		return
	}
	start := time.Now()
	mode := r.cfg.ModeFor(h)
	out := req.Clone(ctx)
	out.RequestURI = ""
	out.Host = u.Host
	out.Close = false
	stripHop(out.Header)
	out.TransferEncoding = nil
	out.Trailer = req.Trailer
	res, e := r.transport.RoundTrip(out)
	if e != nil {
		r.log("warn", h, mode, "HTTP origin request failed", start)
		http.Error(w, "origin request failed", http.StatusBadGateway)
		return
	}
	defer res.Body.Close()
	stripHop(res.Header)
	for k, values := range res.Header {
		for _, v := range values {
			w.Header().Add(k, v)
		}
	}
	for k := range res.Trailer {
		w.Header().Add("Trailer", k)
	}
	w.WriteHeader(res.StatusCode)
	_, e = io.Copy(w, res.Body)
	if e != nil {
		r.log("warn", h, mode, "HTTP response interrupted", start)
		panic(http.ErrAbortHandler)
	}
	for k, v := range res.Trailer {
		w.Header()[k] = v
	}
	r.log("info", h, mode, "HTTP response forwarded", start)
}
