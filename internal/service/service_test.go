// SPDX-License-Identifier: GPL-3.0-or-later
package service

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lemonhub-io/micarill/internal/config"
	"github.com/lemonhub-io/micarill/internal/probe"
	"github.com/lemonhub-io/micarill/internal/proxy"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	a := l.Addr().String()
	l.Close()
	return a
}
func localConfig(t *testing.T) config.Config {
	t.Helper()
	c := config.Default()
	c.ListenAddr = freeAddr(t)
	c.PreferIP = false
	return c
}
func httpProxy(t *testing.T, addr string, base *http.Transport) *http.Client {
	t.Helper()
	u, e := url.Parse("http://" + addr)
	if e != nil {
		t.Fatal(e)
	}
	var tr *http.Transport
	if base != nil {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.Proxy = http.ProxyURL(u)
	t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 5 * time.Second}
}
func pac(t *testing.T, addr string) string {
	t.Helper()
	cl := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 2 * time.Second}
	defer cl.CloseIdleConnections()
	res, e := cl.Get("http://" + addr + "/pac")
	if e != nil {
		t.Fatal(e)
	}
	defer res.Body.Close()
	b, e := io.ReadAll(res.Body)
	if e != nil || res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/x-ns-proxy-autoconfig" {
		t.Fatal(res.Status, e)
	}
	return string(b)
}
func TestForwardAndTLSConnect(t *testing.T) {
	c := localConfig(t)
	s, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if e = s.Start(); e != nil {
		t.Fatal(e)
	}
	if e = s.Start(); e != nil {
		t.Fatal(e)
	}
	var calls atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || string(b) != "payload" || r.URL.RawQuery != "token=secret" || r.Header.Get("Proxy-Authorization") != "" || r.Header.Get("X-Hop") != "" {
			t.Errorf("incorrect forwarding: %s %s %q", r.Method, r.URL, string(b))
		}
		w.Header().Set("Connection", "X-Response-Hop")
		w.Header().Set("X-Response-Hop", "remove me")
		w.WriteHeader(201)
		io.WriteString(w, "origin")
	}))
	defer origin.Close()
	cl := httpProxy(t, c.ListenAddr, nil)
	req, e := http.NewRequest("POST", origin.URL+"/?token=secret", strings.NewReader("payload"))
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set("Proxy-Authorization", "Basic secret")
	req.Header.Set("Connection", "X-Hop")
	req.Header.Set("X-Hop", "remove")
	res, e := cl.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || res.StatusCode != 201 || string(b) != "origin" || res.Header.Get("X-Response-Hop") != "" || calls.Load() != 1 {
		t.Fatal(res.Status, string(b), e, calls.Load())
	}
	tlsOrigin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			t.Error("end-to-end TLS missing")
		}
		io.WriteString(w, "TLS endpoint")
	}))
	defer tlsOrigin.Close()
	trusted := httpProxy(t, c.ListenAddr, tlsOrigin.Client().Transport.(*http.Transport))
	res, e = trusted.Get(tlsOrigin.URL)
	if e != nil {
		t.Fatal(e)
	}
	b, e = io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || string(b) != "TLS endpoint" || res.TLS == nil || len(res.TLS.VerifiedChains) == 0 {
		t.Fatal(string(b), e)
	}
	if res, e = cl.Get(tlsOrigin.URL); e == nil {
		res.Body.Close()
		t.Fatal("proxy accepted untrusted origin TLS")
	}
	logs := s.GetLogs(100)
	if len(logs) == 0 {
		t.Fatal("missing logs")
	}
	for _, l := range logs {
		if strings.Contains(l.Message, "secret") || strings.Contains(l.Host, "secret") {
			t.Fatal("sensitive URL leaked")
		}
	}
	if e = s.Stop(); e != nil || s.GetStatus().Running {
		t.Fatal(e, s.GetStatus())
	}
}
func TestBufferedConnectAndStop(t *testing.T) {
	cfg := localConfig(t)
	s, e := New(cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if e = s.Start(); e != nil {
		t.Fatal(e)
	}
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, e := l.Accept()
		if e == nil {
			defer c.Close()
			io.Copy(c, c)
		}
	}()
	c, e := net.DialTimeout("tcp", cfg.ListenAddr, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, e = fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\nearly", l.Addr(), l.Addr()); e != nil {
		t.Fatal(e)
	}
	br := bufio.NewReader(c)
	line, e := br.ReadString('\n')
	if e != nil || !strings.Contains(line, "200") {
		t.Fatal(line, e)
	}
	for {
		line, e = br.ReadString('\n')
		if e != nil {
			t.Fatal(e)
		}
		if line == "\r\n" {
			break
		}
	}
	b := make([]byte, 5)
	if _, e = io.ReadFull(br, b); e != nil || string(b) != "early" {
		t.Fatal(string(b), e)
	}
	if e = s.Stop(); e != nil {
		t.Fatal(e)
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	if _, e = br.ReadByte(); e == nil {
		t.Fatal("CONNECT left open")
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream leaked")
	}
}
func TestSaveReplaceAndRollback(t *testing.T) {
	d := t.TempDir()
	for _, k := range []string{"XDG_CONFIG_HOME", "HOME", "AppData", "APPDATA"} {
		t.Setenv(k, d)
	}
	c := localConfig(t)
	s, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if e = s.Start(); e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(pac(t, c.ListenAddr), "\"github.com\"") {
		t.Fatal("PAC missing optimize host")
	}
	next := s.GetConfig()
	next.Rules[0].Mode = "direct"
	if s.GetConfig().Rules[0].Mode != "optimize" {
		t.Fatal("configuration aliased")
	}
	if e = s.SaveConfig(next); e != nil {
		t.Fatal(e)
	}
	if !s.GetStatus().Running || strings.Contains(pac(t, c.ListenAddr), "\"github.com\"") {
		t.Fatal("PAC did not refresh")
	}
	path, e := config.Path()
	if e != nil {
		t.Fatal(e)
	}
	before, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	busy, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer busy.Close()
	bad := next.Clone()
	bad.ListenAddr = busy.Addr().String()
	if e = s.SaveConfig(bad); e == nil {
		t.Fatal("occupied port accepted")
	}
	after, e := os.ReadFile(path)
	if e != nil || string(before) != string(after) || s.GetConfig().ListenAddr != c.ListenAddr || !s.GetStatus().Running {
		t.Fatal("rollback failed", e)
	}
	next.ListenAddr = freeAddr(t)
	if e = s.SaveConfig(next); e != nil {
		t.Fatal(e)
	}
	if !s.GetStatus().Running {
		t.Fatal("not running")
	}
	pac(t, next.ListenAddr)
	if conn, e := net.DialTimeout("tcp", c.ListenAddr, 200*time.Millisecond); e == nil {
		conn.Close()
		t.Fatal("old listener open")
	}
	if e = s.Stop(); e != nil {
		t.Fatal(e)
	}
	if _, e = s.ResetConfig(); e != nil {
		t.Fatal(e)
	}
	loaded, e := config.Load()
	if e != nil || loaded.ListenAddr != config.Default().ListenAddr {
		t.Fatal(e, loaded.ListenAddr)
	}
	sn := s.GetIntegrationSnippets()
	if !strings.Contains(sn.GitCLI, "http.https://github.com/.proxy") || !strings.Contains(sn.Shell, sn.ProxyURL) || sn.BrowserPACURL != sn.ProxyURL+"/pac" {
		t.Fatal(sn)
	}
}

type ranker struct{ calls atomic.Int32 }

func (r *ranker) Rank(ctx context.Context, host string, head bool) ([]probe.Result, error) {
	r.calls.Add(1)
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(20 * time.Millisecond):
		return []probe.Result{{Host: host, IP: "127.0.0.1", OK: true}}, nil
	}
}
func TestRoutingACLAndSingleFlight(t *testing.T) {
	c := localConfig(t)
	c.PreferIP = true
	c.AutoFallback = false
	fake := &ranker{}
	logs := proxy.NewLogBuffer(20)
	h := probe.NewHealthTracker(2, time.Second, true)
	r, e := proxy.NewRouter(c, fake, h, logs)
	if e != nil {
		t.Fatal(e)
	}
	defer r.Close()
	srv, e := proxy.Start(c.ListenAddr, r)
	if e != nil {
		t.Fatal(e)
	}
	defer srv.Close()
	req := httptest.NewRequest("GET", "http://localhost/pac", nil)
	req.RemoteAddr = "192.0.2.1:1111"
	w := httptest.NewRecorder()
	srv.ServeHTTP(w, req)
	if w.Code != 403 {
		t.Fatal(w.Code)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "bypass") }))
	defer origin.Close()
	cl := httpProxy(t, c.ListenAddr, nil)
	res, e := cl.Get(origin.URL)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if fake.calls.Load() != 0 {
		t.Fatal("bypass performed IP selection")
	}
	if conn, e := r.DialContext(context.Background(), "tcp", c.ListenAddr); e == nil {
		conn.Close()
		t.Fatal("self proxy loop")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, e := r.DialContext(context.Background(), "tcp", "github.com:443")
			if e == nil {
				conn.Close()
				t.Error("invalid IP or forbidden fallback accepted")
			}
		}()
	}
	wg.Wait()
	if fake.calls.Load() != 1 {
		t.Fatalf("expected shared selection job, got %d", fake.calls.Load())
	}
	if _, e = r.Rank(context.Background(), "ssh.github.com", false, false); e == nil {
		t.Fatal("bypass ranked")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, e = r.Rank(ctx, "github.com", false, false); !errors.Is(e, context.Canceled) {
		t.Fatal(e)
	}
}

func TestSaveConfigTogglesMITM(t *testing.T) {
	d := t.TempDir()
	for _, k := range []string{"XDG_CONFIG_HOME", "HOME", "AppData", "APPDATA"} {
		t.Setenv(k, d)
	}
	dir, e := config.Dir()
	if e != nil {
		t.Fatal(e)
	}
	keyPath := filepath.Join(dir, "mitm-ca.pem")
	certPath := filepath.Join(dir, "mitm-ca.crt")
	c := localConfig(t)
	s, e := New(c)
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if e = s.Start(); e != nil {
		t.Fatal(e)
	}
	if _, e = os.Stat(keyPath); !errors.Is(e, os.ErrNotExist) {
		t.Fatalf("MITM CA created while disabled: %v", e)
	}
	next := s.GetConfig()
	next.TLSMitm = true
	if e = s.SaveConfig(next); e != nil {
		t.Fatal(e)
	}
	if !s.GetConfig().TLSMitm || !s.GetStatus().Running {
		t.Fatal("MITM not enabled or service stopped")
	}
	for _, path := range []string{keyPath, certPath} {
		if _, e = os.Stat(path); e != nil {
			t.Fatalf("missing CA file %s: %v", path, e)
		}
	}
	sn := s.GetIntegrationSnippets()
	if !sn.TLSMitm || sn.MitmCaPath != certPath || !strings.Contains(sn.MitmTrustLinux, certPath) || !strings.Contains(sn.MitmTrustMac, certPath) || !strings.Contains(sn.MitmTrustWin, certPath) {
		t.Fatalf("MITM snippets missing: %+v", sn)
	}
	info, e := s.GetMitmCA()
	if e != nil || info.CertPath != certPath || !strings.Contains(info.CertPEM, "BEGIN CERTIFICATE") {
		t.Fatalf("MITM CA info: %+v, %v", info, e)
	}
	loaded, e := config.Load()
	if e != nil || !loaded.TLSMitm {
		t.Fatal("tlsMitm true not persisted", e)
	}
	next = s.GetConfig()
	next.TLSMitm = false
	if e = s.SaveConfig(next); e != nil {
		t.Fatal(e)
	}
	if s.GetConfig().TLSMitm || !s.GetStatus().Running {
		t.Fatal("MITM not disabled or service stopped")
	}
	if s.GetIntegrationSnippets().TLSMitm {
		t.Fatal("MITM snippets still enabled")
	}
	loaded, e = config.Load()
	if e != nil || loaded.TLSMitm {
		t.Fatal("tlsMitm false not persisted", e)
	}
}
