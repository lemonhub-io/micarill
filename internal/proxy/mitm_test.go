// SPDX-License-Identifier: GPL-3.0-or-later
package proxy

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lemonhub-io/micarill/internal/config"
	"github.com/lemonhub-io/micarill/internal/probe"
)

type noRanker struct{}

func (noRanker) Rank(context.Context, string, bool) ([]probe.Result, error) {
	return nil, context.Canceled
}

func testOriginCert(t *testing.T, names ...string) (*x509.Certificate, *x509.CertPool, tls.Certificate) {
	t.Helper()
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test Origin CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, e := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	ca, e := x509.ParseCertificate(caDER)
	if e != nil {
		t.Fatal(e)
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     names,
	}
	leafDER, e := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &key.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	leaf, e := x509.ParseCertificate(leafDER)
	if e != nil {
		t.Fatal(e)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return ca, pool, tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: key, Leaf: leaf}
}

func freeListenAddr(t *testing.T) string {
	t.Helper()
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	addr := l.Addr().String()
	l.Close()
	return addr
}

func openMITMTunnel(t *testing.T, proxyAddr, host string, roots *x509.CertPool) *tls.Conn {
	t.Helper()
	raw, e := net.DialTimeout("tcp", proxyAddr, 2*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	if _, e = fmt.Fprintf(raw, "CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n", host, host); e != nil {
		raw.Close()
		t.Fatal(e)
	}
	br := bufio.NewReader(raw)
	res, e := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if e != nil {
		raw.Close()
		t.Fatal(e)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		raw.Close()
		t.Fatalf("CONNECT failed: %s", res.Status)
	}
	conn := tls.Client(&bufferedConn{Conn: raw, r: br}, &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12})
	if e = conn.Handshake(); e != nil {
		conn.Close()
		t.Fatal(e)
	}
	_ = conn.SetDeadline(time.Time{})
	t.Cleanup(func() { conn.Close() })
	return conn
}

func TestMITMNoSNIForwarding(t *testing.T) {
	cfgHome := t.TempDir()
	for _, key := range []string{"XDG_CONFIG_HOME", "HOME", "AppData", "APPDATA"} {
		t.Setenv(key, cfgHome)
	}
	_, roots, originCert := testOriginCert(t, "github.com")
	var mu sync.Mutex
	var snis []string
	var requests int
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests++
		mu.Unlock()
		if r.Host != "github.com" {
			t.Errorf("upstream Host = %q", r.Host)
		}
		switch r.URL.Path {
		case "/hello":
			if r.URL.RawQuery != "x=1" || r.Header.Get("X-Test") != "yes" || r.Header.Get("Proxy-Authorization") != "" {
				t.Errorf("unexpected upstream request: %s %q %v", r.URL.RequestURI(), r.Header.Get("X-Test"), r.Header)
			}
			w.Header().Set("X-Origin", "yes")
			io.WriteString(w, "hello")
		case "/post":
			if r.Header.Get("Proxy-Authorization") != "" {
				t.Errorf("upstream received Proxy-Authorization")
			}
			body, _ := io.ReadAll(r.Body)
			io.WriteString(w, "got:"+string(body))
		case "/stream":
			io.WriteString(w, "one")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			io.WriteString(w, "two")
		case "/head":
			w.Header().Set("Content-Length", "5")
			w.WriteHeader(http.StatusOK)
		case "/trailers":
			w.Header().Set("Trailer", "X-Stream-Trailer")
			io.WriteString(w, "body")
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			w.Header().Set("X-Stream-Trailer", "done")
		case "/req-trailer":
			body, _ := io.ReadAll(r.Body)
			io.WriteString(w, "trailer:"+string(body)+":"+r.Trailer.Get("X-Req-Trailer"))
		default:
			http.NotFound(w, r)
		}
	}))
	origin.TLS = &tls.Config{
		Certificates: []tls.Certificate{originCert},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			snis = append(snis, hello.ServerName)
			mu.Unlock()
			return nil, nil
		},
	}
	origin.StartTLS()
	defer origin.Close()
	originURL, e := url.Parse(origin.URL)
	if e != nil {
		t.Fatal(e)
	}
	originAddr := originURL.Host

	cfg := config.Default()
	cfg.ListenAddr = freeListenAddr(t)
	cfg.PreferIP = false
	cfg.TLSMitm = true
	logs := NewLogBuffer(50)
	health := probe.NewHealthTracker(2, time.Second, false)
	router, e := NewRouter(cfg, noRanker{}, health, logs)
	if e != nil {
		t.Fatal(e)
	}
	defer router.Close()
	router.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, originAddr)
	}
	router.upstreamRoots = roots
	srv, e := Start(cfg.ListenAddr, router)
	if e != nil {
		t.Fatal(e)
	}
	defer srv.Close()

	if router.authority == nil {
		t.Fatal("MITM authority not initialized")
	}
	caCertPEM := router.authority.CertPEM()
	block, _ := pem.Decode(caCertPEM)
	if block == nil {
		t.Fatal("invalid local CA PEM")
	}
	caCert, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)
	proxyURL, e := url.Parse("http://" + cfg.ListenAddr)
	if e != nil {
		t.Fatal(e)
	}
	tr := &http.Transport{
		Proxy:              http.ProxyURL(proxyURL),
		TLSClientConfig:    &tls.Config{RootCAs: caPool, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:  false,
		DisableCompression: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	req, e := http.NewRequest(http.MethodGet, "https://github.com/hello?x=1", nil)
	if e != nil {
		t.Fatal(e)
	}
	req.Header.Set("X-Test", "yes")
	res, e := client.Do(req)
	if e != nil {
		t.Fatal(e)
	}
	body, e := io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || res.StatusCode != 200 || string(body) != "hello" || res.Header.Get("X-Origin") != "yes" {
		t.Fatalf("GET response: status=%d body=%q header=%q err=%v", res.StatusCode, body, res.Header.Get("X-Origin"), e)
	}
	if res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || res.TLS.PeerCertificates[0].Issuer.CommonName != "MicaRill Local CA" {
		t.Fatalf("client did not verify local MITM certificate: %+v", res.TLS)
	}

	post, e := http.NewRequest(http.MethodPost, "https://github.com/post", strings.NewReader("payload"))
	if e != nil {
		t.Fatal(e)
	}
	post.Header.Set("Proxy-Authorization", "Basic secret")
	res, e = client.Do(post)
	if e != nil {
		t.Fatal(e)
	}
	body, e = io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || string(body) != "got:payload" {
		t.Fatalf("POST response: %q %v", body, e)
	}

	res, e = client.Get("https://github.com/stream")
	if e != nil {
		t.Fatal(e)
	}
	body, e = io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || string(body) != "onetwo" {
		t.Fatalf("stream response: %q %v", body, e)
	}

	res, e = client.Head("https://github.com/head")
	if e != nil {
		t.Fatal(e)
	}
	body, e = io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || res.StatusCode != 200 || res.ContentLength != 5 || len(body) != 0 {
		t.Fatalf("HEAD response: status=%d contentLength=%d body=%q err=%v", res.StatusCode, res.ContentLength, body, e)
	}

	res, e = client.Get("https://github.com/trailers")
	if e != nil {
		t.Fatal(e)
	}
	body, e = io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || string(body) != "body" || res.Trailer.Get("X-Stream-Trailer") != "done" {
		t.Fatalf("trailer response: body=%q trailer=%q err=%v", body, res.Trailer.Get("X-Stream-Trailer"), e)
	}

	expect, e := http.NewRequest(http.MethodPost, "https://github.com/post", strings.NewReader("expect-body"))
	if e != nil {
		t.Fatal(e)
	}
	expect.Header.Set("Expect", "100-continue")
	res, e = client.Do(expect)
	if e != nil {
		t.Fatal(e)
	}
	body, e = io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || res.StatusCode != 200 || string(body) != "got:expect-body" {
		t.Fatalf("Expect response: status=%d body=%q err=%v", res.StatusCode, body, e)
	}

	rawTunnel := openMITMTunnel(t, cfg.ListenAddr, "github.com", caPool)
	_ = rawTunnel.SetDeadline(time.Now().Add(5 * time.Second))
	if _, e = io.WriteString(rawTunnel, "POST /req-trailer HTTP/1.1\r\nHost: github.com\r\nTransfer-Encoding: chunked\r\nTrailer: X-Req-Trailer\r\n\r\n5\r\nhello\r\n0\r\nX-Req-Trailer: reqdone\r\n\r\n"); e != nil {
		t.Fatal(e)
	}
	trailerRes, e := http.ReadResponse(bufio.NewReader(rawTunnel), &http.Request{Method: http.MethodPost})
	if e != nil {
		t.Fatal(e)
	}
	trailerBody, e := io.ReadAll(trailerRes.Body)
	trailerRes.Body.Close()
	if e != nil || trailerRes.StatusCode != 200 || string(trailerBody) != "trailer:hello:reqdone" {
		t.Fatalf("request trailer response: status=%d body=%q err=%v", trailerRes.StatusCode, trailerBody, e)
	}
	rawTunnel.Close()

	misdirected, e := http.NewRequest(http.MethodGet, "https://github.com/hello", nil)
	if e != nil {
		t.Fatal(e)
	}
	misdirected.Host = "api.github.com"
	res, e = client.Do(misdirected)
	if e != nil {
		t.Fatal(e)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusMisdirectedRequest || !strings.Contains(string(body), "unexpected Host") {
		t.Fatalf("misdirected Host: status=%d body=%q", res.StatusCode, body)
	}

	upgrade, e := http.NewRequest(http.MethodGet, "https://github.com/hello", nil)
	if e != nil {
		t.Fatal(e)
	}
	upgrade.Header.Set("Connection", "Upgrade")
	upgrade.Header.Set("Upgrade", "websocket")
	res, e = client.Do(upgrade)
	if e != nil {
		t.Fatal(e)
	}
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusNotImplemented {
		t.Fatalf("Upgrade status=%d body=%q", res.StatusCode, body)
	}

	bigTunnel := openMITMTunnel(t, cfg.ListenAddr, "github.com", caPool)
	bigReq := "GET /hello HTTP/1.1\r\nHost: github.com\r\nX-Big: " + strings.Repeat("a", 70<<10) + "\r\n\r\n"
	go func() {
		_ = bigTunnel.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, _ = io.WriteString(bigTunnel, bigReq)
	}()
	_ = bigTunnel.SetReadDeadline(time.Now().Add(5 * time.Second))
	bigRes, e := http.ReadResponse(bufio.NewReader(bigTunnel), &http.Request{Method: http.MethodGet})
	if e != nil {
		t.Fatal(e)
	}
	bigRes.Body.Close()
	if bigRes.StatusCode != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("oversized header status=%d", bigRes.StatusCode)
	}
	bigTunnel.Close()

	mu.Lock()
	gotSNIs := append([]string(nil), snis...)
	gotRequests := requests
	mu.Unlock()
	if len(gotSNIs) == 0 {
		t.Fatal("upstream was never contacted")
	}
	for _, sni := range gotSNIs {
		if sni != "" {
			t.Fatalf("upstream received SNI %q", sni)
		}
	}
	if gotRequests < 7 {
		t.Fatalf("upstream requests = %d, want at least 7", gotRequests)
	}

	untrusted := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL), ForceAttemptHTTP2: false},
		Timeout:   5 * time.Second,
	}
	defer untrusted.Transport.(*http.Transport).CloseIdleConnections()
	if res, e = untrusted.Get("https://github.com/hello"); e == nil {
		res.Body.Close()
		t.Fatal("client without local CA trust succeeded")
	}

	found := false
	for _, entry := range logs.Entries(100) {
		if strings.Contains(entry.Message, "local TLS termination") {
			found = true
		}
	}
	if !found {
		t.Fatal("missing MITM log entry")
	}
}

func TestMITMPassthroughNonTargets(t *testing.T) {
	cfgHome := t.TempDir()
	for _, key := range []string{"XDG_CONFIG_HOME", "HOME", "AppData", "APPDATA"} {
		t.Setenv(key, cfgHome)
	}
	_, roots, originCert := testOriginCert(t, "github.com", "collector.github.com", "unknown.example.com")
	var mu sync.Mutex
	var snis []string
	origin := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "opaque:"+r.Host)
	}))
	origin.TLS = &tls.Config{
		Certificates: []tls.Certificate{originCert},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			snis = append(snis, hello.ServerName)
			mu.Unlock()
			return nil, nil
		},
	}
	origin.StartTLS()
	defer origin.Close()
	originURL, e := url.Parse(origin.URL)
	if e != nil {
		t.Fatal(e)
	}
	originAddr := originURL.Host

	cfg := config.Default()
	cfg.ListenAddr = freeListenAddr(t)
	cfg.PreferIP = false
	cfg.TLSMitm = true
	router, e := NewRouter(cfg, noRanker{}, probe.NewHealthTracker(2, time.Second, false), NewLogBuffer(50))
	if e != nil {
		t.Fatal(e)
	}
	defer router.Close()
	router.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, originAddr)
	}
	router.upstreamRoots = roots
	srv, e := Start(cfg.ListenAddr, router)
	if e != nil {
		t.Fatal(e)
	}
	defer srv.Close()
	if router.authority == nil {
		t.Fatal("MITM authority not initialized")
	}

	proxyURL, e := url.Parse("http://" + cfg.ListenAddr)
	if e != nil {
		t.Fatal(e)
	}
	tr := &http.Transport{
		Proxy:              http.ProxyURL(proxyURL),
		TLSClientConfig:    &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:  false,
		DisableCompression: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	targets := []string{
		"https://collector.github.com/pass",
		"https://unknown.example.com/pass",
		"https://github.com:8443/pass",
	}
	for _, target := range targets {
		res, e := client.Get(target)
		if e != nil {
			t.Fatalf("%s: %v", target, e)
		}
		body, e := io.ReadAll(res.Body)
		res.Body.Close()
		wantHost := res.Request.URL.Host
		if e != nil || res.StatusCode != 200 || string(body) != "opaque:"+wantHost {
			t.Fatalf("%s: status=%d body=%q err=%v", target, res.StatusCode, body, e)
		}
		if res.TLS == nil || len(res.TLS.PeerCertificates) == 0 || res.TLS.PeerCertificates[0].Issuer.CommonName != "Test Origin CA" {
			t.Fatalf("%s: did not pass through origin TLS: %+v", target, res.TLS)
		}
	}
	mu.Lock()
	gotSNIs := append([]string(nil), snis...)
	mu.Unlock()
	wantSNIs := []string{"collector.github.com", "unknown.example.com", "github.com"}
	if len(gotSNIs) != len(wantSNIs) {
		t.Fatalf("SNIs = %q, want %q", gotSNIs, wantSNIs)
	}
	for i := range wantSNIs {
		if gotSNIs[i] != wantSNIs[i] {
			t.Fatalf("SNI[%d] = %q, want %q", i, gotSNIs[i], wantSNIs[i])
		}
	}
}
