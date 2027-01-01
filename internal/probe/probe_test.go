// SPDX-License-Identifier: GPL-3.0-or-later
package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/lemonhub-io/micarill/internal/config"
)

func probeTestCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	caKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Probe Test CA"},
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
		Subject:      pkix.Name{CommonName: "github.com"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"github.com"},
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
	return tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: key, Leaf: leaf}, pool
}

func startProbeOrigin(t *testing.T, cert tls.Certificate) (string, <-chan string, func()) {
	t.Helper()
	ln, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	sni := make(chan string, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, e := ln.Accept()
			if e != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				s := tls.Server(c, &tls.Config{
					GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
						sni <- hello.ServerName
						return &cert, nil
					},
				})
				_ = s.Handshake()
			}(conn)
		}
	}()
	return ln.Addr().String(), sni, func() {
		ln.Close()
		<-done
	}
}

func TestMeasureSNIMode(t *testing.T) {
	for _, tc := range []struct {
		name    string
		mitm    bool
		wantSNI string
	}{
		{"default sends SNI", false, "github.com"},
		{"MITM omits SNI", true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, roots := probeTestCert(t)
			originAddr, sni, stop := startProbeOrigin(t, cert)
			defer stop()
			cfg := config.Default()
			cfg.TLSMitm = tc.mitm
			p := &Prober{
				cfg:   cfg,
				roots: roots,
				dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, originAddr)
				},
			}
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			result := Result{Host: "github.com", IP: "140.82.113.4"}
			if e := p.measure(ctx, &result, false); e != nil {
				t.Fatal(e)
			}
			select {
			case got := <-sni:
				if got != tc.wantSNI {
					t.Fatalf("upstream SNI = %q, want %q", got, tc.wantSNI)
				}
			case <-time.After(time.Second):
				t.Fatal("origin did not receive TLS handshake")
			}
		})
	}
}
