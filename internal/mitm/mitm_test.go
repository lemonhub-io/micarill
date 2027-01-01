// SPDX-License-Identifier: GPL-3.0-or-later
package mitm

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func issueTestCert(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, names ...string) tls.Certificate {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: names[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     names,
	}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if e != nil {
		t.Fatal(e)
	}
	leaf, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.Raw}, PrivateKey: key, Leaf: leaf}
}

func poolFor(cert *x509.Certificate) *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return pool
}

func startTLSServer(t *testing.T, cert tls.Certificate) (string, <-chan string, func()) {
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

func TestAuthorityPersistenceAndLeaf(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "micarill")
	a1, e := LoadOrCreate(dir)
	if e != nil {
		t.Fatal(e)
	}
	if runtime.GOOS != "windows" {
		for path, mode := range map[string]os.FileMode{
			filepath.Join(dir, keyBundleName): 0600,
			filepath.Join(dir, caCertName):    0644,
		} {
			info, e := os.Stat(path)
			if e != nil {
				t.Fatal(e)
			}
			if info.Mode().Perm() != mode {
				t.Fatalf("%s mode = %o, want %o", path, info.Mode().Perm(), mode)
			}
		}
	}
	a2, e := LoadOrCreate(dir)
	if e != nil {
		t.Fatal(e)
	}
	if !bytes.Equal(a1.CertPEM(), a2.CertPEM()) {
		t.Fatal("CA changed between loads")
	}
	pemBytes, e := os.ReadFile(filepath.Join(dir, caCertName))
	if e != nil || !bytes.Equal(pemBytes, a1.CertPEM()) {
		t.Fatal("public CA file mismatch", e)
	}
	cfg, e := a1.ServerConfig("github.com")
	if e != nil {
		t.Fatal(e)
	}
	leaf, e := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "github.com"})
	if e != nil {
		t.Fatal(e)
	}
	roots := poolFor(a1.cert)
	if _, e := leaf.Leaf.Verify(x509.VerifyOptions{DNSName: "github.com", Roots: roots}); e != nil {
		t.Fatal(e)
	}
	if _, e := cfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "api.github.com"}); e == nil {
		t.Fatal("unexpected SNI accepted")
	}
}

func TestUpstreamNoSNIAndFallbackVerification(t *testing.T) {
	ca, caKey, _, e := generateCA()
	if e != nil {
		t.Fatal(e)
	}
	roots := poolFor(ca)

	for _, tc := range []struct {
		name    string
		host    string
		names   []string
		wantErr bool
	}{
		{"matching hostname", "github.com", []string{"github.com"}, false},
		{"gist default identity", "gist.github.com", []string{"github.com"}, false},
		{"uploads wildcard identity", "uploads.github.com", []string{"*.githubusercontent.com"}, false},
		{"collector default identity", "collector.github.com", []string{"*.actions.githubusercontent.com"}, false},
		{"unrelated identity rejected", "gist.github.com", []string{"example.com"}, true},
		{"strict host rejects mismatch", "github.com", []string{"example.com"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := issueTestCert(t, ca, caKey, tc.names...)
			addr, sni, stop := startTLSServer(t, cert)
			defer stop()
			raw, e := net.DialTimeout("tcp", addr, 2*time.Second)
			if e != nil {
				t.Fatal(e)
			}
			conn := tls.Client(raw, UpstreamTLSConfig(tc.host, roots))
			err := conn.Handshake()
			gotSNI := <-sni
			conn.Close()
			if gotSNI != "" {
				t.Fatalf("upstream SNI = %q, want empty", gotSNI)
			}
			if (err != nil) != tc.wantErr {
				t.Fatalf("handshake error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestKeyBundleRejectsMismatch(t *testing.T) {
	_, _, certPEM, e := generateCA()
	if e != nil {
		t.Fatal(e)
	}
	otherKey, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalECPrivateKey(otherKey)
	if e != nil {
		t.Fatal(e)
	}
	bundle := append(append([]byte{}, certPEM...), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})...)
	if _, _, _, e = parseKeyBundle(bundle); e == nil {
		t.Fatal("mismatched CA bundle accepted")
	}
}
