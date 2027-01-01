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
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	keyBundleName = "mitm-ca.pem"
	caCertName    = "mitm-ca.crt"
)

var defaultIdentityHosts = map[string]bool{
	"uploads.github.com":   true,
	"gist.github.com":      true,
	"collector.github.com": true,
}

type leaf struct {
	cert   *tls.Certificate
	expiry time.Time
}

// Authority owns the local CA used to terminate client TLS and issue leaf
// certificates for exact GitHub hostnames.
type Authority struct {
	cert     *x509.Certificate
	key      *ecdsa.PrivateKey
	certPEM  []byte
	keyPath  string
	certPath string
	mu       sync.Mutex
	leaves   map[string]leaf
}

// LoadOrCreate loads the local CA from dir or atomically creates one. The
// private bundle is mode 0600; the public certificate is mode 0644.
func LoadOrCreate(dir string) (*Authority, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	keyPath := filepath.Join(dir, keyBundleName)
	certPath := filepath.Join(dir, caCertName)
	raw, err := os.ReadFile(keyPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var cert *x509.Certificate
	var key *ecdsa.PrivateKey
	var certPEM []byte
	if errors.Is(err, os.ErrNotExist) {
		cert, key, certPEM, err = generateCA()
		if err != nil {
			return nil, err
		}
		created, err := installExclusive(keyPath, encodeKeyBundle(certPEM, key))
		if err != nil {
			return nil, err
		}
		if !created {
			raw, err = os.ReadFile(keyPath)
			if err != nil {
				return nil, err
			}
			cert, key, certPEM, err = parseKeyBundle(raw)
			if err != nil {
				return nil, err
			}
		}
	} else {
		cert, key, certPEM, err = parseKeyBundle(raw)
		if err != nil {
			return nil, err
		}
	}
	if err := os.Chmod(keyPath, 0600); err != nil {
		return nil, err
	}
	if err := writePublic(certPath, certPEM); err != nil {
		return nil, err
	}
	return &Authority{cert: cert, key: key, certPEM: bytes.Clone(certPEM), keyPath: keyPath, certPath: certPath, leaves: make(map[string]leaf)}, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n, nil
}

func generateCA() (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "MicaRill Local CA", Organization: []string{"MicaRill"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func encodeKeyBundle(certPEM []byte, key *ecdsa.PrivateKey) []byte {
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		panic(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	out := append([]byte{}, certPEM...)
	return append(out, keyPEM...)
}

func parseKeyBundle(raw []byte) (*x509.Certificate, *ecdsa.PrivateKey, []byte, error) {
	var cert *x509.Certificate
	var key *ecdsa.PrivateKey
	var certPEM []byte
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		switch block.Type {
		case "CERTIFICATE":
			if cert != nil {
				return nil, nil, nil, errors.New("CA bundle contains multiple certificates")
			}
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, nil, nil, err
			}
			cert = c
			certPEM = pem.EncodeToMemory(block)
		case "EC PRIVATE KEY":
			if key != nil {
				return nil, nil, nil, errors.New("CA bundle contains multiple private keys")
			}
			k, err := x509.ParseECPrivateKey(block.Bytes)
			if err != nil {
				return nil, nil, nil, err
			}
			key = k
		}
	}
	if cert == nil || key == nil || !cert.IsCA {
		return nil, nil, nil, errors.New("invalid local CA bundle")
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.X.Cmp(key.X) != 0 || pub.Y.Cmp(key.Y) != 0 {
		return nil, nil, nil, errors.New("local CA certificate and key do not match")
	}
	if time.Now().After(cert.NotAfter) || time.Now().Before(cert.NotBefore) {
		return nil, nil, nil, errors.New("local CA is outside its validity period")
	}
	return cert, key, certPEM, nil
}

func installExclusive(path string, data []byte) (bool, error) {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".micarill-ca-*")
	if err != nil {
		return false, err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(0600); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return false, err
	}
	if err = os.Link(tmp, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return false, nil
		}
		// Some filesystems do not support hard links; fall back to an exclusive create.
		dst, openErr := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if errors.Is(openErr, os.ErrExist) {
			return false, nil
		}
		if openErr != nil {
			return false, openErr
		}
		remove := func() {
			dst.Close()
			os.Remove(path)
		}
		if e := dst.Chmod(0600); e != nil {
			remove()
			return false, e
		}
		if _, e := dst.Write(data); e != nil {
			remove()
			return false, e
		}
		if e := dst.Sync(); e != nil {
			remove()
			return false, e
		}
		if e := dst.Close(); e != nil {
			os.Remove(path)
			return false, e
		}
		return true, nil
	}
	return true, nil
}

func writePublic(path string, certPEM []byte) error {
	if existing, err := os.ReadFile(path); err == nil && bytes.Equal(existing, certPEM) {
		return os.Chmod(path, 0644)
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".micarill-ca-crt-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err = f.Chmod(0644); err == nil {
		_, err = f.Write(certPEM)
	}
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func normalizeHost(host string) (string, error) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || len(h) > 253 {
		return "", errors.New("invalid TLS hostname")
	}
	for _, label := range strings.Split(h, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid TLS hostname")
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("invalid TLS hostname")
			}
		}
	}
	return h, nil
}

func (a *Authority) CertPath() string { return a.certPath }
func (a *Authority) KeyPath() string  { return a.keyPath }
func (a *Authority) CertPEM() []byte  { return bytes.Clone(a.certPEM) }

func (a *Authority) issueLeaf(host string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	cn := host
	if len(cn) > 64 {
		cn = "MicaRill Local TLS"
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"MicaRill"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(0, 0, 30),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{host},
		AuthorityKeyId:        a.cert.SubjectKeyId,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		return nil, err
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &tls.Certificate{Certificate: [][]byte{der, a.cert.Raw}, PrivateKey: key, Leaf: parsed}, nil
}

func (a *Authority) leafFor(host string) (*tls.Certificate, error) {
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if v, ok := a.leaves[host]; ok && now.Before(v.expiry.Add(-24*time.Hour)) {
		return v.cert, nil
	}
	cert, err := a.issueLeaf(host)
	if err != nil {
		return nil, err
	}
	if len(a.leaves) >= 512 {
		a.leaves = make(map[string]leaf)
	}
	a.leaves[host] = leaf{cert: cert, expiry: cert.Leaf.NotAfter}
	return cert, nil
}

// ServerConfig returns a TLS server configuration that presents a locally
// signed leaf certificate for host.
func (a *Authority) ServerConfig(host string) (*tls.Config, error) {
	h, err := normalizeHost(host)
	if err != nil {
		return nil, err
	}
	if _, err := a.leafFor(h); err != nil {
		return nil, err
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if hello.ServerName != "" {
				sni, err := normalizeHost(hello.ServerName)
				if err != nil || sni != h {
					return nil, fmt.Errorf("unexpected SNI for %s", h)
				}
			}
			return a.leafFor(h)
		},
	}, nil
}

func githubOwnedName(name string) bool {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	n = strings.TrimPrefix(n, "*.")
	for _, zone := range []string{"github.com", "githubusercontent.com", "githubassets.com"} {
		if n == zone || strings.HasSuffix(n, "."+zone) {
			return true
		}
	}
	return false
}

func certUsesGitHubIdentity(cert *x509.Certificate) bool {
	if githubOwnedName(cert.Subject.CommonName) {
		return true
	}
	for _, name := range cert.DNSNames {
		if githubOwnedName(name) {
			return true
		}
	}
	return false
}

func verifyUpstream(host string, roots *x509.CertPool, cs tls.ConnectionState) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("upstream presented no certificate")
	}
	leaf := cs.PeerCertificates[0]
	intermediates := x509.NewCertPool()
	for _, cert := range cs.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	opts := x509.VerifyOptions{
		DNSName:       host,
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	_, err := leaf.Verify(opts)
	if err == nil {
		return nil
	}
	if !defaultIdentityHosts[host] {
		return err
	}
	// These hosts return a GitHub-owned default certificate when SNI is absent.
	// Require a valid chain and a certificate identity from a GitHub zone.
	opts.DNSName = ""
	if _, chainErr := leaf.Verify(opts); chainErr != nil {
		return err
	}
	if !certUsesGitHubIdentity(leaf) {
		return err
	}
	return nil
}

// UpstreamTLSConfig validates the origin certificate and hostname while
// intentionally leaving ServerName empty so ClientHello omits SNI.
func UpstreamTLSConfig(host string, roots *x509.CertPool) *tls.Config {
	h, hostErr := normalizeHost(host)
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		// Normal verification is replaced with VerifyConnection, which validates
		// the chain and hostname without populating ServerName and triggering SNI.
		InsecureSkipVerify: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if hostErr != nil {
				return hostErr
			}
			return verifyUpstream(h, roots, cs)
		},
	}
}
