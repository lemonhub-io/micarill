// SPDX-License-Identifier: GPL-3.0-or-later
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

type Rule struct {
	Host string `json:"host"`
	Mode string `json:"mode"`
}
type Config struct {
	ListenAddr       string   `json:"listenAddr"`
	DoHURL           string   `json:"dohUrl"`
	FallbackDoH      []string `json:"fallbackDoh"`
	MinTTL           int      `json:"minTtl"`
	MaxTTL           int      `json:"maxTtl"`
	CacheLimit       int      `json:"cacheLimit"`
	PreferIP         bool     `json:"preferIp"`
	Concurrency      int      `json:"concurrency"`
	ProbeTimeoutMs   int      `json:"probeTimeoutMs"`
	RefreshSeconds   int      `json:"refreshSeconds"`
	AutoFallback     bool     `json:"autoFallback"`
	FailureThreshold int      `json:"failureThreshold"`
	Rules            []Rule   `json:"rules"`
	LogLevel         string   `json:"logLevel"`
	LaunchAtLogin    bool     `json:"launchAtLogin"`
	StartMinimized   bool     `json:"startMinimized"`
	Theme            string   `json:"theme"`
	TLSMitm          bool     `json:"tlsMitm"`
}

func Default() Config {
	return Config{ListenAddr: "127.0.0.1:17890", DoHURL: "https://cloudflare-dns.com/dns-query", FallbackDoH: []string{"https://doh.pub/dns-query", "https://dns.alidns.com/resolve", "https://dns.google/resolve"},
		MinTTL: 15, MaxTTL: 600, CacheLimit: 512, PreferIP: true, Concurrency: 4, ProbeTimeoutMs: 2500, RefreshSeconds: 600, AutoFallback: true, FailureThreshold: 3, Theme: "system", LogLevel: "info",
		Rules: []Rule{{"github.com", "optimize"}, {"api.github.com", "optimize"}, {"raw.githubusercontent.com", "optimize"}, {"objects.githubusercontent.com", "optimize"}, {"codeload.github.com", "optimize"}, {"github.githubassets.com", "optimize"}, {"uploads.github.com", "optimize"}, {"gist.github.com", "optimize"}, {"ssh.github.com", "bypass"}, {"lfs.github.com", "direct"}, {"collector.github.com", "bypass"}, {"avatars.githubusercontent.com", "optimize"}, {"release-assets.githubusercontent.com", "optimize"}}}
}
func (c Config) Clone() Config {
	c.Rules = slices.Clone(c.Rules)
	c.FallbackDoH = slices.Clone(c.FallbackDoH)
	return c
}

// CanonicalHost accepts only ASCII DNS names under the supported service zones.
func CanonicalHost(s string) (string, error) {
	h := strings.ToLower(strings.TrimSuffix(s, "."))
	if len(h) > 253 || h == "" {
		return "", errors.New("invalid DNS name")
	}
	for _, l := range strings.Split(h, ".") {
		if len(l) < 1 || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", errors.New("invalid DNS label")
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", errors.New("invalid DNS character")
			}
		}
	}
	for _, zone := range []string{"github.com", "githubusercontent.com", "githubassets.com"} {
		if h == zone || strings.HasSuffix(h, "."+zone) {
			return h, nil
		}
	}
	return "", errors.New("not a supported GitHub host")
}

// Exact matches only. Unknown destinations always remain outside the optimizer.
func (c Config) ModeFor(s string) string {
	h, e := CanonicalHost(s)
	if e == nil {
		for _, r := range c.Rules {
			if r.Host == h {
				return r.Mode
			}
		}
	}
	return "bypass"
}
func (c Config) Validate() error {
	h, p, e := net.SplitHostPort(c.ListenAddr)
	if e != nil {
		return fmt.Errorf("listenAddr: %w", e)
	}
	ip, e := netip.ParseAddr(h)
	if e != nil || ip.Zone() != "" || !ip.IsLoopback() {
		return errors.New("listener must bind a numeric loopback address")
	}
	port, e := strconv.Atoi(p)
	if e != nil || port < 1 || port > 65535 || p != strconv.Itoa(port) {
		return errors.New("invalid listener port")
	}
	if len(c.FallbackDoH) > 4 {
		return errors.New("at most four fallback DoH endpoints")
	}
	seen := map[string]bool{}
	for _, s := range append([]string{c.DoHURL}, c.FallbackDoH...) {
		u, e := url.Parse(s)
		if e != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || seen[s] {
			return errors.New("DoH endpoints must be distinct HTTPS URLs without credentials, query or fragment")
		}
		seen[s] = true
	}
	if c.MinTTL < 1 || c.MaxTTL < c.MinTTL || c.MaxTTL > 86400 || c.CacheLimit < 1 || c.CacheLimit > 8192 {
		return errors.New("invalid DNS cache limits")
	}
	if c.Concurrency < 1 || c.Concurrency > 16 || c.ProbeTimeoutMs < 100 || c.ProbeTimeoutMs > 30000 || c.RefreshSeconds < 10 || c.RefreshSeconds > 86400 || c.FailureThreshold < 1 || c.FailureThreshold > 32 {
		return errors.New("invalid probe or failover limits")
	}
	if !slices.Contains([]string{"debug", "info", "warn", "error"}, c.LogLevel) || !slices.Contains([]string{"system", "light", "dark"}, c.Theme) {
		return errors.New("invalid log level or theme")
	}
	if len(c.Rules) > 256 {
		return errors.New("too many rules")
	}
	seen = map[string]bool{}
	for _, r := range c.Rules {
		h, e := CanonicalHost(r.Host)
		if e != nil || h != r.Host || seen[h] || !slices.Contains([]string{"optimize", "direct", "bypass"}, r.Mode) {
			return fmt.Errorf("invalid or duplicate rule %q", r.Host)
		}
		seen[h] = true
	}
	return nil
}
func Dir() (string, error) {
	d, e := os.UserConfigDir()
	if e != nil {
		return "", e
	}
	return filepath.Join(d, "micarill"), nil
}
func Path() (string, error) {
	d, e := Dir()
	if e != nil {
		return "", e
	}
	return filepath.Join(d, "config.json"), nil
}
func Load() (Config, error) {
	p, e := Path()
	if e != nil {
		return Config{}, e
	}
	f, e := os.Open(p)
	if errors.Is(e, os.ErrNotExist) {
		return Default(), nil
	}
	if e != nil {
		return Config{}, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if e != nil {
		return Config{}, e
	}
	if len(b) > 1<<20 {
		return Config{}, errors.New("configuration exceeds 1 MiB")
	}
	c := Default()
	if len(bytes.TrimSpace(b)) == 0 || bytes.TrimSpace(b)[0] != '{' {
		return Config{}, errors.New("expected config object")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e = d.Decode(&c); e != nil {
		return Config{}, e
	}
	if d.Decode(new(any)) != io.EOF {
		return Config{}, errors.New("trailing configuration data")
	}
	if e = c.Validate(); e != nil {
		return Config{}, e
	}
	return c, nil
}
func (c Config) Save() error {
	if e := c.Validate(); e != nil {
		return e
	}
	p, e := Path()
	if e != nil {
		return e
	}
	dir := filepath.Dir(p)
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".config-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	e = enc.Encode(c)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	if e = os.Rename(f.Name(), p); e != nil {
		return e
	}
	if runtime.GOOS != "windows" {
		d, e := os.Open(dir)
		if e != nil {
			return e
		}
		defer d.Close()
		return d.Sync()
	}
	return nil
}
