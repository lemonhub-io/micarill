<div align="center">

# MicaRill

**Your own connection. A direct path to GitHub.**

Local-first GitHub connectivity for macOS, Windows and Linux

[简体中文](README.zh-CN.md) · [Releases](https://github.com/lemonhub-io/micarill/releases) · [CI](https://github.com/lemonhub-io/micarill/actions/workflows/ci.yml)

[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)](https://www.gnu.org/licenses/gpl-3.0.html)
[![Go](https://img.shields.io/badge/Go-1.22-00ADD8)](https://go.dev/)
[![Wails](https://img.shields.io/badge/Wails-v2.9.2-007aff)](https://wails.io/)

</div>

MicaRill helps improve access to GitHub from networks with unreliable DNS answers or uneven connectivity to GitHub endpoints. It combines encrypted DNS, verified IP selection and a loopback HTTP proxy in a lightweight desktop app, with an independent command-line alternative.

There is no account to register, VPN to enable, remote relay to rent or outbound IP supplied by MicaRill. HTTPS is passed through end to end by default; for networks that block TLS SNI, an explicit local TLS interception mode with a locally trusted CA is available. Your traffic uses your existing system network and public egress IP.

## What it does

- **Encrypted DNS:** query A and AAAA records through configurable HTTPS JSON resolvers, with failover, a bounded TTL cache and system DNS heuristics.
- **Verified endpoints:** merge DNS results with small bootstrap IP hints, verify TCP and TLS certificates (or use no-SNI upstream handshakes when local TLS interception is enabled), optionally measure HTTP HEAD, then rank healthy endpoints.
- **Intelligent routing:** apply exact per-domain optimize, direct or bypass rules. The local listener forwards normal HTTP requests and standard HTTPS CONNECT streams without inspecting TLS contents by default.
- **Optional SNI-block handling:** terminate GitHub HTTPS locally when enabled, connect to the selected IP with a no-SNI upstream TLS handshake, and keep certificate-chain and hostname verification; clients must trust the local CA.
- **Health and recovery:** track connection failures, smooth latency, cool down failing endpoints and optionally fall back to the system network before a tunnel is established.
- **Local controls:** start or stop the proxy, inspect diagnostics and recent in-memory logs, configure PAC and copy integration commands. The desktop UI offers light, dark and system themes.

MicaRill is not a general-purpose circumvention service and cannot guarantee access if the underlying network blocks the origin itself or every available path. The default passthrough mode cannot bypass TLS SNI blocking; the optional local TLS interception mode removes upstream SNI but still cannot help if the target IP is blocked, all direct paths are unavailable, or clients do not trust the local CA. DNS pollution warnings are heuristics. Different public CDN addresses alone do not prove interference.

## Architecture

```text
Browser / Git / Git LFS / API client
                |
        loopback HTTP proxy
         127.0.0.1:17890
                |
         exact routing rules
      /          |          \
 optimize      direct       bypass
      |          |          |
 DoH + IP     system DNS and network
 selection       |          |
      \__________|__________/
                |
       original GitHub server
         existing public IP
```

| Component | Responsibility |
| --- | --- |
| `internal/config` | Validation, atomic configuration persistence, exact rule matching |
| `internal/doh` | HTTPS JSON DNS, TTL cache, resolver fallback and DNS comparison |
| `internal/probe` | Concurrent, certificate-verified endpoint probes (including optional no-SNI mode) and health tracking |
| `internal/mitm` | Local CA, per-host leaf certificates and no-SNI upstream certificate validation |
| `internal/proxy` | Loopback-only HTTP/CONNECT proxy, optional local TLS termination, native dialing and PAC |
| `internal/diagnostics` | Local listener, system DNS, native TLS, DoH and endpoint checks |
| `internal/service` | Lifecycle, configuration, refresh jobs, logs and integration commands |
| `frontend` / `app.go` | React + TypeScript desktop shell and Wails API bindings |
| `cmd/micarill` | Standalone CLI with no desktop runtime requirement |

DNS queries are sent to your selected DNS providers. GitHub request traffic is dialed locally, not forwarded through those providers. By default, original end-to-end TLS and certificate validation remain the responsibility of the HTTPS client; probe TLS checks never disable verification. With optional local TLS interception enabled, only configured non-bypass GitHub hosts on port 443 receive locally signed client certificates; the proxy-to-GitHub TLS connection omits SNI while still verifying the chain and hostname. `uploads.github.com`, `gist.github.com` and `collector.github.com` return GitHub default certificates without SNI; those are accepted only with a valid chain and a certificate identity in a GitHub-owned domain zone.

## Install

Download the appropriate archive and `SHA256SUMS.txt` from [Releases](https://github.com/lemonhub-io/micarill/releases). Compare your archive's SHA-256 hash with its entry in that file before running it.

| Platform | Desktop archive | CLI archive |
| --- | --- | --- |
| Windows x64 | `desktop_*_windows-amd64.zip` | `cli_*_windows-amd64.zip` |
| macOS Apple silicon | `desktop_*_darwin-universal.zip` | `cli_*_darwin-arm64.tar.gz` |
| macOS Intel | `desktop_*_darwin-universal.zip` | `cli_*_darwin-amd64.tar.gz` |
| Linux x64 | `desktop_*_linux-amd64.tar.gz` | `cli_*_linux-amd64.tar.gz` |

Linux x64 also has a Debian package, `micarill_<version>_amd64.deb`, with a desktop entry, icon, documentation and dependency metadata:

```sh
sudo apt install ./micarill_0.1.3_amd64.deb
```

Archive names are prefixed with `micarill-` and include the release tag. macOS and Windows builds are not signed or notarized by this workflow; follow your platform's security policy and build from source if needed.

- Windows desktop requires [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/).
- The Linux desktop build targets Ubuntu 24.04 with GTK 3 and WebKitGTK 4.1. Other distributions may require matching libraries or a local build.
- The standalone CLI uses Go's standard networking stack and does not need a GUI runtime.

SHA-256 verification examples (replace the filename with your downloaded archive):

```sh
sha256sum micarill-cli_v0.1.0_linux-amd64.tar.gz
# macOS:
shasum -a 256 micarill-cli_v0.1.0_darwin-arm64.tar.gz
```

```powershell
Get-FileHash .\micarill-desktop_v0.1.0_windows-amd64.zip -Algorithm SHA256
```

## Quick start

### Desktop

1. Extract the desktop archive and open the application, or install the `.deb` package and launch it from the application menu.
2. In Overview, select **Start proxy**. The default listener is `127.0.0.1:17890`.
3. Open Integration to copy the PAC URL or a Git/terminal command.
4. Use Network Optimization and Diagnostics to inspect real results.

The proxy does not automatically modify global system or Git settings. Remove or restore client proxy settings before stopping the service.

### Standalone CLI

Extract the CLI archive and run its binary from the extracted directory (on Windows, use `micarill.exe`).

```sh
./micarill serve
```

Stop with Ctrl+C. The CLI and desktop share the same configuration location; do not run two instances on the same listener port.

```sh
./micarill --help
./micarill diagnostics
./micarill resolve github.com
./micarill probe github.com --head
./micarill config
./micarill pac
./micarill snippets
./micarill mitm-ca
```

`diagnostics` can run without starting a listener; the local PAC check will then be skipped. `resolve` and `probe` operate on configured optimize domains. `mitm-ca` prints the local CA certificate path and PEM. `reset-config` replaces all saved configuration with defaults, including routing rules and the TLS interception switch.

## Connect your applications

The examples below assume the default listening address. If changed, use the commands generated by Integration or `micarill snippets`.

### Browser

Set the browser or OS automatic proxy configuration URL to:

```text
http://127.0.0.1:17890/pac
```

The PAC script returns a local proxy for exact optimize rules and `DIRECT` for everything else. If a client has no PAC support, set its HTTP and HTTPS proxy to `127.0.0.1`, port `17890`. The listener is local-only and refuses non-loopback clients.

### Git CLI and Git LFS

For an HTTPS Git remote, set a URL-scoped proxy rather than replacing the global proxy for every host:

```sh
# Inspect existing settings first.
git config --global --get-urlmatch http.proxy https://github.com/lemonhub-io/micarill.git

git config --global http.https://github.com/.proxy http://127.0.0.1:17890
git clone https://github.com/lemonhub-io/micarill.git
```

Git LFS uses Git's HTTP proxy settings. Where relevant, set the LFS hostname scope as well and inspect repository-level overrides:

```sh
git config --global http.https://lfs.github.com/.proxy http://127.0.0.1:17890
git lfs env
```

SSH remotes are not handled by Git HTTP proxy configuration. For SSH, use the system network normally.

If you had no previous scoped proxy setting, remove these examples before stopping MicaRill:

```sh
git config --global --unset-all http.https://github.com/.proxy
git config --global --unset-all http.https://lfs.github.com/.proxy
```

If there was a prior setting, restore its value instead. Integration also generates commands for your current domain rules.

### GitHub API and terminal tools

For a single HTTPS API request:

```sh
curl --proxy "http://127.0.0.1:17890" https://api.github.com/rate_limit
```

Or configure the current shell temporarily:

```sh
export HTTPS_PROXY=http://127.0.0.1:17890
export HTTP_PROXY=http://127.0.0.1:17890
# Some Unix HTTP tools only read lowercase http_proxy.
export http_proxy="$HTTP_PROXY" https_proxy="$HTTPS_PROXY"

# When finished, restore previous values or unset these variables.
unset HTTPS_PROXY HTTP_PROXY https_proxy http_proxy
```

```powershell
$env:HTTPS_PROXY = 'http://127.0.0.1:17890'
$env:HTTP_PROXY = 'http://127.0.0.1:17890'
curl.exe --proxy $env:HTTPS_PROXY https://api.github.com/rate_limit

# Restore previous values, or remove the temporary settings.
Remove-Item Env:HTTPS_PROXY, Env:HTTP_PROXY -ErrorAction SilentlyContinue
```

All requests from clients using these environment variables can reach the loopback proxy, but only exact optimize rules receive address selection. Unmatched hosts use the system network.

## Local TLS interception and SNI blocking (optional)

Disabled by default. Enable **Local TLS interception** in Settings or set `"tlsMitm": true` in the configuration file; the setting takes effect when saved, and the local CA is created on first use.

- Only configured GitHub hosts with `optimize` or `direct` mode on port 443 are terminated locally. `bypass`, unknown hosts and other ports remain opaque TCP tunnels.
- Clients receive a per-host certificate signed by the local CA. Connections from MicaRill to GitHub omit SNI from the upstream TLS handshake but still verify the certificate chain and hostname. `uploads.github.com`, `gist.github.com` and `collector.github.com` return GitHub default certificates without SNI; they are accepted only when the chain is valid and the certificate identity belongs to a GitHub-owned domain zone.
- The CA public certificate is stored as `mitm-ca.crt` and the private material as `mitm-ca.pem` (mode 0600) in the configuration directory. Never share the private file. Integration or `./micarill mitm-ca` prints the path.
- Clients and browsers must trust this CA or HTTPS through the proxy will fail certificate validation. Example trust commands:

Linux:

```sh
sudo cp "$HOME/.config/micarill/mitm-ca.crt" /usr/local/share/ca-certificates/micarill.crt
sudo update-ca-certificates
```

macOS:

```sh
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$HOME/Library/Application Support/micarill/mitm-ca.crt"
```

Windows (PowerShell or Command Prompt):

```powershell
certutil -user -addstore Root "$env:APPDATA\micarill\mitm-ca.crt"
```

Browsers with an independent trust store, such as Firefox, may require importing the same certificate manually. Restart affected clients after trusting or removing the CA.

This mode addresses TLS SNI blocking only. The destination IP remains visible and IP blocking, client trust issues or upstream refusal of no-SNI connections are not solved.

## Configuration and privacy

The configuration is stored under the OS user config directory:

| System | Location |
| --- | --- |
| Linux | `$XDG_CONFIG_HOME/micarill/config.json`, or `~/.config/micarill/config.json` |
| macOS | `~/Library/Application Support/micarill/config.json` |
| Windows | `%APPDATA%\micarill\config.json` |

The default encrypted resolver is `https://cloudflare-dns.com/dns-query`, with Google DNS JSON as a fallback. You may replace these endpoints with compatible HTTPS JSON providers. The cache and health records are in memory. Logs do not include request bodies, authentication headers or URL queries.

| Rule | Behavior inside the HTTP proxy |
| --- | --- |
| `optimize` | Select a healthy verified IP, when IP preference is enabled; optional native DNS fallback on upstream TCP dial failure |
| `direct` | Dial over normal system DNS and networking |
| `bypass` | No DoH or address preference; standard system dialing |

The PAC script bypasses the proxy entirely for direct, bypass and unmatched domains. With PAC enabled, keep the service running for optimize rules. Automatic fallback is performed inside the proxy, not by silently selecting a different remote relay. In default passthrough mode, MicaRill cannot retry or inspect encrypted application errors once bytes have been transferred through a CONNECT stream; with local TLS interception enabled it can forward individual HTTP requests for the configured GitHub hosts, but still cannot retry a interrupted request.

"Launch at login" is a persisted preference in this version; it does not install an operating-system startup item.

Before enabling local TLS interception, trust the local CA as described above. After disabling the mode, remove trust in the MicaRill local CA to return clients to normal direct certificate validation.

## Build from source

Requirements: Go 1.22, Node.js 20 or 22, npm, and Wails v2.9.2. Windows needs WebView2, macOS needs Xcode Command Line Tools, and Linux needs GTK/WebKitGTK development packages.

On Ubuntu 24.04:

```sh
sudo apt-get update
sudo apt-get install -y build-essential pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev
```

On Ubuntu 22.04, install `libwebkit2gtk-4.0-dev` instead and omit the `webkit2_41` build tag. The released Linux desktop binary uses WebKitGTK 4.1.

```sh
git clone https://github.com/lemonhub-io/micarill.git
cd micarill
go install github.com/wailsapp/wails/v2/cmd/wails@v2.9.2
# Ensure $(go env GOPATH)/bin is on PATH.

cd frontend
npm install
npm run build
cd ..
go mod tidy
go vet ./...
go test -race ./...
```

Build the desktop application:

```sh
# macOS or Windows, use the native runner:
wails build -clean

# Ubuntu 24.04:
wails build -clean -tags webkit2_41
```

Output is in `build/bin`. On Ubuntu 24.04, build a `.deb` with `dpkg-dev` and the repository script:

```sh
packaging/linux/build-deb.sh v0.1.0 build/bin/micarill out
```

For native development use `wails dev` (add `-tags webkit2_41` on Ubuntu 24.04). For a frontend-only preview:

```sh
cd frontend
npm install
npm run dev
```

The browser preview is explicitly labeled and uses simulated local data. It does not actually start the proxy or contact GitHub.

The standalone CLI can be built without npm or the desktop libraries:

```sh
go build -trimpath -o micarill-cli ./cmd/micarill
./micarill-cli --help
```

CI builds the frontend, vets and race-tests Go packages, cross-compiles the CLI, and verifies Linux `.deb` packaging. The Release workflow builds tagged source for desktop Windows, macOS universal and Linux, a Linux `.deb` package and other CLI targets, includes a source archive and generates `SHA256SUMS.txt`. It runs on existing `v*` tags or an explicitly supplied existing release tag.

## License

MicaRill is free software licensed under the **GNU General Public License, version 3 or later (GPL-3.0-or-later)**. You may redistribute and modify it under those terms. See the [complete license text](https://www.gnu.org/licenses/gpl-3.0.html); release archives include a copy as `COPYING` and a corresponding source archive is published alongside the binaries.

MicaRill is an independent project and is not affiliated with or endorsed by GitHub or Apple. Third-party libraries remain subject to their own licenses.
