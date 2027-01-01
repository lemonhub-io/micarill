<div align="center">

# MicaRill

**从本机，直连 GitHub。**

适用于 macOS、Windows 和 Linux 的 Local-first GitHub 网络优化工具

[English](README.md) · [下载发行版](https://github.com/lemonhub-io/micarill/releases) · [构建状态](https://github.com/lemonhub-io/micarill/actions/workflows/ci.yml)

[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)](https://www.gnu.org/licenses/gpl-3.0.html)
[![Go](https://img.shields.io/badge/Go-1.22-00ADD8)](https://go.dev/)
[![Wails](https://img.shields.io/badge/Wails-v2.9.2-007aff)](https://wails.io/)

</div>

MicaRill 面向 DNS 解析不稳定、GitHub 不同端点连接质量差异较大的网络环境，将加密 DNS、IP 优选、连接健康追踪和本地 HTTP 代理集成到轻量桌面应用中，同时提供独立 CLI。

**无 VPN、无远程中继、无海外出口，HTTPS 默认端到端透传。** 需要绕过 TLS SNI 阻断时，可显式启用本地 TLS 中间人模式并信任本地 CA；无需注册账号或租用服务器。所有 GitHub 连接由本机直接拨号，保留系统原有网络出口与公网 IP。

## 核心功能

- **加密 DNS**：使用可配置的 HTTPS JSON DNS 服务查询 A / AAAA 记录，支持备用解析器、TTL 缓存与系统 DNS 异常启发式检测。
- **IP 优选**：合并 DoH 结果与少量内置候选，验证 TCP 和 TLS 证书，可选 HTTP HEAD，基于连接质量排序；开启 TLS 中间人时探测也改用不带 SNI 的上游握手。
- **智能路由**：按完整域名选择优化、直连或绕过。仅监听回环地址，支持普通 HTTP 转发与标准 HTTPS CONNECT，默认纯 TCP 透传。
- **SNI 阻断适配（可选）**：在本机终结 GitHub HTTPS，以不带 SNI 的上游 TLS 连接目标 IP，并继续验证证书链和主机名；需要客户端信任本地 CA。
- **健康追踪**：记录连续失败与平滑延迟，执行端点冷却、自动恢复及可选系统 DNS 回退。
- **本地界面**：概览、网络优化、域名路由、网络诊断、接入配置、日志及设置，支持浅色、深色和跟随系统主题。

MicaRill 不能保证在所有网络环境中访问 GitHub。默认透传模式无法绕过 TLS SNI 阻断；启用本地 TLS 中间人模式后可在代理侧去除上游 SNI，但仍无法解决目标 IP 被阻断、所有直连路径不可用或客户端不信任本地 CA 的情况。DNS 污染检测为启发式提示，不同公网 CDN 地址不是污染的确凿证据。

## 架构

```text
浏览器 / Git / Git LFS / API 客户端
                 |
          本地 HTTP 代理
           127.0.0.1:17890
                 |
             精确域名路由
       /          |          \
    optimize     direct     bypass
       |           |          |
  DoH + IP 优选    系统 DNS 与原生网络
       |           |          |
       \___________|__________/
                   |
             原始 GitHub 服务
             原生公网出口 IP
```

| 模块 | 职责 |
| --- | --- |
| `internal/config` | 配置校验、原子持久化与域名匹配 |
| `internal/doh` | DoH 主备切换、DNS 缓存及系统 DNS 对照 |
| `internal/probe` | 并发探测、正确证书校验、可选无 SNI 上游探测、IP 评分及健康追踪 |
| `internal/mitm` | 本地 CA、按域名签发证书与无 SNI 上游证书校验 |
| `internal/proxy` | Loopback HTTP / CONNECT 代理、可选本地 TLS 终结、直接拨号与 PAC |
| `internal/diagnostics` | 本地监听、系统 DNS、原生 TLS、DoH 和端点诊断 |
| `internal/service` | 服务生命周期、配置切换、刷新任务、日志与接入命令 |
| `frontend` / `app.go` | React + TypeScript 桌面界面与 Wails 绑定 |
| `cmd/micarill` | 不依赖桌面运行时的独立 CLI |

DoH 查询会发送给用户配置的 DNS 服务商，但 GitHub 请求流量不会经过这些服务商。默认 HTTPS CONNECT 保持原始端到端 TLS，客户端负责最终证书校验；独立 IP 探测也不会跳过证书验证。启用可选本地 TLS 中间人模式后，只有规则中非绕过的 GitHub 域名 443 端口由本地 CA 签发客户端证书，代理到 GitHub 的上游连接不带 SNI，但仍验证证书链和主机名；`uploads.github.com`、`gist.github.com`、`collector.github.com` 在无 SNI 时返回 GitHub 默认证书，仅在证书链有效且证书身份属于 GitHub 域名区域时放行。

## 安装与校验

从 [Releases](https://github.com/lemonhub-io/micarill/releases) 下载与设备对应的归档和 `SHA256SUMS.txt`，运行前核对归档的 SHA-256。

| 平台 | 桌面端归档 | CLI 归档 |
| --- | --- | --- |
| Windows x64 | `desktop_*_windows-amd64.zip` | `cli_*_windows-amd64.zip` |
| macOS Apple 芯片 | `desktop_*_darwin-universal.zip` | `cli_*_darwin-arm64.tar.gz` |
| macOS Intel | `desktop_*_darwin-universal.zip` | `cli_*_darwin-amd64.tar.gz` |
| Linux x64 | `desktop_*_linux-amd64.tar.gz` | `cli_*_linux-amd64.tar.gz` |

Linux x64 同时提供 Debian 安装包 `micarill_<版本>_amd64.deb`，包含桌面入口、图标、文档和依赖声明：

```sh
sudo apt install ./micarill_0.1.3_amd64.deb
```

归档文件名包含 `micarill-` 前缀及版本 tag。当前自动构建流程不执行 macOS / Windows 代码签名或公证；请遵循系统安全策略，必要时从源码构建。

- Windows 桌面端依赖 [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/)。
- Linux 桌面发行包面向 Ubuntu 24.04 的 GTK 3 与 WebKitGTK 4.1；其他发行版需有相容库，或自行构建。
- 独立 CLI 无需安装桌面运行时。

校验命令示例（替换为实际下载的文件名）：

```sh
# Linux
sha256sum micarill-cli_v0.1.0_linux-amd64.tar.gz
# macOS
shasum -a 256 micarill-cli_v0.1.0_darwin-arm64.tar.gz
```

```powershell
Get-FileHash .\micarill-desktop_v0.1.0_windows-amd64.zip -Algorithm SHA256
```

将输出与 `SHA256SUMS.txt` 中对应行比较。

## 快速开始

### 桌面端

1. 解压并打开 MicaRill，或安装 `.deb` 后从应用菜单启动。
2. 在「概览」点击「启动代理」，默认监听 `127.0.0.1:17890`。
3. 进入「接入配置」复制浏览器 PAC 地址、Git 命令或终端代理配置。
4. 在「网络优化」与「网络诊断」中查看真实连接情况。

程序不会自动修改系统代理或 Git 全局设置。停止 MicaRill 前，请先撤销或恢复客户端的原有代理设置。

### 独立 CLI

解压 CLI 归档，在对应目录启动（Windows 使用 `micarill.exe`）：

```sh
./micarill serve
```

按 Ctrl+C 停止。CLI 与桌面端使用相同的用户配置目录，两者不可同时占用同一端口。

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

`diagnostics` 无需先开启代理，此时本地 PAC 检查会跳过。`resolve` 和 `probe` 用于已经配置为 optimize 的域名。`mitm-ca` 输出本地 CA 证书路径与 PEM。`reset-config` 会恢复全部默认配置，包含域名路由与 TLS 中间人开关。

## 客户端接入

以下使用默认监听地址。如已修改端口，请以「接入配置」或 `micarill snippets` 返回的命令为准。

### 浏览器 PAC

在浏览器或系统网络设置中选择自动代理配置，并填写：

```text
http://127.0.0.1:17890/pac
```

PAC 仅将完整匹配 optimize 规则的域名交给本地代理，其余均为 `DIRECT`。如果客户端不支持 PAC，可以将 HTTP 和 HTTPS 代理手动设置为 `127.0.0.1`，端口 `17890`。非回环客户端无法连接 MicaRill。

### Git CLI 与 Git LFS

建议按 HTTPS URL 范围设置代理，而不是覆盖所有 Git 站点的全局代理。

```sh
# 先检查原有代理配置
git config --global --get-urlmatch http.proxy https://github.com/lemonhub-io/micarill.git

git config --global http.https://github.com/.proxy http://127.0.0.1:17890
git clone https://github.com/lemonhub-io/micarill.git
```

Git LFS 使用 Git HTTP 代理配置。需要时可配置 LFS 域名，并检查仓库级覆盖项：

```sh
git config --global http.https://lfs.github.com/.proxy http://127.0.0.1:17890
git lfs env
```

SSH 类型的 Git 远程地址不使用 HTTP 代理设置，将继续通过原生网络连接。

如果此前没有对应的 Git 代理，停止服务前可移除示例配置：

```sh
git config --global --unset-all http.https://github.com/.proxy
git config --global --unset-all http.https://lfs.github.com/.proxy
```

如果此前已配置代理，应记录并恢复原值，而不是直接删除。接入页面可根据当前规则生成更多域名的命令。

### GitHub API 与终端

为单个 HTTPS 请求指定代理：

```sh
curl --proxy "http://127.0.0.1:17890" https://api.github.com/rate_limit
```

也可以在当前 Shell 会话临时设置：

```sh
export HTTPS_PROXY=http://127.0.0.1:17890
export HTTP_PROXY=http://127.0.0.1:17890
# 部分 Unix HTTP 客户端仅识别小写 http_proxy
export http_proxy="$HTTP_PROXY" https_proxy="$HTTPS_PROXY"

# 使用完毕后恢复先前值，或移除临时环境变量
unset HTTPS_PROXY HTTP_PROXY https_proxy http_proxy
```

PowerShell：

```powershell
$env:HTTPS_PROXY = 'http://127.0.0.1:17890'
$env:HTTP_PROXY = 'http://127.0.0.1:17890'
curl.exe --proxy $env:HTTPS_PROXY https://api.github.com/rate_limit

# 恢复先前值，或清除临时代理
Remove-Item Env:HTTPS_PROXY, Env:HTTP_PROXY -ErrorAction SilentlyContinue
```

支持代理环境变量的客户端可能将所有请求交给本地代理，但仅完整匹配 optimize 规则的域名会得到 IP 优选，其他域名继续使用系统网络。

## TLS 中间人与 SNI 阻断（可选）

默认关闭。在「设置」开启「本地 TLS 中间人」，或在配置文件中设置 `"tlsMitm": true`；保存后生效，首次启用会生成本地 CA。

- 仅对规则中模式为 `optimize` 或 `direct` 的 GitHub 域名 443 端口执行本地 TLS 终结；`bypass`、未知域名和其他端口继续纯 TCP 透传。
- 客户端到 MicaRill 使用本地 CA 动态签发的域名证书；MicaRill 到 GitHub 的上游 TLS 不发送 SNI，但仍验证证书链和主机名。`uploads.github.com`、`gist.github.com`、`collector.github.com` 无 SNI 时会返回 GitHub 默认证书，此时仅在证书链有效且证书身份属于 GitHub 域名区域时放行。
- 本地 CA 公钥位于配置目录下的 `mitm-ca.crt`，私钥材料位于 `mitm-ca.pem`（权限 0600）；不要分享私钥文件。路径可由「接入配置」或 `./micarill mitm-ca` 查看。
- 客户端和浏览器必须信任该 CA，否则经代理的 HTTPS 会报证书错误。信任命令示例：

Linux：

```sh
sudo cp "$HOME/.config/micarill/mitm-ca.crt" /usr/local/share/ca-certificates/micarill.crt
sudo update-ca-certificates
```

macOS：

```sh
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$HOME/Library/Application Support/micarill/mitm-ca.crt"
```

Windows（PowerShell 或命令提示符）：

```powershell
certutil -user -addstore Root "$env:APPDATA\micarill\mitm-ca.crt"
```

Firefox 等使用独立证书库的客户端可能需要在浏览器设置中手动导入同一证书；移除信任后请重启相关客户端。

该模式用于绕过仅针对 TLS SNI 的阻断。上游不发送 SNI，但仍会暴露目标 IP；无法解决 IP 阻断、客户端不信任 CA 或服务器拒绝无 SNI 连接的情况。

## 配置与隐私

配置文件位于系统用户配置目录：

| 系统 | 路径 |
| --- | --- |
| Linux | `$XDG_CONFIG_HOME/micarill/config.json`，未设置时为 `~/.config/micarill/config.json` |
| macOS | `~/Library/Application Support/micarill/config.json` |
| Windows | `%APPDATA%\micarill\config.json` |

主 DoH 默认使用 `https://cloudflare-dns.com/dns-query`，备用为 Google DNS JSON 服务。可更换为其他兼容 HTTPS DNS JSON API 的端点。DNS 缓存、端点健康记录和近期日志保留在内存；日志不记录请求正文、认证头或 URL 查询参数。

| 路由模式 | 本地代理内的行为 |
| --- | --- |
| `optimize` | 开启 IP 优选时选择已验证的健康端点；可在上游 TCP 拨号失败时回退系统 DNS |
| `direct` | 使用系统 DNS 和原生网络直接拨号 |
| `bypass` | 不进行 DoH 或 IP 优选，使用系统默认拨号 |

PAC 对直连、绕过和未匹配域名返回 DIRECT。启用 PAC 后，请保持代理运行，以便优化域名正常连接。自动故障回退在本地代理内完成，不会切换至其他远程出口。默认透传模式下，CONNECT 已传输字节之后的 TLS 或应用层错误不能通过本代理自动重试或解密检查；开启 TLS 中间人后代理可逐请求转发上述 GitHub 域名，但仍无法重试已中断的请求。

「登录时启动偏好」目前仅持久化配置，不会自动安装系统启动项。

启用本地 TLS 中间人前，请确认已按上文信任本地 CA；停止或关闭该功能后，客户端将恢复正常直连证书校验，建议同时移除对 MicaRill 本地 CA 的信任。

## 从源码构建

需要 Go 1.22、Node.js 20 或 22、npm 及 Wails v2.9.2。Windows 需要 WebView2，macOS 需要 Xcode Command Line Tools，Linux 需要 GTK 和 WebKitGTK 开发库。

Ubuntu 24.04：

```sh
sudo apt-get update
sudo apt-get install -y build-essential pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev
```

Ubuntu 22.04 可改为安装 `libwebkit2gtk-4.0-dev` 并省略 `webkit2_41` 构建标签。本项目发布的 Linux 桌面包使用 WebKitGTK 4.1。

```sh
git clone https://github.com/lemonhub-io/micarill.git
cd micarill
go install github.com/wailsapp/wails/v2/cmd/wails@v2.9.2
# 将 $(go env GOPATH)/bin 加入 PATH

cd frontend
npm install
npm run build
cd ..
go mod tidy
go vet ./...
go test -race ./...
```

构建桌面应用：

```sh
# macOS / Windows：在对应系统上构建
wails build -clean

# Ubuntu 24.04
wails build -clean -tags webkit2_41
```

产物位于 `build/bin`。Ubuntu 24.04 上可用 `dpkg-dev` 与仓库内脚本构建 `.deb`：

```sh
packaging/linux/build-deb.sh v0.1.0 build/bin/micarill out
```

原生开发可运行 `wails dev`（Ubuntu 24.04 添加 `-tags webkit2_41`）。仅查看浏览器前端：

```sh
cd frontend
npm install
npm run dev
```

浏览器预览具有明确标识，使用本地模拟数据，不会真正启动代理或访问 GitHub。

独立 CLI 可在无需 npm、WebView 和 GTK 的环境中构建：

```sh
go build -trimpath -o micarill-cli ./cmd/micarill
./micarill-cli --help
```

CI 会构建前端、执行 Go 静态检查和竞态测试、交叉编译 CLI，并验证 Linux `.deb` 打包。Release 工作流从现有 `v*` tag 构建 Windows、macOS 通用架构和 Linux 桌面包、Linux `.deb` 以及其他 CLI 目标；同时提供对应源码归档和 `SHA256SUMS.txt`。

## 开源许可

MicaRill 使用 **GNU General Public License v3.0 或更高版本（GPL-3.0-or-later）** 发布。你可以依据该许可证使用、修改和再分发本软件。参见 [完整许可证文本](https://www.gnu.org/licenses/gpl-3.0.html)，发布归档包含 `COPYING`，并同时提供对应源码归档。

MicaRill 是独立项目，与 GitHub 或 Apple 无官方关联。第三方组件遵循各自的许可证。
