# Caddy ForwardProxy（Naive 增强版）

[![Release Caddy with Naive and Cloudflare](https://github.com/gamesofts/forwardproxy/actions/workflows/caddy-release.yml/badge.svg)](https://github.com/gamesofts/forwardproxy/actions/workflows/caddy-release.yml)
[![Tests](https://github.com/gamesofts/forwardproxy/actions/workflows/tests.yml/badge.svg)](https://github.com/gamesofts/forwardproxy/actions/workflows/tests.yml)

本项目是基于 [`caddyserver/forwardproxy`](https://github.com/caddyserver/forwardproxy) 与 [`klzgrad/forwardproxy`](https://github.com/klzgrad/forwardproxy)（NaiveProxy 服务端）持续维护和深度增强的 Caddy 代理插件及预编译发行版。

---

## 核心改造与优化

### 1. 原生支持 UDP 转发（UoT v1 / v2）

- **直接适配 sing-box**：开箱兼容 sing-box 的 `udp_over_tcp`（v1 / v2），直接复用现有代理隧道承载 UDP 流量。
- **UDP 端口复用**：单条隧道复用同一个出口 UDP 端口，提升联机游戏 NAT 友好度与 STUN/P2P 打洞成功率，让语音、视频通话与游戏联机连接更稳定。
- **更稳的收发表现**：支持 65,000 字节大包与空包收发，并修复了常见社区方案中域名解析失败导致隧道错乱的问题。

### 2. 速度与响应性能优化

- **优化 HTTP/2 缓冲与并发上限**：将 Caddy 的 HTTP/2 接收窗口与并发流提升至连接窗口 `16 MiB`、单流窗口 `4 MiB`、并发流 `1000`，让高延迟跨境多路复用更顺畅。
- **更低的首包延迟与 CPU 开销**：优化了 Naive 流量填充的收发流程，实现流式转发，并大幅减少读数据时的系统调用次数，高并发下响应更快、更省 CPU。
- **更快的直连建连速度**：采用 Go 原生 IPv4/IPv6 双栈并发优选，缩短建连耗时，并在建连前完成目标 IP 安全校验。

### 3. 抗干扰与防断流修复

- **TCP `RST+ACK` 抗干扰防御**：针对 GFW 伪造 TCP `RST+ACK` 重置包导致的频繁断流，预编译的 Caddy 在 Linux 内核监听层挂载轻量级过滤器，在连接被系统断开前直接丢弃伪造的 `RST+ACK` 干扰包，显著减少莫名断流与重连。
- **解决 Caddy v2.11+ 60 秒断流**：Caddy v2.11+ 的默认 1 分钟空闲超时会导致大文件下载或长连接在 60 秒后中断；本项目已针对代理隧道自动放宽至 24 小时，并清理 HTTP/1.1 隧道残留超时，保持长连接稳定。
- **修复僵尸连接与内存泄漏**：客户端异常断开或重置连接时，服务端立即回收对应的目标连接、协程与缓冲区，长期运行句柄与内存占用更平稳，同时保持 HTTP/1.1 代理连接稳定。

### 4. 自动跟进上游与每日预编译

- 每日自动同步官方 [`caddyserver/forwardproxy`](https://github.com/caddyserver/forwardproxy) 更新并运行完整自动化测试。
- 每日自动追踪最新官方 Caddy 稳定版，发布内置本插件与 `cloudflare` DNS 插件的 Linux `amd64` 预编译包（详见 [`UPSTREAM_SYNC.md`](UPSTREAM_SYNC.md)）。

---

## 快速开始

### 安装 / 更新（Linux `amd64`）

以 `root` 身份执行一键脚本（拉取本仓库 [GitHub Releases](https://github.com/gamesofts/forwardproxy/releases/latest) 最新预编译版并配置 systemd 服务）：

```bash
curl -fsSLO https://raw.githubusercontent.com/gamesofts/caddy-update/master/caddy_update.sh
bash caddy_update.sh
```

也可以直接前往 [GitHub Releases](https://github.com/gamesofts/forwardproxy/releases/latest) 手动下载 `caddy-*-linux-amd64.tar.gz`。

### 最小 `Caddyfile` 示例

```caddyfile
{
	order forward_proxy first
}

:443, example.com {
	forward_proxy {
		basic_auth user strong-password
		hide_ip
		hide_via
		probe_resistance
	}
	file_server {
		root /var/www/html
	}
}
```

> 完整的 `Caddyfile` 配置项与进阶用法请参阅原上游项目 [`caddyserver/forwardproxy`](https://github.com/caddyserver/forwardproxy)。
