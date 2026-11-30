#!/usr/bin/env bash
set -euo pipefail

# Tune Caddy's HTTP/2 receive windows and max concurrent streams for multiplexed NaiveProxy tunnels.
patch_caddy_http2() {
  local caddy_app="$1"
  local replacement='&http2.Server{MaxUploadBufferPerConnection: 16 << 20, MaxUploadBufferPerStream: 4 << 20, MaxConcurrentStreams: 1000}'
  if ! awk -v repl="$replacement" '
    /^[[:space:]]*h2server := new\(http2\.Server\)$/ ||
    /^[[:space:]]*http2\.ConfigureServer\(srv\.server, new\(http2\.Server\)\)$/ {
      idx = index($0, "new(http2.Server)")
      $0 = substr($0, 1, idx - 1) repl substr($0, idx + length("new(http2.Server)"))
      matches++
    }
    /^[[:space:]]*h2server := &http2\.Server\{\}$/ {
      idx = index($0, "&http2.Server{}")
      $0 = substr($0, 1, idx - 1) repl substr($0, idx + length("&http2.Server{}"))
      matches++
    }
    { print }
    END { if (matches != 1) exit 1 }
  ' "$caddy_app" > "$caddy_app.patched"; then
    rm -f "$caddy_app.patched"
    echo "Cannot apply the HTTP/2 server tuning to $caddy_app" >&2
    return 1
  fi
  mv "$caddy_app.patched" "$caddy_app"
}

# Attach a default-on Linux socket BPF filter (SO_ATTACH_FILTER) to Caddy TCP
# listening sockets so forged, optionless, zero-payload TCP RST+ACK segments are
# dropped before the kernel TCP state machine resets established connections.
patch_caddy_rst_guard() {
  local caddy_source="$1"
  local listen_unix="$caddy_source/listen_unix.go"
  if ! awk '
    /^func reusePort\(network, address string, conn syscall\.RawConn\) error \{$/ {
      in_reuse_port = 1
    }
    in_reuse_port && /^[[:space:]]*return conn\.Control\(func\(descriptor uintptr\) \{$/ {
      print
      print "\t\tattachRSTGuard(network, address, descriptor)"
      matches++
      next
    }
    in_reuse_port && /^\}$/ {
      in_reuse_port = 0
    }
    { print }
    END { if (matches != 1) exit 1 }
  ' "$listen_unix" > "$listen_unix.patched"; then
    rm -f "$listen_unix.patched"
    echo "Cannot apply the TCP RST guard to $listen_unix" >&2
    return 1
  fi
  mv "$listen_unix.patched" "$listen_unix"

  cat > "$caddy_source/rst_guard_linux.go" <<'EOF'
//go:build linux

package caddy

import (
	"sync"

	"go.uber.org/zap"
	"golang.org/x/sys/unix"
)

const (
	rstGuardTCPHeaderMinLen = 20
	rstGuardTCPFlagsOffset  = 13
	rstGuardTCPFlagRST      = 0x04
	rstGuardTCPFlagACK      = 0x10
	rstGuardTCPFlagRSTACK   = rstGuardTCPFlagRST | rstGuardTCPFlagACK
)

// rstGuardBPF drops forged, optionless, zero-payload TCP RST+ACK segments on
// TCP listening sockets (and accepted child sockets inherited via sk_clone_lock)
// where Linux tcp_filter() runs with skb->data pointing at the TCP header:
//
//	skb->len == 20 && (tcp[13] & (RST|ACK)) == (RST|ACK) -> drop (0)
//	otherwise                                            -> accept (0xffffffff)
var rstGuardBPF = [...]unix.SockFilter{
	{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_LEN, Jt: 0, Jf: 0, K: 0},
	{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 4, K: rstGuardTCPHeaderMinLen},
	{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, Jt: 0, Jf: 0, K: rstGuardTCPFlagsOffset},
	{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, Jt: 0, Jf: 0, K: rstGuardTCPFlagRSTACK},
	{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 0, Jf: 1, K: rstGuardTCPFlagRSTACK},
	{Code: unix.BPF_RET | unix.BPF_K, Jt: 0, Jf: 0, K: 0},
	{Code: unix.BPF_RET | unix.BPF_K, Jt: 0, Jf: 0, K: 0xffffffff},
}

var rstGuardWarnOnce sync.Once

func attachRSTGuard(network, address string, descriptor uintptr) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return
	}
	fprog := unix.SockFprog{
		Len:    uint16(len(rstGuardBPF)),
		Filter: &rstGuardBPF[0],
	}
	if err := unix.SetsockoptSockFprog(int(descriptor), unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &fprog); err != nil {
		rstGuardWarnOnce.Do(func() {
			Log().Warn("setting SO_ATTACH_FILTER for rst_guard; continuing without RST filtering",
				zap.String("network", network),
				zap.String("address", address),
				zap.Error(err))
		})
	}
}
EOF

  cat > "$caddy_source/rst_guard_other.go" <<'EOF'
//go:build !linux

package caddy

func attachRSTGuard(string, string, uintptr) {}
EOF
}

if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then
  return 0
fi

# Build the Caddy version tested by this module, using the local Naive plugin.
# Pin xcaddy so its own dependency changes cannot silently break daily syncs.
go install github.com/caddyserver/xcaddy/cmd/xcaddy@v0.4.7
caddy_module=github.com/caddyserver/caddy/v2
caddy_version=${CADDY_VERSION:-$(go list -mod=readonly -m -f '{{.Version}}' "$caddy_module")}
if [[ ! "$caddy_version" =~ ^v2\.[0-9]+\.[0-9]+$ ]]; then
  echo "Expected a stable Caddy v2 release, got: $caddy_version" >&2
  exit 1
fi

go mod download "$caddy_module@$caddy_version"
caddy_source=$(mktemp -d)
trap 'rm -rf "$caddy_source"' EXIT
cp -R "$(go env GOMODCACHE)/$caddy_module@$caddy_version/." "$caddy_source/"
chmod -R u+w "$caddy_source"
caddy_app="$caddy_source/modules/caddyhttp/app.go"
patch_caddy_http2 "$caddy_app"
patch_caddy_rst_guard "$caddy_source"

plugins=(--with "github.com/caddyserver/forwardproxy=$PWD")
if [[ -n "${CLOUDFLARE_VERSION:-}" ]]; then
  plugins+=(--with "github.com/caddy-dns/cloudflare@$CLOUDFLARE_VERSION")
fi
"$(go env GOPATH)/bin/xcaddy" build "$caddy_version" --replace "$caddy_module=$caddy_source" "${plugins[@]}"
./caddy list-modules | grep -Fx 'http.handlers.forward_proxy'
if [[ -n "${CLOUDFLARE_VERSION:-}" ]]; then
  ./caddy list-modules | grep -Fx 'dns.providers.cloudflare'
fi
[[ "$(./caddy version)" == "$caddy_version "* ]]
