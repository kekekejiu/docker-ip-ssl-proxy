#!/usr/bin/env bash
# 核对本机默认 TLS 站点。只在证书持续不一致且检查通过时平滑重载。
set -euo pipefail

port=${TLS_CHECK_PORT:-}
if [[ ! $port =~ ^[1-9][0-9]{0,4}$ ]] || (( port > 65535 )); then
  echo "TLS_CHECK_PORT 必须是 1 到 65535 的端口号" >&2
  exit 2
fi
cd "${PROJECT_DIR:-/opt/lnmpr}"
cert=nginx/cert/ip.crt
ip=$(cat nginx/cert/.ip)
[[ $ip =~ ^[0-9]+(\.[0-9]+){3}$ ]] || { echo "未找到签发器记录的 IPv4 地址" >&2; exit 1; }

served_fingerprint() {
  timeout 8 openssl s_client -connect "127.0.0.1:$port" -noservername </dev/null 2>/dev/null |
    openssl x509 -noout -fingerprint -sha256
}

openssl x509 -in "$cert" -noout -checkend 0 >/dev/null
disk=$(openssl x509 -in "$cert" -noout -fingerprint -sha256)
current=$(served_fingerprint)
if [[ $current != "$disk" ]]; then
  # 给签发器自行重载留出时间。
  sleep 3
  current=$(served_fingerprint)
  if [[ $current != "$disk" ]]; then
    openssl verify -purpose sslserver -verify_ip "$ip" -untrusted "$cert" "$cert"
    docker exec nginx nginx -t
    docker exec nginx nginx -s reload
    sleep 3
    current=$(served_fingerprint)
    if [[ $current != "$disk" ]]; then
      echo "端口 $port 平滑重载后仍未使用磁盘证书" >&2
      exit 1
    fi
  fi
fi
echo "端口 $port 与磁盘证书指纹一致"
