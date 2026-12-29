#!/usr/bin/env python3
"""容器启动时探测本机公网 IPv4，申请 ZeroSSL IP 证书，之后常驻自动续期。

证书按 <IP>.crt / <IP>.key / <IP>.chain.crt 命名写入 /certs。
验证阶段由本进程临时监听 80 端口，无需 nginx 配合。
"""

import datetime
import os
import re
from pathlib import Path
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import http_verify
import renewal
import webroot_verify
import zerossl

CERT_DIR = os.environ.get("CERT_DIR", "/certs")
STATE_DIR = os.environ.get("STATE_DIR", "/state")
CROSS_SIGN_CERT = os.environ.get(
    "CROSS_SIGN_CERT",
    "/app/SectigoPublicServerAuthenticationRootR46_USERTrust.pem",
)

def log(msg):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print("[%s] %s" % (ts, msg), flush=True)


def env_int(name, default):
    try:
        return int(os.environ.get(name, "").strip() or default)
    except ValueError:
        return default


def detect_public_ipv4(timeout=8):
    """探测公网 IPv4。

    必须强制 IPv4：双栈机器上多数探测服务会优先返回 IPv6，而 ZeroSSL 不签 IPv6。
    Docker 用户自定义网络的内嵌 DNS(127.0.0.11) 在部分宿主上转发不可靠，
    因此先用免 DNS 的直连 IP 方式，失败再退回域名方式。
    """
    for ip in _detect_via_literal_ip(timeout):
        log("探测到公网 IPv4: %s" % ip)
        return ip
    for ip in _detect_via_hostname(timeout):
        log("探测到公网 IPv4: %s" % ip)
        return ip
    return None


def _detect_via_literal_ip(timeout):
    """直接连服务商 IP，完全绕开 DNS。"""
    import http.client
    # (IP, Host 头, 路径) —— 均为返回纯文本 IPv4 的服务
    endpoints = [
        ("1.1.1.1", "one.one.one.one", "/cdn-cgi/trace"),
        ("104.16.132.229", "www.cloudflare.com", "/cdn-cgi/trace"),
    ]
    for addr, host, path in endpoints:
        try:
            conn = http.client.HTTPSConnection(addr, 443, timeout=timeout)
            conn.request("GET", path, headers={"Host": host, "User-Agent": "curl/8"})
            body = conn.getresponse().read().decode("utf-8", "replace")
            conn.close()
            for line in body.splitlines():
                if line.startswith("ip="):
                    candidate = line[3:].strip()
                    if is_ipv4(candidate):
                        yield candidate
                        return
        except Exception as exc:
            log("  直连 %s 探测失败: %s" % (host, exc))


def _detect_via_hostname(timeout):
    """退路：走域名解析，但把 socket 限制为 IPv4。"""
    import socket
    import urllib.request

    orig = socket.getaddrinfo

    def ipv4_only(host, port, family=0, type=0, proto=0, flags=0):
        return orig(host, port, socket.AF_INET, type, proto, flags)

    socket.getaddrinfo = ipv4_only
    try:
        for url in ("https://api.ipify.org", "https://ipv4.icanhazip.com",
                    "https://ifconfig.me/ip"):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "curl/8"})
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    candidate = resp.read().decode().strip()
                if is_ipv4(candidate):
                    yield candidate
                    return
            except Exception as exc:
                log("  %s 探测失败: %s" % (url, exc))
    finally:
        socket.getaddrinfo = orig


def is_ipv4(value):
    import socket
    try:
        socket.inet_pton(socket.AF_INET, value)
        return True
    except (OSError, ValueError):
        return False


def load_settings():
    key = (os.environ.get("ZEROSSL_API_KEY") or "").strip()
    if not key:
        die("未设置 ZEROSSL_API_KEY，请在 .env 中填写你的 ZeroSSL API access key")

    ip = (os.environ.get("CERT_IP") or "").strip()
    if ip and not is_ipv4(ip):
        die("CERT_IP=%s 不是合法 IPv4。ZeroSSL 不签发 IPv6 证书" % ip)
    if not ip:
        ip = detect_public_ipv4()
        if not ip:
            die("无法自动探测公网 IPv4，请在 .env 里显式设置 CERT_IP")

    return {
        "api_key": key,
        "ip": ip,
        "validity_days": env_int("CERT_VALIDITY_DAYS", 90),
        "renew_before_days": env_int("RENEW_BEFORE_DAYS", 30),
        "check_interval": max(1, env_int("CHECK_INTERVAL_HOURS", 12)) * 3600,
        "verify_port": env_int("VERIFY_PORT", 80),
        "verify_mode": (os.environ.get("VERIFY_MODE") or "standalone").strip().lower(),
        "verify_webroot": (os.environ.get("VERIFY_WEBROOT") or "").strip(),
    }


def die(msg):
    log("致命错误: %s" % msg)
    raise SystemExit(1)

def cert_paths(ip):
    """CERT_NAME 为空时按 IP 命名；设为 ip 则输出 ip.crt / ip.key。"""
    stem = (os.environ.get("CERT_NAME") or "").strip() or ip
    return {
        "crt": os.path.join(CERT_DIR, "%s.crt" % stem),
        "key": os.path.join(CERT_DIR, "%s.key" % stem),
        "chain": os.path.join(CERT_DIR, "%s.chain.crt" % stem),
    }


def days_left(crt_path, ip):
    """返回本地证书剩余天数；证书不存在或 SAN 不含该 IP 时返回 None。"""
    if not os.path.exists(crt_path):
        return None
    proc = subprocess.run(["openssl", "x509", "-in", crt_path, "-noout", "-ext", "subjectAltName", "-enddate"],
                          capture_output=True, text=True)
    if proc.returncode != 0 or not re.search(r"IP Address:" + re.escape(ip) + r"(?![0-9.])", proc.stdout):
        return None
    for line in proc.stdout.splitlines():
        if line.startswith("notAfter="):
            raw = line.split("=", 1)[1].strip()
            try:
                exp = datetime.datetime.strptime(raw, "%b %d %H:%M:%S %Y %Z")
            except ValueError:
                return None
            exp = exp.replace(tzinfo=datetime.timezone.utc)
            return (exp - datetime.datetime.now(datetime.timezone.utc)).total_seconds() / 86400.0
    return None


def write_atomic(path, content, mode=0o644):
    renewal.atomic(path, content, mode)


_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s+.*?\s+-----END CERTIFICATE-----",
    re.DOTALL,
)


def certificate_blocks(pem):
    """从 ZeroSSL 返回文本中提取规范化 PEM 证书块。"""
    return [block.strip() + "\n" for block in _PEM_CERT_RE.findall(pem or "")]


def load_cross_sign_certificate():
    """读取内置的 R46 -> USERTrust 交叉签名证书。"""
    try:
        with open(CROSS_SIGN_CERT, "r", encoding="utf-8") as fh:
            blocks = certificate_blocks(fh.read())
    except OSError as exc:
        raise zerossl.ZeroSSLError("无法读取 R46 交叉签名证书: %s" % exc) from exc
    if len(blocks) != 1:
        raise zerossl.ZeroSSLError("R46 交叉签名证书格式无效")
    return blocks[0]


def build_fullchain(certificate_pem, ca_bundle_pem):
    """构建兼容旧客户端的链：叶证书、ZeroSSL CA、R46 交叉证书。"""
    leaves = certificate_blocks(certificate_pem)
    chains = certificate_blocks(ca_bundle_pem)
    cross_sign = load_cross_sign_certificate()
    if not leaves:
        raise zerossl.ZeroSSLError("certificate.crt 不含合法 PEM 证书")
    if not chains:
        raise zerossl.ZeroSSLError("ca_bundle.crt 不含合法 PEM 中间证书链")
    chain_ordered = []
    chain_seen = set()
    for block in chains + [cross_sign]:
        fingerprint = block.replace("\r", "").strip()
        if fingerprint not in chain_seen:
            chain_ordered.append(block)
            chain_seen.add(fingerprint)
    ordered = []
    seen = set()
    for block in leaves + chain_ordered:
        fingerprint = block.replace("\r", "").strip()
        if fingerprint not in seen:
            ordered.append(block)
            seen.add(fingerprint)
    return "".join(ordered), "".join(chain_ordered)


def repair_existing_fullchain(paths):
    """无需重新签发，为已有证书追加缺失的 R46 交叉签名证书。"""
    if not os.path.exists(paths["crt"]):
        return False
    try:
        with open(paths["crt"], "r", encoding="utf-8") as fh:
            blocks = certificate_blocks(fh.read())
    except OSError as exc:
        raise zerossl.ZeroSSLError("无法读取现有证书链: %s" % exc) from exc
    if len(blocks) < 2:
        return False
    cross_sign = load_cross_sign_certificate()
    if cross_sign.strip() in {block.strip() for block in blocks}:
        return False
    fullchain, normalized_chain = build_fullchain(blocks[0], "".join(blocks[1:]))
    write_atomic(paths["crt"], fullchain)
    write_atomic(paths["chain"], normalized_chain)
    log("已为现有证书补入 R46 -> USERTrust 交叉签名链")
    return True


def validate_certificate_pair(fullchain, key_path, ip=None):
    """写入前校验 fullchain 可解析，并确认站点证书与私钥公钥一致。"""
    cert_tmp = key_path + ".fullchain.check"
    pub_cert = key_path + ".cert.pub"
    pub_key = key_path + ".key.pub"
    try:
        write_atomic(cert_tmp, fullchain)
        if ip and (days_left(cert_tmp, ip) or 0) <= 0:
            raise zerossl.ZeroSSLError("证书已过期或 IP 不匹配")
        subprocess.run(["openssl", "x509", "-in", cert_tmp, "-noout", "-subject", "-issuer"],
                       check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        with open(pub_cert, "wb") as out:
            subprocess.run(["openssl", "x509", "-in", cert_tmp, "-pubkey", "-noout"],
                           check=True, stdout=out, stderr=subprocess.PIPE)
        with open(pub_key, "wb") as out:
            subprocess.run(["openssl", "pkey", "-in", key_path, "-pubout"],
                           check=True, stdout=out, stderr=subprocess.PIPE)
        with open(pub_cert, "rb") as a, open(pub_key, "rb") as b:
            if a.read() != b.read():
                raise zerossl.ZeroSSLError("certificate.crt 与 private.key 不匹配")
    except subprocess.CalledProcessError as exc:
        raise zerossl.ZeroSSLError("证书或私钥校验失败: %s" % exc.stderr.decode("utf-8", "replace")) from exc
    finally:
        for path in (cert_tmp, pub_cert, pub_key):
            try:
                os.remove(path)
            except OSError:
                pass


def reload_nginx():
    """证书换新后让 nginx 重载。

    优先通过挂载的 docker socket 直接对目标容器执行 nginx -s reload；
    未挂载 socket 时退回写信号文件，由 nginx 容器内的 reloader 轮询。
    """
    target = (os.environ.get("NGINX_CONTAINER") or "").strip()
    if target and os.path.exists("/var/run/docker.sock"):
        if docker_exec_reload(target):
            return True
        log("  socket 重载失败，退回信号文件方式")

    write_atomic(os.path.join(CERT_DIR, ".reload"),
                 datetime.datetime.now().isoformat() + "\n")
    log("  已写入 reload 信号")
    return False


def docker_exec_reload(container):
    """经 Docker Engine API 在目标容器内执行 nginx -s reload。"""
    import http.client
    import json as _json

    def api(method, path, body=None):
        conn = http.client.HTTPConnection("localhost", timeout=30)
        conn.sock = _unix_socket("/var/run/docker.sock")
        payload = _json.dumps(body).encode() if body is not None else None
        conn.request(method, path, body=payload,
                     headers={"Content-Type": "application/json", "Host": "docker"})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp.status, data

    try:
        status, data = api("POST", "/containers/%s/exec" % container,
                           {"AttachStdout": True, "AttachStderr": True,
                            "Cmd": ["nginx", "-s", "reload"]})
        if status not in (200, 201):
            log("  创建 exec 失败 (HTTP %s): %s" % (status, data[:200]))
            return False
        exec_id = _json.loads(data)["Id"]
        status, data = api("POST", "/exec/%s/start" % exec_id, {"Detach": False, "Tty": False})
        if status != 200:
            log("  启动 exec 失败 (HTTP %s)" % status)
            return False
        status, info = api("GET", "/exec/%s/json" % exec_id)
        if status != 200 or _json.loads(info).get("ExitCode") != 0:
            log("  nginx 重载未成功")
            return False
        log("  已通知容器 %s 重载 nginx" % container)
        return True
    except Exception as exc:
        log("  docker socket 重载异常: %s" % exc)
        return False


def _unix_socket(path):
    import socket
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(30)
    sock.connect(path)
    return sock

def wait_until_issued(api_key, cert_id, timeout=900, interval=15):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        obj = zerossl.get_certificate(api_key, cert_id)
        status = obj.get("status")
        if status != last:
            log("  状态: %s" % status)
            last = status
        if status == "issued":
            return obj
        if status in ("cancelled", "revoked", "expired"):
            raise zerossl.ZeroSSLError("证书进入终态 %s" % status)
        time.sleep(interval)
    raise zerossl.ZeroSSLError("等待签发超时")


def validate_order(cfg, guard, cert):
    ip, api_key = cfg["ip"], cfg["api_key"]
    if cert["status"] == "issued":
        return cert
    if cert["status"] not in ("draft", "pending_validation"):
        return wait_until_issued(api_key, cert["id"])

    url, content = zerossl.extract_http_challenge(cert, ip)
    url_path = "/" + url.split("/", 3)[-1]
    if not re.fullmatch(r"http://" + re.escape(ip) + r"/\.well-known/pki-validation/[A-Za-z0-9_-]+\.txt", url):
        raise zerossl.ZeroSSLError("验证路径不合法")
    if cfg["verify_mode"] == "webroot":
        verifier = webroot_verify.serve(cfg["verify_webroot"], {url_path: content})
    else:
        verifier = http_verify.serve(cfg["verify_port"], {url_path: content})

    with verifier:
        ok, _ = http_verify.self_check(url, content)
        if not ok:
            raise zerossl.ZeroSSLError("HTTP 文件验证自检失败，请检查 80 端口与验证目录")
        if not guard.pending.get("validation_started"):
            zerossl.start_validation(api_key, cert["id"])
            guard.pending["validation_started"] = True
            guard.save()
        return wait_until_issued(api_key, cert["id"])


def install(paths, fullchain, chain, key):
    """Replace the leaf last. Keep the staged key until every write succeeds."""
    old = {k: Path(p).read_bytes() if os.path.exists(p) else None for k, p in paths.items()}
    modes = {"crt": 0o644, "chain": 0o644, "key": 0o600}
    changed = []
    try:
        for name, value in (("chain", chain), ("key", key), ("crt", fullchain)):
            write_atomic(paths[name], value, modes[name])
            changed.append(name)
    except Exception:
        for name in reversed(changed):
            if old[name] is None:
                Path(paths[name]).unlink(missing_ok=True)
            else:
                write_atomic(paths[name], old[name], modes[name])
        raise


def issue_once(cfg, guard):
    ip, api_key = cfg["ip"], cfg["api_key"]
    cert, csr = guard.prepare(api_key)
    if cert is None:
        cert = zerossl.create_certificate(api_key, ip, csr, cfg["validity_days"])
        if not re.fullmatch("[A-Za-z0-9_-]+", cert["id"]) or cert["common_name"] != ip:
            raise zerossl.ZeroSSLError("新订单与本机不匹配")
        guard.pending["id"] = cert["id"]
        guard.save()
    else:
        log("恢复原订单，跳过新建")

    final = validate_order(cfg, guard, cert)
    crt, chain = zerossl.download_certificate(api_key, cert["id"])
    fullchain, normalized_chain = build_fullchain(crt, chain)
    validate_certificate_pair(fullchain, str(guard.key), ip)
    install(cert_paths(ip), fullchain, normalized_chain, guard.key.read_bytes())
    if not reload_nginx() and os.environ.get("RENEWAL_HEALTH") == "1":
        raise zerossl.ZeroSSLError("已安装证书，等待重试 Nginx 重载")
    guard.completed(cert["id"])
    log("完成，到期时间 %s" % final.get("expires"))
    return final


def mark_guard_ready():
    """Full-stack deployments can observe initialization on the gate health check."""
    if os.environ.get("RENEWAL_HEALTH") != "1":
        return
    marker = Path(CERT_DIR) / ".renewal-guard-v1"
    if not marker.exists():
        # Load the new include once on existing bind-mounted nginx deployments.
        try:
            if reload_nginx():
                write_atomic(marker, "ok\n")
        except OSError:
            log("无法更新健康检查标记，继续检查证书")


def check_once(cfg):
    with renewal.exclusive(STATE_DIR):
        ip = cfg["ip"]
        guard = renewal.Guard(STATE_DIR, ip, log)
        paths = cert_paths(ip)
        write_atomic(os.path.join(CERT_DIR, ".ip"), ip + "\n")
        force = os.environ.get("FORCE_ISSUE", "").lower() in ("1", "true", "yes")
        if not force and guard.data.pop("force_consumed", False):
            guard.save()
        force = force and not guard.data.get("force_consumed")
        left = days_left(paths["crt"], ip)
        guard.expiry(left)
        if not guard.pending and repair_existing_fullchain(paths):
            reload_nginx()
        mark_guard_ready()
        if not guard.pending and not force and left is not None and left > cfg["renew_before_days"]:
            log("证书剩余 %.1f 天，无需续期" % left)
            return cfg["check_interval"]
        try:
            issue_once(cfg, guard)
        except renewal.Hold as exc:
            guard.alert("hold", str(exc))
            return 1800
        except Exception as exc:
            reason = str(exc) if isinstance(exc, zerossl.ZeroSSLError) else type(exc).__name__
            log("续期失败，保留状态，30 分钟后复查 (%s)" % reason)
            guard.failed(type(exc).__name__)
            return 1800
        return cfg["check_interval"]


def main():
    os.makedirs(CERT_DIR, exist_ok=True)
    os.makedirs(STATE_DIR, exist_ok=True)
    cfg = load_settings()
    log("目标 IP: %s | 有效期 %d 天 | 剩余 %d 天内续期 | 每 %d 小时检查"
        % (cfg["ip"], cfg["validity_days"], cfg["renew_before_days"], cfg["check_interval"] // 3600))
    while True:
        try:
            interval = check_once(cfg)
        except Exception as exc:
            # Never issue on a lock error, corrupt state or an unwritable volume.
            log("无法安全检查续期，30 分钟后复查 (%s)" % type(exc).__name__)
            interval = 1800
        time.sleep(interval)


if __name__ == "__main__":
    sys.exit(main())
