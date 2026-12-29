"""Persist a renewal before sending the first request. Keep the key until install."""
import contextlib
import datetime
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile
import time

import zerossl

DAY = 86400
FAIL_LIMIT = 3
CREATE_LIMIT = 2
TERMINAL = {"revoked", "cancelled", "expired"}


class Hold(RuntimeError):
    """Keep the existing order and check again later."""


def atomic(path, value, mode=0o600):
    path = Path(path)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".renew-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(value if isinstance(value, bytes) else value.encode())
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
        if os.name == "posix":
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        Path(tmp).unlink(missing_ok=True)


@contextlib.contextmanager
def exclusive(state_dir):
    """The certificate paths are shared even if the detected IP changes."""
    with open(Path(state_dir) / "issuer.lock", "a+b") as lock:
        try:
            if os.name == "nt":
                import msvcrt
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise Hold("已有签发任务，或状态目录无法加锁") from exc
        yield


def created(row):
    value = datetime.datetime.fromisoformat(row["created"].replace("Z", "+00:00"))
    if value.tzinfo is None:
        value = value.replace(tzinfo=datetime.timezone.utc)
    return value.timestamp()


class Guard:
    def __init__(self, directory, ip, log):
        self.directory = Path(directory)
        self.ip = str(ipaddress.IPv4Address(ip))
        self.log = log
        self.path = self.directory / ("renew-" + self.ip + ".json")
        self.key = self.directory / ("renew-" + self.ip + ".key")
        try:
            self.data = json.loads(self.path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            self.data = {"ip": self.ip, "attempts": [], "pending": None,
                         "failures": 0, "pause_until": 0, "alerts": {}}
        if (self.data["ip"] != self.ip or not isinstance(self.data["attempts"], list)
                or (self.data["pending"] is not None and
                    (not isinstance(self.data["pending"], dict) or "started" not in self.data["pending"]
                     or not isinstance(self.data["pending"].get("before"), list)))):
            raise ValueError("签发状态与 IP 不匹配")
        self.pending = self.data["pending"]

    def save(self):
        self.data["pending"] = self.pending
        atomic(self.path, json.dumps(self.data, sort_keys=True))

    def alert(self, event, message):
        now = time.time()
        if now - self.data["alerts"].get(event, 0) < DAY:
            return
        text = "IP 证书 %s | %s" % (self.ip, message)
        self.log(text)
        self.data["alerts"][event] = now
        self.save()

    def expiry(self, remaining):
        if remaining is not None:
            for days in (1, 3, 7, 15):
                if remaining <= days:
                    self.alert("expiry-%d" % days, "剩余有效期 %.1f 天" % remaining)
                    return

    def failed(self, reason):
        self.data["failures"] += 1
        count = self.data["failures"]
        if count >= FAIL_LIMIT and not self.data["pause_until"]:
            self.data["pause_until"] = time.time() + DAY
        self.save()
        self.alert("failure" if count < FAIL_LIMIT else "breaker",
                   "签发失败 %d 次 (%s)%s" % (
                       count, reason, "，暂停新建订单" if count >= FAIL_LIMIT else ""))

    def completed(self, order_id):
        self.pending = None
        self.data["force_consumed"] = os.environ.get("FORCE_ISSUE", "").lower() in ("1", "true", "yes")
        self.data.update(last_success=time.time(), last_id=order_id, failures=0,
                         pause_until=0, alerts={})
        self.save()
        self.key.unlink(missing_ok=True)

    def prepare(self, api_key):
        """Return (existing order, CSR). Only a reserved request may get a CSR."""
        now = time.time()
        if self.pending and self.pending.get("id"):
            ident = self.pending["id"]
            if not re.fullmatch("[A-Za-z0-9_-]+", ident):
                raise ValueError("订单编号无效")
            row = zerossl.get_certificate(api_key, ident)
            if row.get("id") != ident or row.get("common_name") != self.ip:
                raise ValueError("订单与本机不匹配")
            if row["status"] in TERMINAL:
                self.pending = None
                self.save()
                raise zerossl.ZeroSSLError("旧订单已终止")
            if not self.key.is_file():
                raise Hold("旧订单私钥缺失，暂停新建并等待人工核对")
            return row, None

        pause = self.data["pause_until"]
        if pause and now < pause and not self.pending:
            raise Hold("连续失败，暂停新建 24 小时")
        attempts = [t for t in self.data["attempts"] if t > now - DAY]
        if not self.pending and len(attempts) >= CREATE_LIMIT:
            raise Hold("已达本机每 IP 滚动 24 小时两次上限")
        if not self.pending and self.data.get("last_success", 0) > now - DAY:
            raise Hold("本机近 24 小时已经成功签发")
        recent = zerossl.list_orders(api_key, self.ip)
        if self.pending:
            # A timed-out POST may have succeeded. Only try a matching certificate
            # with the preserved key. Never trigger validation of an unknown draft.
            start = self.pending["started"]
            possible = [x for x in recent if created(x) >= start - 300
                        and x["status"] not in TERMINAL and x["id"] not in self.pending["before"]]
            if len(possible) == 1 and possible[0]["status"] == "issued" and self.key.is_file():
                return possible[0], None
            if possible or now - start < DAY or (len(recent) == 25 and created(recent[-1]) >= start - 300):
                raise Hold("创建结果不确定，保留私钥并等待核对")
            # No matching order after a whole day of reconciliation.
            self.pending = None
            self.save()

        if pause:
            if now < pause:
                raise Hold("连续失败，暂停新建 24 小时")
            self.data.update(failures=0, pause_until=0)
            self.save()
        today = [row for row in recent if created(row) > now - DAY]
        if len({row["id"] for row in today}) >= CREATE_LIMIT or len(attempts) >= CREATE_LIMIT:
            raise Hold("已达每 IP 滚动 24 小时两次上限")
        if any(x["status"] not in TERMINAL for x in today):
            raise Hold("近 24 小时已有签发或进行中的订单")
        if self.data.get("last_success", 0) > now - DAY:
            raise Hold("本机近 24 小时已经成功签发")
        if self.key.exists():
            # Never overwrite an orphaned private key.
            self.key.replace(self.key.with_suffix(".key.saved-%d" % time.time_ns()))
        csr = zerossl.generate_key_and_csr(self.ip, str(self.key))
        os.chmod(self.key, 0o600)
        with self.key.open("r+b") as stream:
            os.fsync(stream.fileno())
        now = time.time()
        self.data["attempts"] = attempts + [now]
        self.pending = {"started": now, "before": [x["id"] for x in recent]}
        self.save()
        return None, csr
