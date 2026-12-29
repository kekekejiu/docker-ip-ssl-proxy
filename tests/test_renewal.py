"""Offline tests. Real OpenSSL keys, no CA requests or production files."""
import contextlib
import datetime
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ISSUER = Path(__file__).resolve().parents[1] / "issuer"
sys.path.insert(0, str(ISSUER))
import entrypoint as app
import renewal
import zerossl as ca

IP = "192.0.2.1"


def row(status="issued", ident="order1", age=0):
    now = datetime.datetime.now(datetime.timezone.utc)
    return dict(id=ident, common_name=IP, status=status,
                created=(now - datetime.timedelta(seconds=age)).strftime("%Y-%m-%d %H:%M:%S"))


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.ctx = contextlib.ExitStack()
        self.addCleanup(self.ctx.close)
        enter = self.ctx.enter_context
        self.root = Path(enter(tempfile.TemporaryDirectory()))
        self.state = self.root / "state"
        self.state.mkdir()
        enter(patch.dict(os.environ, CERT_NAME="ip", FORCE_ISSUE="0", RENEWAL_HEALTH="0"))
        enter(patch.multiple(app, CERT_DIR=str(self.root), STATE_DIR=str(self.state),
                             CROSS_SIGN_CERT=str(next(ISSUER.glob("Sectigo*.pem")))))
        self.log = enter(patch.object(app, "log"))
        self.reload = enter(patch.object(app, "reload_nginx"))
        self.network = enter(patch.object(ca, "_request", side_effect=AssertionError("network")))
        self.orders = enter(patch.object(ca, "list_orders", return_value=[]))
        self.create = enter(patch.object(ca, "create_certificate", return_value=row()))
        self.get = enter(patch.object(ca, "get_certificate", return_value=row()))
        self.download = enter(patch.object(ca, "download_certificate", side_effect=self.sign))
        self.cfg = dict(api_key="test", ip=IP, validity_days=90, verify_mode="standalone",
                        verify_port=80, renew_before_days=30, check_interval=43200)

    def tearDown(self):
        self.network.assert_not_called()

    def guard(self):
        return renewal.Guard(self.state, IP, self.log)

    def sign(self, *args, san=IP):
        leaf = subprocess.check_output([
            "openssl", "req", "-x509", "-new", "-key", str(self.guard().key),
            "-days", "90", "-subj", "/CN=" + san, "-addext", "subjectAltName=IP:" + san,
        ], stderr=subprocess.PIPE, text=True)
        return leaf, Path(app.CROSS_SIGN_CERT).read_text()

    def test_post_install_failure_reuses_issued_order_after_restart(self):
        for ext in ("chain.crt", "key", "crt"):
            (self.root / ("ip." + ext)).write_bytes(b"old")
        write = app.write_atomic

        def fail_crt(path, value, *args):
            if Path(path).name == "ip.crt":
                raise OSError("disk full")
            return write(path, value, *args)

        with patch.object(app, "write_atomic", side_effect=fail_crt):
            self.assertEqual(app.check_once(self.cfg), 1800)
        self.assertEqual(self.guard().pending["id"], "order1")
        saved = self.guard().key.read_bytes()
        self.reload.assert_not_called()
        for ext in ("chain.crt", "key", "crt"):
            self.assertEqual((self.root / ("ip." + ext)).read_bytes(), b"old")
        self.assertEqual(app.check_once(self.cfg), 43200)
        self.assertEqual(saved, (self.root / "ip.key").read_bytes())
        self.assertIsNone(self.guard().pending)
        self.assertFalse(self.guard().key.exists())
        self.assertEqual(app.check_once(self.cfg), 43200)
        self.create.assert_called_once()
        self.get.assert_called_once()
        self.reload.assert_called_once()

    def test_lost_post_response_recovers_only_matching_issued_key(self):
        self.create.side_effect = TimeoutError
        self.assertEqual(app.check_once(self.cfg), 1800)
        self.assertNotIn("id", self.guard().pending)
        self.assertEqual(app.check_once(self.cfg), 1800)
        self.orders.return_value = [row("draft")]
        self.assertEqual(app.check_once(self.cfg), 1800)
        self.download.assert_not_called()
        self.orders.return_value = [row()]
        self.assertEqual(app.check_once(self.cfg), 43200)
        self.create.assert_called_once()
        self.reload.assert_called_once()

    def test_wrong_key_from_ambiguous_post_is_rejected(self):
        self.create.side_effect = TimeoutError
        self.assertEqual(app.check_once(self.cfg), 1800)
        self.orders.return_value = [row()]
        leaf, chain = self.sign()
        ca.generate_key_and_csr(IP, str(self.guard().key))
        self.download.side_effect = None
        self.download.return_value = (leaf, chain)
        self.assertEqual(app.check_once(self.cfg), 1800)
        self.reload.assert_not_called()
        self.assertFalse((self.root / "ip.crt").exists())
        self.create.assert_called_once()

    def test_reload_failure_reuses_same_key(self):
        with patch.dict(os.environ, RENEWAL_HEALTH="1"):
            (self.root / ".renewal-guard-v1").write_text("ok")
            self.reload.side_effect = [False, True]
            self.assertEqual(app.check_once(self.cfg), 1800)
            key = self.guard().key.read_bytes()
            self.assertEqual(app.check_once(self.cfg), 43200)
            self.assertEqual(key, (self.root / "ip.key").read_bytes())
            self.create.assert_called_once()
            self.assertEqual(self.reload.call_count, 2)

    def test_wrong_san_prefix_never_installed(self):
        self.download.side_effect = lambda *args: self.sign(san=IP + "0")
        self.assertEqual(app.check_once(self.cfg), 1800)
        self.assertFalse((self.root / "ip.crt").exists())
        self.assertTrue(self.guard().key.exists())
        self.reload.assert_not_called()

    def test_no_guess_when_key_missing(self):
        self.download.side_effect = OSError
        app.check_once(self.cfg)
        self.guard().key.unlink()
        self.assertEqual(app.check_once(self.cfg), 1800)
        self.create.assert_called_once()
        self.download.assert_called_once()

    def test_retry_challenge_on_same_order(self):
        draft = row("draft")
        self.create.return_value = draft
        self.get.side_effect = [draft, row()]
        url = "http://" + IP + "/.well-known/pki-validation/ABC.txt"
        with patch.object(ca, "extract_http_challenge", return_value=(url, "ok")), \
             patch.object(app.http_verify, "serve", return_value=contextlib.nullcontext()), \
             patch.object(app.http_verify, "self_check", side_effect=[(False, ""), (True, "")]), \
             patch.object(ca, "start_validation") as start:
            self.assertEqual(app.check_once(self.cfg), 1800)
            start.assert_not_called()
            self.assertEqual(app.check_once(self.cfg), 43200)
            start.assert_called_once()
        self.create.assert_called_once()

    def test_force_survives_restart_and_resets_when_disabled(self):
        with patch.dict(os.environ, FORCE_ISSUE="1"):
            app.check_once(self.cfg)
            self.assertTrue(self.guard().data["force_consumed"])
            app.check_once(self.cfg)
            self.orders.assert_called_once()
        app.check_once(self.cfg)
        self.assertFalse(self.guard().data.get("force_consumed"))
        self.create.assert_called_once()

    def test_force_cannot_bypass_recent_order_or_attempt_limit(self):
        with patch.dict(os.environ, FORCE_ISSUE="1"):
            for orders in ([row()], [row("draft")], [row("pending_validation")],
                           [row("cancelled"), row("cancelled", "order2")]):
                self.orders.return_value = orders
                self.assertEqual(app.check_once(self.cfg), 1800)
            self.orders.return_value = []
            g = self.guard()
            g.data["attempts"] = [renewal.time.time() - 3600, renewal.time.time() - 86390]
            g.save()
            self.assertEqual(app.check_once(self.cfg), 1800)
        self.create.assert_not_called()

    def test_breaker_and_cooldown(self):
        self.orders.side_effect = TimeoutError
        for _ in range(4):
            self.assertEqual(app.check_once(self.cfg), 1800)
        self.assertEqual(self.orders.call_count, 3)
        self.assertGreater(self.guard().data["pause_until"], renewal.time.time())
        self.create.assert_not_called()
        self.orders.side_effect = None
        with patch.object(renewal.time, "time", return_value=renewal.time.time() + renewal.DAY + 1):
            self.assertEqual(app.check_once(self.cfg), 43200)
        self.create.assert_called_once()

    def test_concurrency_and_invalid_state_fail_closed(self):
        with renewal.exclusive(self.state), self.assertRaises(renewal.Hold):
            app.check_once(self.cfg)
        self.guard().path.write_bytes(b"{")
        with self.assertRaises(ValueError):
            app.check_once(self.cfg)
        self.create.assert_not_called()

    def test_state_write_failure_prevents_post(self):
        with patch.object(renewal.Guard, "save", side_effect=OSError), self.assertRaises(OSError):
            app.check_once(self.cfg)
        self.create.assert_not_called()

    def test_warning_thresholds_and_health(self):
        for days in (20, 15, 14, 7, 3, 1, 0):
            self.guard().expiry(days)
        self.assertEqual(self.log.call_count, 4)
        with patch.dict(os.environ, RENEWAL_HEALTH="1"):
            app.mark_guard_ready()
            app.mark_guard_ready()
        self.reload.assert_called_once()
        self.assertEqual((self.root / ".renewal-guard-v1").read_text(), "ok\n")


class ApiTests(unittest.TestCase):
    def test_search_and_incomplete_page(self):
        with patch.object(ca, "_request_json") as request:
            request.return_value = dict(total_count=2, results=[row(), dict(row(), common_name=IP + "0")])
            self.assertEqual(len(ca.list_orders("test", IP)), 1)
            self.assertEqual(request.call_args.kwargs["params"]["search"], IP)
            request.return_value = dict(total_count=1, results=[])
            self.assertRaises(ca.ZeroSSLError, ca.list_orders, "test", IP)

    def test_api_error_does_not_print_response(self):
        with patch.object(ca, "_request", return_value=json.dumps(dict(success=0, error="private"))):
            with self.assertRaises(ca.ZeroSSLError) as error:
                ca.list_orders("test", IP)
        self.assertNotIn("private", str(error.exception))
