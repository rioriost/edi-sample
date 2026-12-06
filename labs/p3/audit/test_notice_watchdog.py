import base64
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from functools import partial
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from evaluate_reconciliation import InvalidInput
import notice_external_watchdog as observer
import notice_host_probe as host


BASE = "edi-notice-health@publish"
TICK = 100_000_000
NOW = datetime(2026, 12, 2, tzinfo=timezone.utc)


def fields(suffix):
    return {"Id": BASE + suffix, "LoadState": "loaded", "NeedDaemonReload": "no", "DropInPaths": "",
            "FragmentPath": "/etc/systemd/system/edi-notice-health@" + suffix}


def public_key(value):
    wire = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes([value]) * 32
    return "ssh-ed25519 " + base64.b64encode(wire).decode("ascii")


class NoticeHostProbeTest(unittest.TestCase):
    def setUp(self):
        self.timer = fields(".timer") | {
            "ActiveState": "active", "SubState": "waiting", "LastTriggerUSecMonotonic": str(TICK),
        }
        self.service = fields(".service") | {
            "ActiveState": "inactive", "Result": "success", "ExecMainCode": "1", "ExecMainStatus": "0",
            "ExecMainStartTimestampMonotonic": str(TICK + 1), "ExecMainExitTimestampMonotonic": str(TICK + 2),
        }

    def read(self, now=TICK + 3):
        readback = {self.timer["Id"]: self.timer, self.service["Id"]: self.service}
        return host.sample("publish", lambda unit, _: readback[unit], lambda: now)

    def test_inactive_or_stale_checker_is_not_healthy_even_if_last_result_succeeded(self):
        self.assertEqual(self.read(TICK + host.MAX_AGE_US), "health_sample_current")
        self.assertEqual(self.read(TICK + host.MAX_AGE_US + 1), "health_sample_overdue")
        self.timer["ActiveState"] = "inactive"
        self.assertEqual(self.read(), "health_timer_inactive")

    def test_in_flight_or_failed_sample_does_not_reuse_prior_success(self):
        self.service["ExecMainStartTimestampMonotonic"] = str(TICK - 1)
        self.assertEqual(self.read(), "health_sample_pending")
        self.service.update({
            "ActiveState": "failed", "Result": "exit-code", "ExecMainStatus": "1",
            "ExecMainStartTimestampMonotonic": str(TICK + 1),
        })
        self.assertEqual(self.read(), "local_heartbeat_alert")
        self.service["ExecMainStatus"] = "2"
        self.assertEqual(self.read(), "local_heartbeat_invalid")

    def test_forged_unit_or_future_timestamp_is_invalid(self):
        for field, altered in (
            ("FragmentPath", "/tmp/substituted.service"), ("DropInPaths", "/etc/substituted.conf"),
            ("ExecMainExitTimestampMonotonic", str(TICK + 4)),
        ):
            with self.subTest(field=field), patch.dict(self.service, {field: altered}):
                with self.assertRaisesRegex(InvalidInput, "host_readback_invalid"):
                    self.read()

    def test_sql_probe_checks_only_the_standalone_sql_units(self):
        prefix = "edi-notice-sql-health"
        timer, service = prefix + ".timer", prefix + ".service"
        readback = {
            unit: values | {"Id": unit, "FragmentPath": f"/etc/systemd/system/{unit}"}
            for unit, values in ((timer, self.timer), (service, self.service))
        }
        show = Mock(side_effect=lambda unit, _: readback[unit])
        self.assertEqual(host.sample("sql-publish", show, lambda: TICK + 3), "health_sample_current")
        self.assertEqual([call.args[0] for call in show.call_args_list], [timer, service])
        readback[service]["FragmentPath"] = self.service["FragmentPath"]
        with self.assertRaisesRegex(InvalidInput, "host_readback_invalid"):
            host.sample("sql-publish", show, lambda: TICK + 3)

    def test_reads_raw_numeric_timer_property_from_bus_not_pretty_systemctl_output(self):
        manager_fields = dict(self.timer)
        del manager_fields["LastTriggerUSecMonotonic"]
        systemctl = "".join(f"{key}={value}\n" for key, value in manager_fields.items()).encode("ascii")
        for raw in (b"t 100000000\n", b"t 1min 40s\n"):
            with self.subTest(raw=raw), patch.object(host, "read_manager", side_effect=[systemctl, raw]) as calls:
                if raw == b"t 100000000\n":
                    self.assertEqual(host.show_unit(self.timer["Id"], host.TIMER_PROPERTIES), self.timer)
                else:
                    with self.assertRaisesRegex(InvalidInput, "host_readback_invalid"):
                        host.show_unit(self.timer["Id"], host.TIMER_PROPERTIES)
                first, second = [call.args[0] for call in calls.call_args_list]
                self.assertNotIn("LastTriggerUSecMonotonic", first[-3])
                self.assertEqual(second[-3:], [
                    "/org/freedesktop/systemd1/unit/edi_2dnotice_2dhealth_40publish_2etimer",
                    "org.freedesktop.systemd1.Timer", "LastTriggerUSecMonotonic",
                ])


class NoticeExternalWatchdogTest(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(TemporaryDirectory(dir=Path.cwd())))
        self.key = root / "synthetic-identity"
        self.key.touch(mode=0o600)
        self.approval = {"version": 1, "expiresAt": "2026-12-02T00:01:00Z", "identityFile": str(self.key),
                         "publish": {"address": "10.77.0.2", "hostKey": public_key(12)},
                         "receive": {"address": "10.77.0.3", "hostKey": public_key(13)}}

    def run_watchdog(self, probe, approval=None, clock=lambda: NOW, digest=None):
        raw = json.dumps(self.approval if approval is None else approval).encode("ascii")
        return observer.evaluate(raw, hashlib.sha256(raw).hexdigest() if digest is None else digest, clock, probe)

    @staticmethod
    def reply(role):
        return json.dumps({"version": 1, "role": role, "reason": "health_sample_current"}).encode("ascii")

    def test_interruption_on_either_host_does_not_hide_the_other(self):
        for missing in host.ROLES:
            with self.subTest(missing=missing):
                probe = Mock(side_effect=[observer.ProbeUnavailable() if role == missing else self.reply(role)
                                          for role in host.ROLES])
                verdict = self.run_watchdog(probe)
                self.assertEqual(verdict["status"], "alert")
                self.assertEqual(verdict["roles"][missing], {"status": "unknown", "reason": "probe_unavailable"})
                self.assertEqual(probe.call_count, 2)
        self.assertEqual(self.run_watchdog(Mock(side_effect=[self.reply(role) for role in host.ROLES]))["status"],
                         "healthy")

    def test_wrong_role_or_extra_content_cannot_qualify_health(self):
        for invalid in (self.reply("receive"), b'{"version":1,"role":"publish","noticeId":"synthetic"}'):
            verdict = self.run_watchdog(Mock(side_effect=[invalid, self.reply("receive")]))
            self.assertEqual(verdict["roles"]["publish"], {"status": "unknown", "reason": "probe_reply_invalid"})
            self.assertEqual(verdict["roles"]["receive"]["status"], "healthy")

    def test_sql_approval_accepts_only_the_sql_publisher_result(self):
        approval = {key: value for key, value in self.approval.items() if key not in host.ROLES}
        approval["sql-publish"] = self.approval["publish"]
        for reply, status, reason in (
            (self.reply("sql-publish"), "healthy", "health_sample_current"),
            (self.reply("publish"), "unknown", "probe_reply_invalid"),
            (observer.ProbeUnavailable(), "unknown", "probe_unavailable"),
        ):
            with self.subTest(reason=reason):
                probe = Mock(side_effect=[reply])
                verdict = self.run_watchdog(probe, approval)
                self.assertEqual(verdict, {
                    "status": "healthy" if status == "healthy" else "alert",
                    "roles": {"sql-publish": {"status": status, "reason": reason}},
                })
                probe.assert_called_once_with(("10.77.0.2", public_key(12)), self.key)
        probe = Mock()
        with self.assertRaisesRegex(InvalidInput, "invalid_notice_watchdog_approval"):
            self.run_watchdog(probe, self.approval | approval)
        probe.assert_not_called()

    def test_sql_cli_cannot_use_an_approved_blob_profile(self):
        blob = json.dumps(self.approval).encode("ascii")
        sql = json.dumps({key: value for key, value in self.approval.items() if key not in host.ROLES}
                         | {"sql-publish": self.approval["publish"]}).encode("ascii")
        for raw, expected, reply in (
            (blob, 2, {"status": "invalid", "reason": "invalid_notice_watchdog_approval"}),
            (sql, 0, {"status": "healthy", "roles": {
                "sql-publish": {"status": "healthy", "reason": "health_sample_current"},
            }}),
        ):
            probe = Mock(return_value=self.reply("sql-publish"))
            output = io.StringIO()
            with self.subTest(expected=expected), redirect_stdout(output), \
                    patch.object(observer, "read_profile", return_value=raw), \
                    patch.object(observer, "utc_now", return_value=NOW), \
                    patch.object(observer, "evaluate", wraps=partial(observer.evaluate, probe=probe)):
                self.assertEqual(observer.main(["--sql-publish", str(self.key), hashlib.sha256(raw).hexdigest()]),
                                 expected)
            self.assertEqual(json.loads(output.getvalue()), reply)
            self.assertEqual(probe.call_count, int(expected == 0))

    def test_unapproved_or_identical_targets_never_start_ssh(self):
        probe = Mock()
        for changed in (
            {"address": "127.0.0.1"}, {"address": "20.1.1.1"}, {"address": "10.77.0.3"},
            {"hostKey": self.approval["receive"]["hostKey"]},
        ):
            with self.subTest(changed=changed), self.assertRaises(InvalidInput):
                self.run_watchdog(probe, self.approval | {"publish": self.approval["publish"] | changed})
        with self.assertRaises(InvalidInput):
            self.run_watchdog(probe, digest="0" * 64)
        self.key.chmod(0o644)
        with self.assertRaisesRegex(InvalidInput, "invalid_notice_watchdog_identity"):
            self.run_watchdog(probe)
        probe.assert_not_called()

    def test_second_probe_is_not_started_without_a_full_deadline_budget(self):
        times = iter((NOW, NOW, NOW + timedelta(seconds=59)))
        probe = Mock(return_value=self.reply("publish"))
        with self.assertRaisesRegex(InvalidInput, "notice_watchdog_window_too_short"):
            self.run_watchdog(probe, clock=times.__next__)
        self.assertEqual(probe.call_count, 1)

    def test_client_bounds_child_output_and_wait_without_network(self):
        real_popen = subprocess.Popen
        target = self.approval["publish"]
        for fixture, error in (
            (f"print('x' * {observer.MAX_REPLY + 1})", InvalidInput),
            ("import time; time.sleep(10)", observer.ProbeUnavailable),
        ):
            children = []

            def no_ssh(command, **kwargs):
                flag = next(item for item in command if item.startswith("-oUserKnownHostsFile="))
                self.assertEqual(Path(flag.split("=", 1)[1]).read_text(), f"{target['address']} {target['hostKey']}\n")
                self.assertEqual(command[-2:], ["edi-notice-probe@10.77.0.2", host.REQUEST])
                child = real_popen([sys.executable, "-IB", "-c", fixture], **kwargs)
                children.append(child)
                return child

            with self.subTest(error=error), patch.object(observer.subprocess, "Popen", side_effect=no_ssh), \
                    patch.object(observer, "SSH_TIMEOUT", 0.3), self.assertRaises(error):
                observer.ssh_probe((target["address"], target["hostKey"]), self.key)
            self.assertEqual(len(children), 1)
            self.assertIsNotNone(children[0].poll())
