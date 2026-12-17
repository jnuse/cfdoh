"""F-024 调度与单轮执行 — 2 用例 (cfhost 进程级, C1 族).

守护 interval 模式启动立即执行首轮, 观察 hosts 与 push 的用户可见结果:
- 单族有地址: 只写该族 hosts 行并推送该族 (另一族为空), 开关独立;
- 合计 0 个 IP: 不写 hosts 不推送, 状态记录 no-ips.
"""

import shutil
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from _shared import harness  # noqa: E402


def wait_until(pred, timeout, what):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if pred():
                return
        except (OSError, ValueError):
            pass
        time.sleep(0.1)
    raise AssertionError("等待超时: %s" % what)


class F024ScheduleExecTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = harness.REPO_ROOT / ".cache" / "acceptance" / "f024"
        if cls.base.exists():
            shutil.rmtree(cls.base)

    def test_f024_interval_immediate_single_family_hosts_and_push(self):
        wd = self.base / "single"
        rec = harness.PushRecorder().start()
        try:
            cfg = {
                "schedule": {"mode": "interval", "interval_min": 60},
                "ipv4": {"sources": [
                    {"type": "list", "ips": ["1.1.1.1", "2.2.2.2"], "limit": 2},
                ]},
                "hosts": {"enabled": True,
                          "domains": ["a.example.com", "b.example.com"]},
                "push": {
                    "enabled": True, "url": rec.url, "token": "secret",
                    "cfhub": False, "isps": ["national"],
                },
            }
            env = harness.cfhost_env(wd, config=cfg)
            hosts = Path(env["CFHOST_HOSTS_PATH"])
            before = (b"# outside\n"
                      b"203.0.113.9 manual.example\n"
                      b"# BEGIN cfhost\n"
                      b"2606:4700::9 a.example.com\n"
                      b"# END cfhost\n"
                      b"tail-no-newline")
            hosts.parent.mkdir(parents=True, exist_ok=True)
            hosts.write_bytes(before)

            inst = harness.CfhostProc("f024-single", env, wd).start()
            try:
                wait_until(lambda: b"1.1.1.1 a.example.com" in hosts.read_bytes()
                           and rec.count() >= 1,
                           timeout=20, what="首轮 hosts 写入与 push")
                wait_until(lambda: "hosts=written" in
                           (harness.cfhost_state(env) or {}).get("last_summary", ""),
                           timeout=10, what="状态文件落盘首轮摘要")
            finally:
                inst.stop(expect_exit=0)

            data = hosts.read_bytes()
            self.assertTrue(data.startswith(b"# outside\n"))
            self.assertTrue(data.endswith(b"tail-no-newline"))
            self.assertNotIn(b"2606:4700::9", data,
                             "无 IPv6 候选时旧 IPv6 行须被移除:\n%r" % data)
            for line in (b"1.1.1.1 a.example.com", b"1.1.1.1 b.example.com",
                         b"2.2.2.2 a.example.com", b"2.2.2.2 b.example.com"):
                self.assertIn(line, data)
            snap = (Path(env["CFHOST_STATE_PATH"]).parent
                    / "hosts.snapshot").read_bytes()
            self.assertEqual(snap, before, "写前快照须保存原 hosts 字节")

            self.assertEqual(rec.count(), 1, "单 scope 一次推送")
            body = rec.requests[0]["body"]
            self.assertEqual(body.get("ipv4"), ["1.1.1.1", "2.2.2.2"])
            self.assertEqual(body.get("ipv6"), [], "单族时另一族为空列表")
            self.assertEqual(body.get("source"), "cfhost")
            self.assertEqual(body.get("ttl"), 86400)
            self.assertIs(body.get("cfhub"), False)
            self.assertEqual(body.get("scope"), "isp:national")
            state = harness.cfhost_state(env)
            self.assertEqual(state.get("current_v4"), "1.1.1.1")
            self.assertEqual(state.get("current_v4s"), ["1.1.1.1", "2.2.2.2"])
            self.assertEqual(state.get("current_v6"), "")
            self.assertGreater(state.get("next_run", 0), int(time.time()) + 3000,
                               "interval 60 的下次时间应在约 1 小时后")
        finally:
            rec.stop()

    def test_f024_zero_ip_skips_hosts_and_push(self):
        wd = self.base / "zero"
        rec = harness.PushRecorder().start()
        try:
            cfg = {
                "schedule": {"mode": "interval", "interval_min": 60},
                "ipv4": {"sources": []},
                "ipv6": {"sources": []},
                "hosts": {"enabled": True, "domains": ["a.example.com"]},
                "push": {
                    "enabled": True, "url": rec.url, "token": "t",
                    "isps": ["national"],
                },
            }
            env = harness.cfhost_env(wd, config=cfg)
            hosts = Path(env["CFHOST_HOSTS_PATH"])
            before = b"manual entry\n# BEGIN cfhost\n9.9.9.9 a.example.com\n# END cfhost\n"
            hosts.parent.mkdir(parents=True, exist_ok=True)
            hosts.write_bytes(before)

            inst = harness.CfhostProc("f024-zero", env, wd).start()
            try:
                wait_until(lambda: (harness.cfhost_state(env) or {}).get(
                    "last_summary", "").find("no-ips") >= 0,
                    timeout=20, what="零地址轮次状态落盘")
            finally:
                inst.stop(expect_exit=0)

            self.assertEqual(hosts.read_bytes(), before,
                             "合计 0 IP 时 hosts 必须逐字节不变")
            self.assertEqual(rec.count(), 0,
                             "合计 0 IP 时不得发送推送请求")
        finally:
            rec.stop()


if __name__ == "__main__":
    unittest.main()
