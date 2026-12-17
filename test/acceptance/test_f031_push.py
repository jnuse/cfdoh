"""F-031 客户端推送 — 2 用例 (cfhost 进程级, C1 族).

手动 `cfhost push`:
- 按 isps 每个 scope 各 POST 一次, 携带筛选后的 ipv4/ipv6/source/ttl/cfhub;
- push.enabled=false 非零退出; 单 scope 失败不中断其余且退出非零;
- 不写 hosts.
"""

import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from _shared import harness  # noqa: E402

HOSTS_SENTINEL = b"203.0.113.200 untouched-manual-entry.example\n"


class F031PushTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = harness.REPO_ROOT / ".cache" / "acceptance" / "f031"
        if cls.base.exists():
            shutil.rmtree(cls.base)

    def test_f031_manual_push_success_and_hosts_untouched(self):
        wd = self.base / "ok"
        rec = harness.PushRecorder().start()
        try:
            cfg = {
                "ipv4": {"sources": [
                    {"type": "list", "ips": ["1.1.1.1", "2.2.2.2"], "limit": 2},
                ]},
                "ipv6": {"sources": [
                    {"type": "list", "ips": ["2606:4700::1"], "limit": 1},
                ]},
                "push": {
                    "enabled": True, "url": rec.url, "token": "secret",
                    "source": "manual", "ttl": 120, "cfhub": True,
                    "isps": ["national", "isp:chinanet"],
                },
            }
            env = harness.cfhost_env(wd, config=cfg)
            hosts = Path(env["CFHOST_HOSTS_PATH"])
            hosts.parent.mkdir(parents=True, exist_ok=True)
            hosts.write_bytes(HOSTS_SENTINEL)

            proc = harness.CfhostProc("f031-push", env, wd,
                                      args=("push",)).run(timeout=30)
            self.assertEqual(proc.returncode, 0,
                             "手动 push 须成功: %s" % proc.stderr.strip())
            self.assertEqual(hosts.read_bytes(), HOSTS_SENTINEL,
                             "push 不得修改 hosts")
            self.assertEqual(rec.count(), 2,
                             "两个 scope 各一次 POST, got %d" % rec.count())
            scopes = {r["body"].get("scope") for r in rec.requests}
            self.assertEqual(scopes, {"isp:national", "isp:chinanet"})
            for r in rec.requests:
                self.assertEqual(r["auth"], "Bearer secret")
                body = r["body"]
                self.assertEqual(body.get("source"), "manual")
                self.assertEqual(body.get("ttl"), 120)
                self.assertIs(body.get("cfhub"), True)
                self.assertEqual(body.get("ipv4"), ["1.1.1.1", "2.2.2.2"])
                self.assertEqual(body.get("ipv6"), ["2606:4700::1"])
            self.assertIn("ok", proc.stdout)
        finally:
            rec.stop()

    def test_f031_push_disabled_and_partial_failure(self):
        wd = self.base / "disabled"
        rec = harness.PushRecorder().start()
        try:
            cfg = {
                "ipv4": {"sources": [
                    {"type": "list", "ips": ["1.1.1.1"], "limit": 1},
                ]},
                "push": {"enabled": False},
            }
            env = harness.cfhost_env(wd, config=cfg)
            proc = harness.CfhostProc("f031-disabled", env, wd,
                                      args=("push",)).run(timeout=15)
            self.assertNotEqual(proc.returncode, 0,
                                "push.enabled=false 时手动 push 须非零退出")
            self.assertIn("disabled", proc.stderr)
            self.assertEqual(rec.count(), 0)
        finally:
            rec.stop()

        wd = self.base / "partial"
        rec = harness.PushRecorder(fail_scopes=["isp:bad"]).start()
        try:
            cfg = {
                "ipv4": {"sources": [
                    {"type": "list", "ips": ["1.1.1.1"], "limit": 1},
                ]},
                "push": {
                    "enabled": True, "url": rec.url, "token": "t",
                    "isps": ["bad", "national"],
                },
            }
            env = harness.cfhost_env(wd, config=cfg)
            hosts = Path(env["CFHOST_HOSTS_PATH"])
            hosts.parent.mkdir(parents=True, exist_ok=True)
            hosts.write_bytes(HOSTS_SENTINEL)
            proc = harness.CfhostProc("f031-partial", env, wd,
                                      args=("push",)).run(timeout=20)
            self.assertNotEqual(proc.returncode, 0,
                                "任一 scope 失败手动 push 须非零退出")
            self.assertIn("rejected scope", proc.stderr,
                          "服务端错误文本须原样透出: %s" % proc.stderr)
            self.assertEqual(rec.count(), 2,
                             "一个 scope 失败不得中断其余 scope")
            self.assertEqual(hosts.read_bytes(), HOSTS_SENTINEL)
        finally:
            rec.stop()


if __name__ == "__main__":
    unittest.main()
