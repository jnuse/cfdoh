"""F-027 客户端配置 — 3 用例 (cfhost 进程级, C1 族).

覆盖 config.json 最小配置默认值、旧字段/不可配置 hosts 路径被严格拒绝、
必填校验报错退出且不改 hosts.
"""

import shutil
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from _shared import harness  # noqa: E402

HOSTS_SENTINEL = b"203.0.113.200 untouched-manual-entry.example\n"


class F027ConfigTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = harness.REPO_ROOT / ".cache" / "acceptance" / "f027"
        if cls.base.exists():
            shutil.rmtree(cls.base)

    def test_f027_minimal_config_defaults(self):
        wd = self.base / "minimal"
        env = harness.cfhost_env(wd, config={})
        hosts = Path(env["CFHOST_HOSTS_PATH"])
        hosts.parent.mkdir(parents=True, exist_ok=True)
        hosts.write_bytes(HOSTS_SENTINEL)

        inst = harness.CfhostProc("f027-minimal", env, wd).start()
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                st = harness.cfhost_state(env)
                if st and st.get("next_run", 0) > 0:
                    break
                time.sleep(0.1)
            else:
                self.fail("最小配置 {} 启动后未完成首轮状态落盘")
        finally:
            inst.stop(expect_exit=0)

        st = harness.cfhost_state(env)
        self.assertIn("no-ips", st.get("last_summary", ""))
        now = int(time.time())
        self.assertGreater(st["next_run"], now + 3500,
                           "默认 interval 60 分钟下次时间应约 1 小时后")
        self.assertLess(st["next_run"], now + 3700)
        self.assertEqual(hosts.read_bytes(), HOSTS_SENTINEL,
                         "空来源时不得修改 hosts")

    def test_f027_legacy_and_hosts_path_rejected(self):
        cases = [
            ("legacy", {"managed_domains": ["a.example.com"]}),
            ("hostspath", {"hosts": {"enabled": False, "path": "x"}}),
            ("hysteresis", {"hysteresis": 0.2}),
        ]
        for name, cfg in cases:
            wd = self.base / name
            env = harness.cfhost_env(wd, config=cfg)
            hosts = Path(env["CFHOST_HOSTS_PATH"])
            hosts.parent.mkdir(parents=True, exist_ok=True)
            hosts.write_bytes(HOSTS_SENTINEL)
            proc = harness.CfhostProc("f027-" + name, env, wd,
                                      args=("push",)).run(timeout=15)
            self.assertNotEqual(proc.returncode, 0,
                                "%s 配置须报错退出" % name)
            self.assertIn("unknown field", proc.stderr,
                          "旧/未知字段须被严格拒绝: %s" % proc.stderr)
            self.assertEqual(hosts.read_bytes(), HOSTS_SENTINEL,
                             "配置报错路径不得修改 hosts")

    def test_f027_required_fields_errors(self):
        cases = [
            ("hosts", {"hosts": {"enabled": True}}, "hosts.domains"),
            ("pushurl", {"push": {"enabled": True, "token": "t",
                                  "isps": ["national"]}}, "push.url"),
            ("pushtoken", {"push": {"enabled": True,
                                    "url": "https://x.example.com",
                                    "isps": ["national"]}}, "push.token"),
            ("pushisps", {"push": {"enabled": True,
                                   "url": "https://x.example.com",
                                   "token": "t"}}, "push.isps"),
            ("times", {"schedule": {"mode": "times", "times": ["25:00"]}},
             "schedule.times"),
        ]
        for name, cfg, want in cases:
            wd = self.base / ("req-" + name)
            env = harness.cfhost_env(wd, config=cfg)
            proc = harness.CfhostProc("f027-req-" + name, env, wd,
                                      args=("push",)).run(timeout=15)
            self.assertNotEqual(proc.returncode, 0, "%s 须报错退出" % name)
            self.assertIn(want, proc.stderr,
                          "%s 错误须指向 %r: %s" % (name, want, proc.stderr))


if __name__ == "__main__":
    unittest.main()
