"""F-026 客户端常驻服务与命令 — 3 用例 (cfhost 进程级, C1 族).

覆盖 status 输出, 单实例锁, 以及 reload 成功重算下次时间/非法配置拒绝.
"""

import json
import shutil
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from _shared import harness  # noqa: E402


def wait_until(pred, timeout, what):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            last = pred()
            if last:
                return last
        except (OSError, ValueError) as exc:
            last = repr(exc)
        time.sleep(0.1)
    raise AssertionError("等待超时: %s (最后: %r)" % (what, last))


class F026ServiceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = harness.REPO_ROOT / ".cache" / "acceptance" / "f026"
        if cls.base.exists():
            shutil.rmtree(cls.base)

    def _base_config(self, interval=60):
        return {
            "schedule": {"mode": "interval", "interval_min": interval},
            "ipv4": {"sources": [
                {"type": "list", "ips": ["1.1.1.1", "2.2.2.2"], "limit": 2},
            ]},
            "hosts": {"enabled": True, "domains": ["a.example.com"]},
        }

    def test_f026_status_and_single_instance_lock(self):
        wd = self.base / "status_lock"
        env = harness.cfhost_env(wd, config=self._base_config())
        lock = harness.cfhost_lock_path(env)
        inst = harness.CfhostProc("f026-daemon", env, wd).start()
        try:
            wait_until(
                lambda: (harness.cfhost_state(env) or {}).get("current_v4") == "1.1.1.1",
                timeout=20, what="守护首轮状态落盘")
            wait_until(lambda: lock.is_file(), timeout=5, what="锁文件出现")

            st = harness.CfhostProc("f026-status", env, wd,
                                    args=("status",)).run()
            self.assertEqual(st.returncode, 0, "status 须退出 0: %s" % st.stderr)
            out = st.stdout
            self.assertIn("current v4: 1.1.1.1", out)
            self.assertIn("last summary: v4=2 v6=0 hosts=written", out)
            self.assertIn("next run: ", out)
            self.assertIn("lock: held by pid %d" % inst.proc.pid, out)

            second = harness.CfhostProc("f026-second", env, wd).run(timeout=15)
            self.assertNotEqual(second.returncode, 0,
                                "撞锁的第二实例须非 0 退出")
            self.assertIn("another cfhost instance is running", second.stderr)
            self.assertIsNone(inst.proc.poll(), "首实例须继续存活")
        finally:
            inst.stop(expect_exit=0)
        self.assertFalse(lock.exists(), "首实例退出后锁文件须释放")

    def test_f026_reload_reschedules_and_rejects_invalid(self):
        wd = self.base / "reload"
        env = harness.cfhost_env(wd, config=self._base_config(60))
        config_path = Path(env["CFHOST_CONFIG"])
        inst = harness.CfhostProc("f026-reload", env, wd).start()
        try:
            wait_until(lambda: (harness.cfhost_state(env) or {}).get("next_run", 0) > 0,
                       timeout=20, what="首轮 next_run 落盘")
            first = harness.cfhost_state(env)
            time.sleep(1.1)  # let the loop enter the wait ticker

            cfg = self._base_config(120)
            config_path.write_text(json.dumps(cfg))
            rel = harness.CfhostProc("f026-reloadcmd", env, wd,
                                     args=("reload",)).run(timeout=15)
            self.assertEqual(rel.returncode, 0,
                             "合法 reload 须成功: %s" % rel.stderr)
            self.assertIn("reload requested", rel.stdout)

            after = wait_until(
                lambda: (lambda st: st if st and st.get("next_run", 0) > first["next_run"] + 3000 else None)(
                    harness.cfhost_state(env)),
                timeout=8, what="reload 后 next_run 按新 120 分钟间隔推进")
            self.assertGreater(after["next_run"], first["next_run"] + 3000,
                               "reload 后下次时间须按新调度重算")

            config_path.write_text('{"managed_domains":["legacy.example.com"]}')
            bad = harness.CfhostProc("f026-reloadbad", env, wd,
                                     args=("reload",)).run(timeout=15)
            self.assertNotEqual(bad.returncode, 0,
                                "非法配置 reload 须非零退出")
            self.assertIn("unknown field", bad.stderr)
            self.assertIsNone(inst.proc.poll(), "非法 reload 后守护须继续存活")
        finally:
            inst.stop(expect_exit=0)


if __name__ == "__main__":
    unittest.main()
