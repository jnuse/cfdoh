"""F-025 hosts 管理 — 1 用例 (cfhost 进程级, C1 族).

配置两族来源 + hosts 开关, 守护首轮写入后断言:
- 区块按地址顺序写入每地址 × 每域名两族行;
- 区块外内容逐字节保留;
- 写前快照保存原 hosts 字节 (快照机制保留).
"""

import shutil
import sys
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from _shared import harness  # noqa: E402

HOSTS_BEFORE = (b"# my custom hosts\n"
                b"203.0.113.201 manual.example\n"
                b"\n"
                b"# BEGIN cfhost\n"
                b"203.0.113.8 keep.example.org\n"
                b"# END cfhost\n"
                b"# trailing comment without newline")


class F025HostsBlockTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base = harness.REPO_ROOT / ".cache" / "acceptance" / "f025"
        if cls.base.exists():
            shutil.rmtree(cls.base)

    def test_f025_block_written_with_snapshot(self):
        wd = self.base / "block"
        cfg = {
            "schedule": {"mode": "interval", "interval_min": 60},
            "ipv4": {"sources": [
                {"type": "list", "ips": ["1.1.1.1", "2.2.2.2"], "limit": 2},
            ]},
            "ipv6": {"sources": [
                {"type": "list", "ips": ["2606:4700::1"], "limit": 1},
            ]},
            "hosts": {"enabled": True, "domains": ["a.example.com", "b.example.com"]},
        }
        env = harness.cfhost_env(wd, config=cfg)
        hosts = Path(env["CFHOST_HOSTS_PATH"])
        hosts.parent.mkdir(parents=True, exist_ok=True)
        hosts.write_bytes(HOSTS_BEFORE)

        inst = harness.CfhostProc("f025-block", env, wd).start()
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                data = hosts.read_bytes()
                if b"2606:4700::1 b.example.com" in data:
                    break
                time.sleep(0.1)
            else:
                self.fail("hosts 区块未在超时内写入: %r" % hosts.read_bytes())
        finally:
            inst.stop(expect_exit=0)

        data = hosts.read_bytes()
        expected_block = (
            b"# BEGIN cfhost\n"
            b"1.1.1.1 a.example.com\n"
            b"1.1.1.1 b.example.com\n"
            b"2.2.2.2 a.example.com\n"
            b"2.2.2.2 b.example.com\n"
            b"2606:4700::1 a.example.com\n"
            b"2606:4700::1 b.example.com\n"
            b"# END cfhost\n")
        prefix = (b"# my custom hosts\n"
                  b"203.0.113.201 manual.example\n"
                  b"\n")
        suffix = b"# trailing comment without newline"
        self.assertTrue(data.startswith(prefix), "区块外前缀须逐字节保留:\n%r" % data)
        self.assertTrue(data.endswith(suffix), "区块外后缀须逐字节保留:\n%r" % data)
        self.assertIn(expected_block, data, "hosts 区块内容/顺序不符:\n%r" % data)
        self.assertNotIn(b"203.0.113.8", data, "旧区块地址须被替换")

        snap = (Path(env["CFHOST_STATE_PATH"]).parent / "hosts.snapshot").read_bytes()
        self.assertEqual(snap, HOSTS_BEFORE, "写前快照须为原 hosts 字节")


if __name__ == "__main__":
    unittest.main()
