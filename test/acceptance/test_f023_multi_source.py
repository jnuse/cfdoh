"""F-023 来源配置与筛选 — 2 用例 (cfhost 进程级, C1 族).

通过 `cfhost push` 观察来源筛选后的最终 IPv4/IPv6 列表:
- file/list 四来源按族过滤、单源 limit、跨源首见去重保序;
- pool 来源只取 published 且 isp 匹配的池, 单源失败跳过不影响其他来源.
"""

import shutil
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from _shared import fakestack, harness  # noqa: E402


class F023MultiSourceTest(unittest.TestCase):
    """F-023: 来源筛选/limit/去重与 pool 解析."""

    @classmethod
    def setUpClass(cls):
        cls.base = harness.REPO_ROOT / ".cache" / "acceptance" / "f023"
        if cls.base.exists():
            shutil.rmtree(cls.base)
        cls.src = fakestack.FakeStack(harness.STACK_PORTS["cfhub"], "files",
                                      name="f023-candsrc").start()

    @classmethod
    def tearDownClass(cls):
        cls.src.stop()

    def test_f023_file_list_filter_limit_dedupe(self):
        """file+list 来源: 族过滤/私网过滤/单源 limit/跨源首见去重."""
        wd = self.base / "filelist"
        wd.mkdir(parents=True, exist_ok=True)
        (wd / "v4.txt").write_text(
            "# comment\n1.1.1.1, 192.168.1.1\n2.2.2.2\n3.3.3.3\n")
        rec = harness.PushRecorder().start()
        try:
            cfg = {
                "ipv4": {"sources": [
                    {"type": "file", "path": "v4.txt", "limit": 2},
                    {"type": "list", "ips": ["2.2.2.2", "4.4.4.4", "5.5.5.5"], "limit": 2},
                    {"type": "list", "ips": ["192.168.1.1"], "limit": 1},
                ]},
                "ipv6": {"sources": [
                    {"type": "list", "ips": ["2606:4700::1", "1.1.1.1"], "limit": 1},
                ]},
                "push": {
                    "enabled": True, "url": rec.url, "token": "secret",
                    "source": "manual", "ttl": 120, "isps": ["national", "chinanet"],
                },
            }
            env = harness.cfhost_env(wd, config=cfg)
            proc = harness.CfhostProc("f023-filelist", env, wd,
                                      args=("push",)).run()
            self.assertEqual(proc.returncode, 0,
                             "push 须成功: %s" % proc.stderr.strip())
            self.assertEqual(rec.count(), 2,
                             "每个 isp scope 一次 POST, got %d" % rec.count())
            scopes = {r["body"].get("scope") for r in rec.requests}
            self.assertEqual(scopes, {"isp:national", "isp:chinanet"})
            for r in rec.requests:
                body = r["body"]
                self.assertEqual(r["auth"], "Bearer secret")
                self.assertEqual(body.get("source"), "manual")
                self.assertEqual(body.get("ttl"), 120)
                self.assertEqual(body.get("ipv4"),
                                 ["1.1.1.1", "2.2.2.2", "4.4.4.4"],
                                 "v4 须按来源顺序截 limit 后首见去重: %r" % body)
                self.assertEqual(body.get("ipv6"), ["2606:4700::1"],
                                 "v6 来源须只保留当前地址族与 limit: %r" % body)
                self.assertNotIn("cfhub", body,
                                 "省略 cfhub 时不得发送该字段")
        finally:
            rec.stop()

    def test_f023_pool_filters_published_isp_and_tolerates_failure(self):
        """pool 来源只取 published+isp 匹配; 单源 500 不影响其他来源."""
        self.src.add_path("/pools", (
            '{"pools":['
            '{"isp":"national","published":true,"ips":[{"ip":"8.8.8.8"},{"ip":"9.9.9.9"}]},'
            '{"isp":"national","published":false,"ips":[{"ip":"7.7.7.7"}]},'
            '{"isp":"chinanet","published":true,"ips":[{"ip":"6.6.6.6"}]}'
            ']}'))
        self.src.add_path("/fail500", "5.5.5.5\n", fail={"status": 500, "times": None})
        wd = self.base / "pool"
        rec = harness.PushRecorder().start()
        try:
            cfg = {
                "ipv4": {"sources": [
                    {"type": "pool", "url": self.src.base_url + "/fail500", "limit": 1},
                    {"type": "pool", "url": self.src.base_url + "/pools",
                     "isp": "national", "limit": 1},
                    {"type": "list", "ips": ["1.1.1.1"], "limit": 1},
                ]},
                "push": {
                    "enabled": True, "url": rec.url, "token": "t",
                    "cfhub": False, "isps": ["national"],
                },
            }
            env = harness.cfhost_env(wd, config=cfg)
            proc = harness.CfhostProc("f023-pool", env, wd,
                                      args=("push",)).run()
            self.assertEqual(proc.returncode, 0,
                             "单源失败须容忍: %s" % proc.stderr.strip())
            self.assertEqual(rec.count(), 1)
            body = rec.requests[0]["body"]
            self.assertEqual(body.get("ipv4"), ["8.8.8.8", "1.1.1.1"],
                             "pool 须过滤 published=false/非匹配 isp 并应用 limit, "
                             "失败源跳过: %r" % body)
            self.assertIn("cfhub", body)
            self.assertIs(body.get("cfhub"), False)
        finally:
            rec.stop()


if __name__ == "__main__":
    unittest.main()
