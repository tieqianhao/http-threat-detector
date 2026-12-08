# -*- coding: utf-8 -*-
"""detector.py 的单元测试：规则命中/不命中、打分分级、心跳判据、报告字段。"""
import unittest
from datetime import datetime, timedelta, timezone

from src.detector import (
    RULES, analyze, build_context, confidence, score_row, src_statistics,
)

TZ = timezone(timedelta(hours=8))
BASE = dict(time="2026-11-17T05:59:42+08:00", src_ip="10.0.0.1",
            method="GET", path="/index.html", user_agent="Mozilla/5.0 (Windows NT 10.0)",
            host="example.com", dst_port="80", body_len="0", status="200")


def row(**kw):
    r = dict(BASE)
    r.update(kw)
    return r


def ctx_of(r, stats=None):
    stats = stats or {"count": 1, "ratio404": 0.0, "beacon": False,
                      "beacon_desc": "", "first": None, "last": None}
    return build_context(r, stats)


class RuleTests(unittest.TestCase):

    def test_rule_set_complete(self):
        self.assertEqual(len(RULES), 8)
        self.assertEqual(len({r.rid for r in RULES}), 8)

    def test_clean_request_scores_zero(self):
        score, hits = score_row(ctx_of(row()))
        self.assertEqual(score, 0)
        self.assertEqual(hits, [])

    def test_r1_path_traversal_after_normalization(self):
        # 双重编码绕过：归一化后必须现形
        ctx = ctx_of(row(path="/cgi-bin/.%2e/.%2e/etc/passwd"))
        score, hits = score_row(ctx)
        self.assertIn("R1", [h.rid for h in hits])
        self.assertIn("../", ctx["norm"])

    def test_r2_sensitive_file(self):
        _, hits = score_row(ctx_of(row(path="/.env")))
        self.assertIn("R2", [h.rid for h in hits])

    def test_r3_injection(self):
        _, hits = score_row(ctx_of(row(path="/item?id=1'%20union%20select%201,2--")))
        self.assertIn("R3", [h.rid for h in hits])

    def test_r5_tool_ua(self):
        _, hits = score_row(ctx_of(row(user_agent="sqlmap/1.8#stable")))
        self.assertIn("R5", [h.rid for h in hits])

    def test_r8_plaintext_http_on_443(self):
        _, hits = score_row(ctx_of(row(dst_port="443", method="POST")))
        self.assertIn("R8", [h.rid for h in hits])

    def test_known_false_positive_cdn_relative_path(self):
        # FP-1 实证：CDN 回源的合法相对路径含 ../,R1 确实会误伤。
        # 打分制缓解：单条 R1 只有 35 分,不会直接升到「高」置信度(≥70)。
        score, hits = score_row(ctx_of(row(path="/assets/../assets/logo.png")))
        self.assertIn("R1", [h.rid for h in hits])
        self.assertLess(score, 70)
        self.assertEqual(confidence(score), "低")


class StatTests(unittest.TestCase):

    def test_beacon_detected(self):
        t0 = datetime(2026, 11, 17, 6, 0, tzinfo=TZ)
        rows = [row(time=(t0 + timedelta(seconds=60 * i)).isoformat(),
                    method="POST", path="/fakeurl.htm", body_len="36")
                for i in range(30)]
        stats = src_statistics(rows)
        s = stats["10.0.0.1"]
        self.assertTrue(s["beacon"])
        self.assertIn("60.0s", s["beacon_desc"])

    def test_random_intervals_not_beacon(self):
        t0 = datetime(2026, 11, 17, 6, 0, tzinfo=TZ)
        gaps = [1, 200, 3, 170, 7, 220, 2, 190, 5, 210] * 3
        acc, rows = 0, []
        for g in gaps:
            acc += g
            rows.append(row(time=(t0 + timedelta(seconds=acc)).isoformat(),
                            method="POST", path="/fakeurl.htm"))
        self.assertFalse(src_statistics(rows)["10.0.0.1"]["beacon"])

    def test_confidence_levels(self):
        self.assertEqual(confidence(75), "高")
        self.assertEqual(confidence(45), "中")
        self.assertEqual(confidence(25), "低")
        self.assertEqual(confidence(10), "忽略")


class ReportTests(unittest.TestCase):

    def test_report_contains_required_fields(self):
        rows = [row(path="/.env", src_ip="80.94.95.211"),
                row(path="/item?id=1%20union%20select%201", src_ip="80.94.95.211")]
        md = analyze(rows, "单元测试样本")
        for kw in ("谁", "何时", "什么行为", "置信度", "可能的误报", "规则与权重"):
            self.assertIn(kw, md)
        self.assertIn("80.94.95.211", md)


if __name__ == "__main__":
    unittest.main()
