# -*- coding: utf-8 -*-
"""normalize.py 的单元测试（review 修正版）。

v1 由 agent 生成；v2 修正了错误断言、去掉脆弱 mock、补充边界用例。
"""
import unittest
from urllib.parse import quote

from src.normalize import MAX_ITERS, url_normalize


class UrlNormalizeTests(unittest.TestCase):

    def test_single_decode(self):
        self.assertEqual(url_normalize("a%20b"), "a b")

    def test_double_encoding_single_dot(self):
        # v1 断言写成了 ".."（幻觉）；实跑结果就是 "."
        self.assertEqual(url_normalize("%%32%65"), ".")

    def test_real_evasion_sample_from_w3(self):
        # W3 笔记里真实的双重编码绕过样本
        self.assertEqual(url_normalize("/.%2e/.%2e/"), "/../../")

    def test_fixed_point_stops(self):
        self.assertEqual(url_normalize("stable"), "stable")

    def test_malformed_input_no_exception_and_no_replacement_char(self):
        out = url_normalize("%E0%A4%A")
        self.assertIsInstance(out, str)
        self.assertNotIn("\ufffd", out)  # 不能用 replace 吞掉非法字节

    def test_unicode(self):
        self.assertEqual(url_normalize("%E4%BD%A0%E5%A5%BD"), "你好")

    def test_max_iterations(self):
        # 用必然被编码的字符做起点（"A" 不需要编码，会构造出无效的 7 层）
        s = "<"
        for _ in range(MAX_ITERS + 2):
            s = quote(s, safe="")
        self.assertIn("%", url_normalize(s))  # 超过上限的编码层不会被解开

    def test_non_string_input_does_not_raise(self):
        self.assertIsInstance(url_normalize(None), str)


if __name__ == "__main__":
    unittest.main()
