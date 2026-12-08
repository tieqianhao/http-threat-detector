import unittest
from unittest.mock import patch

from src.normalize import url_normalize


class UrlNormalizeTests(unittest.TestCase):
    def test_single_decode(self):
        self.assertEqual(url_normalize("a%20b"), "a b")

    def test_double_encoding(self):
        self.assertEqual(url_normalize("%%32%65"), "..")

    def test_fixed_point_stops(self):
        with patch("src.normalize.unquote", return_value="stable") as decode:
            self.assertEqual(url_normalize("stable"), "stable")
            self.assertEqual(decode.call_count, 1)

    def test_malformed_input_does_not_raise(self):
        self.assertIsInstance(url_normalize("%E0%A4%A"), str)

    def test_unicode(self):
        self.assertEqual(url_normalize("%E4%BD%A0%E5%A5%BD"), "你好")


if __name__ == "__main__":
    unittest.main()
