import base64
import hashlib
import re
import unittest

from convert import convert, decode, validate


def matches(rules, url):
    return any(re.search(rule.split(",", 1)[1], url) for rule in rules)


class ConversionTests(unittest.TestCase):
    def test_domain_anchor_and_separator(self):
        rules = convert(["||example.test^"])
        self.assertTrue(matches(rules, "https://Sub.Example.Test:8080/"))
        self.assertFalse(matches(rules, "https://example.test.other/"))
        self.assertFalse(matches(rules, "https://notexample.test/"))
        self.assertFalse(matches(rules, "https://other.test/example.test"))

    def test_url_path_scheme_wildcard_and_literal(self):
        rules = convert(["|http://host.test/a*,b|", ".keyword.test", "||img*.assets.test"])
        self.assertTrue(matches(rules, "http://host.test/a1,b"))
        self.assertFalse(matches(rules, "https://host.test/a1,b"))
        self.assertFalse(matches(rules, "http://host.test/a1,b/"))
        self.assertTrue(matches(rules, "http://site.test/x.keyword.test"))
        self.assertFalse(matches(rules, "https://site.test/x.keyword.test"))
        self.assertTrue(matches(rules, "https://img7.assets.test/"))
        validate(rules)

    def test_exceptions_across_rule_types(self):
        rules = convert([
            "||example.test", "@@||skip.example.test",
            "@@||*.allow.test", "@@|http://example.test/private",
            r"/^https?:\/\/[^\/]+regex\.(.*)/",
            r"@@/^https?:\/\/safe\.regex\.test\//",
        ])
        self.assertTrue(matches(rules, "https://example.test/"))
        self.assertTrue(matches(rules, "https://go.regex.test/"))
        self.assertFalse(matches(rules, "https://safe.regex.test/"))
        self.assertFalse(matches(rules, "https://skip.example.test.more/"))
        self.assertFalse(matches(rules, "http://example.test/private"))
        self.assertFalse(matches(rules, "https://example.test/path/.allow.test"))

    def test_unsupported_rules_and_order(self):
        lines = ["||example.test", r"/unsupported/", "||other.test", "||example.test"]
        self.assertEqual(convert(lines), convert(reversed(lines)))
        self.assertEqual(convert(lines), convert(["||example.test", "||other.test"]))
        self.assertEqual(convert(["||example.test", "@@/unsupported/"]), [])

    def test_checksum_rejects_corrupted_input(self):
        header = b"[AutoProxy 0.2.9]\n"
        rule = b"||example.test\n"
        checksum = base64.b64encode(hashlib.md5(header + rule).digest()).rstrip(b"=")
        source = header + b"! Checksum: " + checksum + b"\n" + rule
        self.assertIn("||example.test", decode(base64.b64encode(source)))
        with self.assertRaises(ValueError):
            decode(base64.b64encode(source[:-2] + b"x\n"))


if __name__ == "__main__":
    unittest.main()
