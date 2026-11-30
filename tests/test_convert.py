import base64
import hashlib
import re
import unittest

from convert import convert, decode, validate


def url_matches(rules, url):
    return any(
        re.search(rule.split(",", 1)[1], url)
        for rule in rules
        if rule.startswith("URL-REGEX,")
    )


class ConversionTests(unittest.TestCase):
    def check(self, lines, expected):
        rules = convert(lines)
        validate(rules)
        self.assertEqual(rules, sorted(expected))

    def test_native_domain_ip_and_wildcard(self):
        self.check(
            ["||Example.Test^", "||192.0.2.7^", "||cdn*.assets.test"],
            ["DOMAIN-SUFFIX,example.test", "IP-CIDR,192.0.2.7/32,no-resolve",
             "DOMAIN-WILDCARD,cdn*.assets.test"],
        )

    def test_exceptions_only_affect_related_domains(self):
        self.check(
            ["||example.test", "||unrelated.test", "||whitelist.example.test",
             "@@||whitelist.example.test", "||token.test", "@@||*.token.test"],
            ["AND,((DOMAIN-SUFFIX,example.test),(NOT,(DOMAIN-SUFFIX,whitelist.example.test)))",
             "DOMAIN-SUFFIX,unrelated.test", "DOMAIN,token.test"],
        )

    def test_url_path_scheme_wildcard_and_keyword(self):
        rules = convert(["|http://host.test/a*,b|", ".keyword.test", "|http://192.0.2.7/"])
        validate(rules)
        self.assertEqual(len(rules), 3)
        self.assertTrue(url_matches(rules, "http://host.test/a1,b"))
        self.assertFalse(url_matches(rules, "https://host.test/a1,b"))
        self.assertFalse(url_matches(rules, "http://host.test/a1,b/"))
        self.assertTrue(url_matches(rules, "http://site.test/x.keyword.test"))
        self.assertFalse(url_matches(rules, "https://site.test/x.keyword.test"))
        self.assertTrue(url_matches(rules, "http://192.0.2.7/"))
        self.assertFalse(url_matches(rules, "https://192.0.2.7/"))

    def test_url_boundary_and_partial_exception(self):
        rules = convert(["||example.test", "@@|http://example.test/private", "@@||unrelated.test"])
        self.assertEqual(len(rules), 1)
        self.assertNotIn("unrelated", rules[0])
        self.assertFalse(url_matches(rules, "http://example.test/private"))
        self.assertTrue(url_matches(rules, "https://example.test/private"))
        self.assertTrue(url_matches(rules, "http://sub.example.test/"))
        self.assertFalse(url_matches(rules, "http://notexample.test/"))
        self.assertFalse(url_matches(rules, "https://example.test.other/"))
        self.assertFalse(url_matches(rules, "https://other.test/path/example.test"))

    def test_regex_exception_preserves_unrelated_native_rules(self):
        rules = convert([
            "||example.test", "||unrelated.test",
            r"@@/^https?:\/\/(?=.*?(abc|xyz))[a-z0-9.-]+\.example\.test$",
        ])
        self.assertIn("DOMAIN-SUFFIX,unrelated.test", rules)
        self.assertTrue(url_matches(rules, "https://safe.example.test"))
        self.assertFalse(url_matches(rules, "https://abc.example.test"))

    def test_domain_wildcard_exception_stays_in_authority(self):
        rules = convert(["|https://host.test/a", "@@||*.token.test"])
        self.assertTrue(url_matches(rules, "https://host.test/a/.token.test"))
        self.assertNotIn("token", rules[0])

    def test_raw_positive_regex(self):
        rules = convert([r"/^https?:\/\/[^\/]+blogspot\.(.*)/"])
        self.assertTrue(url_matches(rules, "https://example.blogspot.de/"))
        self.assertFalse(url_matches(rules, "https://example.test/blogspot.de/"))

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
