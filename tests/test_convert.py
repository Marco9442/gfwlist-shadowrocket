import base64
import hashlib
import unittest

from convert import convert, decode, validate


class ConversionTests(unittest.TestCase):
    def check(self, lines, expected):
        rules = convert(lines)
        self.assertEqual(rules, sorted(expected))
        if rules:
            validate(rules)

    def test_domain_wildcard_and_ip(self):
        self.check(
            ["||Example.Test^", "||cdn*.assets.test", "||192.0.2.7",
             "||[2001:0db8::1]^"],
            ["DOMAIN-SUFFIX,example.test", "DOMAIN-WILDCARD,cdn*.assets.test",
             "IP-CIDR,192.0.2.7/32,no-resolve", "IP-CIDR6,2001:db8::1/128,no-resolve"],
        )

    def test_descendant_exceptions_keep_apex_and_safe_children(self):
        self.check(
            ["||example.test", "||www.example.test", "||safe.example.test",
             "@@||www.example.test", "||unrelated.test", "||token.test", "@@||*.token.test"],
            ["DOMAIN,example.test", "DOMAIN,token.test", "DOMAIN-SUFFIX,safe.example.test",
             "DOMAIN-SUFFIX,unrelated.test"],
        )

    def test_exact_url_exception_and_wildcard_conflict(self):
        self.check(
            ["||example.test", "||cdn*.assets.test", "||other.test",
             "@@|https://example.test/private", "@@||cdn1.assets.test"],
            ["DOMAIN-SUFFIX,other.test"],
        )
        self.check(
            ["||example.test", "@@|http://sub.example.test/private"],
            ["DOMAIN,example.test"],
        )

    def test_regex_exception_only_intersects_subdomains(self):
        self.check(
            ["||example.test", "||abc.example.test", "||unrelated.test",
             r"@@/^https?:\/\/(?=.*?(abc|xyz))[a-z0-9.-]+\.example\.test$"],
            ["DOMAIN,example.test", "DOMAIN-SUFFIX,unrelated.test"],
        )

    def test_ip_exceptions_and_domain_label_boundaries(self):
        self.check(
            ["||192.0.2.7", "||192.0.2.70", "||[2001:db8::1]",
             "@@||192.0.2.7", "@@|https://[2001:0db8::1]/", "||notexample.test",
             "@@||example.test"],
            ["DOMAIN-SUFFIX,notexample.test", "IP-CIDR,192.0.2.70/32,no-resolve"],
        )

    def test_unknown_exception_prevents_unsafe_output(self):
        for exception in ("@@/unbounded/", "@@.url-fragment.test", "@@|http://example.test"):
            with self.subTest(exception=exception):
                self.check(["||example.test", "||192.0.2.7", exception], [])

    def test_skip_url_only_conditions(self):
        self.check(
            ["||example.test", "|http://example2.test", "||example3.test:443",
             "||example4.test/path", ".keyword.test", "|http://192.0.2.7/",
             r"/^https?:\/\/[^\/]+blogspot\.(.*)/", "||example5.test$third-party"],
            ["DOMAIN-SUFFIX,example.test"],
        )

    def test_dedupe_by_domain_labels(self):
        lines = ["||example.test", "||sub.example.test", "||cdn*.example.test",
                 "||EXAMPLE.TEST^", "||notexample.test"]
        expected = ["DOMAIN-SUFFIX,example.test", "DOMAIN-SUFFIX,notexample.test"]
        self.check(lines, expected)
        self.check(reversed(lines), expected)

    def test_validation_rejects_other_types_and_malformed_native_rules(self):
        for rule in ("URL-REGEX,^x", "AND,((DOMAIN,example.test))", "DOMAIN,example..test",
                     "IP-CIDR6,192.0.2.7/32,no-resolve", "DOMAIN-SUFFIX,example.test,PROXY",
                     "IP-CIDR,192.0.2.7/99,no-resolve"):
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                validate([rule])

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
