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

    def test_local_exceptions_keep_full_parent_coverage(self):
        self.check(
            ["||google.com", "||www.google.com", "||safe.google.com",
             "@@||adservice.google.com", "||token.test", "@@||*.token.test",
             "||notgoogle.com"],
            ["DOMAIN-SUFFIX,google.com", "DOMAIN-SUFFIX,token.test",
             "DOMAIN-SUFFIX,notgoogle.com"],
        )

    def test_complete_exceptions_remove_covered_rules(self):
        self.check(
            ["||example.test", "||sub.example.test", "||cdn*.example.test",
             "|https://exact.example.test", "@@||example.test", "||notexample.test",
             "||sub.tokens.test", "||cdn*.tokens.test", "@@||*.tokens.test",
             "||sub.cdn1.assets.test", "||cdn*.assets.test", "@@||cdn*.assets.test"],
            ["DOMAIN-SUFFIX,notexample.test"],
        )

    def test_partial_exceptions_do_not_remove_rules(self):
        self.check(
            ["||example.test", "||cdn*.assets.test", "@@|https://example.test/private",
             "@@||cdn1.assets.test", "@@/unbounded/", "@@||example.test$third-party",
             "@@||example.test:8080"],
            ["DOMAIN-SUFFIX,example.test", "DOMAIN-WILDCARD,cdn*.assets.test"],
        )

    def test_scheme_only_rules_use_exact_hosts(self):
        self.check(
            ["|http://example.test", "|https://www.example.test^", "http://plain.test",
             "|https://192.0.2.7", "|http://[2001:db8::1]", "https://unanchored.test",
             "|https://*.wild.test", "|https://example.test.evil/private"],
            ["DOMAIN,example.test", "DOMAIN,www.example.test", "DOMAIN,plain.test",
             "IP-CIDR,192.0.2.7/32,no-resolve", "IP-CIDR6,2001:db8::1/128,no-resolve"],
        )

    def test_scheme_exception_requires_same_original_scheme(self):
        self.check(
            ["|http://example.test", "@@|http://example.test",
             "||parent.test", "@@|http://parent.test",
             "|https://other.test", "@@|http://other.test"],
            ["DOMAIN-SUFFIX,parent.test", "DOMAIN,other.test"],
        )

    def test_ip_exceptions_and_domain_label_boundaries(self):
        self.check(
            ["||192.0.2.7", "||192.0.2.70", "||[2001:db8::1]",
             "@@||192.0.2.7", "@@||[2001:0db8::1]", "||notexample.test",
             "@@||example.test"],
            ["DOMAIN-SUFFIX,notexample.test", "IP-CIDR,192.0.2.70/32,no-resolve"],
        )

    def test_skip_url_only_conditions(self):
        self.check(
            ["||example.test", "|http://example2.test/", "||example3.test:443",
             "||example4.test/path", ".keyword.test", "|http://192.0.2.7/",
             r"/^https?:\/\/[^\/]+blogspot\.(.*)/", "||example5.test$third-party"],
            ["DOMAIN-SUFFIX,example.test"],
        )

    def test_dedupe_by_domain_labels(self):
        lines = ["||example.test", "||sub.example.test", "||cdn*.example.test",
                 "||EXAMPLE.TEST^", "|https://exact.example.test", "||notexample.test"]
        expected = ["DOMAIN-SUFFIX,example.test", "DOMAIN-SUFFIX,notexample.test"]
        self.check(lines, expected)
        self.check(reversed(lines), expected)

    def test_broad_wildcard_removes_redundant_same_suffix_rules(self):
        self.check(
            ["||*.example.test", "||cdn*.example.test", "|https://cdn5.example.test",
             "|https://example.test"],
            ["DOMAIN-WILDCARD,*.example.test", "DOMAIN,example.test"],
        )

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
