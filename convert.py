"""从官方 AutoProxy 订阅生成 Shadowrocket 主机规则集。"""

import argparse
import base64
from dataclasses import dataclass
from fnmatch import fnmatchcase
import hashlib
from ipaddress import ip_address, ip_network
from pathlib import Path
import re

HEADER = re.compile(rb"\[AutoProxy [0-9.]+\]\n")
CHECKSUM = re.compile(rb"^! Checksum: ([A-Za-z0-9+/]+)\n", re.MULTILINE)
OPTIONS = re.compile(r"\$~?[\w-]+(?:=[^,\s]+)?(?:,~?[\w-]+(?:=[^,\s]+)?)*$")
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOST = re.compile(rf"{LABEL}(?:\.{LABEL})+")
WILDCARD = re.compile(rf"([a-z0-9-]*\*[a-z0-9*-]*)\.({HOST.pattern})")
AUTHORITY = r"(\[[0-9a-f:.]+\]|[a-z0-9.*-]+)"
DOMAIN_ANCHOR = re.compile(r"\|\|" + AUTHORITY + r"(.*)")
URL_ANCHOR = re.compile(r"\|?https?://" + AUTHORITY + r"(.*)")
REGEX_HOST_SUFFIX = re.compile(
    r"/\^https\?:\\/\\/\(\?=\.\*\?\([a-z0-9|]+\)\)"
    r"\[a-z0-9\.-\]\+\\\.([a-z0-9-]+(?:\\\.[a-z0-9-]+)+)\$/?"
)


@dataclass(frozen=True)
class ExceptionScope:
    host: str = ""
    mode: str = "any"

    def matches_host(self, host):
        if self.mode == "exact":
            return host == self.host
        if self.mode == "subdomains":
            return host.endswith("." + self.host)
        if self.mode == "suffix":
            return in_suffix(host, self.host)
        return True

    def overlaps_suffix(self, suffix):
        if self.mode == "exact":
            return in_suffix(self.host, suffix)
        if self.mode in ("suffix", "subdomains"):
            return in_suffix(self.host, suffix) or in_suffix(suffix, self.host)
        return True


def decode(source):
    """校验上游订阅的头部和校验和，再读取规则。"""
    data = base64.b64decode(b"".join(source.split()), validate=True)
    data = re.sub(rb"\n+", b"\n", data.replace(b"\r", b""))
    if not HEADER.match(data):
        raise ValueError("上游订阅头部无效")
    checksums = list(CHECKSUM.finditer(data))
    if len(checksums) != 1:
        raise ValueError("上游订阅缺少唯一校验和")
    checksum = checksums[0]
    payload = data[:checksum.start()] + data[checksum.end():]
    digest = hashlib.md5(payload, usedforsecurity=False).digest()
    if checksum[1] != base64.b64encode(digest).rstrip(b"="):
        raise ValueError("上游订阅校验和不匹配")
    return data.decode("utf-8").split("\n")[1:]


def address_literal(host):
    try:
        return ip_address(host.removeprefix("[").removesuffix("]"))
    except ValueError:
        return None


def in_suffix(host, suffix):
    return host == suffix or host.endswith("." + suffix)


def exception_scope(rule):
    regex = REGEX_HOST_SUFFIX.fullmatch(rule)
    if regex:
        return ExceptionScope(regex[1].replace(r"\.", "."), "subdomains")

    match = DOMAIN_ANCHOR.fullmatch(rule)
    if match:
        host, tail = match.groups()
        address = address_literal(host)
        if not tail or tail.startswith(("^", "/", ":")):
            if address:
                mode = "suffix" if address.version == 4 else "exact"
                return ExceptionScope(str(address), mode)
            wildcard = WILDCARD.fullmatch(host)
            if wildcard:
                return ExceptionScope(wildcard[2], "subdomains")
            if HOST.fullmatch(host):
                return ExceptionScope(host, "suffix")

    match = URL_ANCHOR.fullmatch(rule)
    if match:
        host, tail = match.groups()
        address = address_literal(host)
        if tail.startswith("/") and address:
            return ExceptionScope(str(address), "exact")
        if tail.startswith("/") and HOST.fullmatch(host):
            return ExceptionScope(host, "exact")
    return ExceptionScope()


def host_rule(rule, exceptions):
    match = DOMAIN_ANCHOR.fullmatch(rule)
    if not match or match[2] not in ("", "^", "^|"):
        return None
    host = match[1]
    address = address_literal(host)
    if address:
        if any(scope.matches_host(str(address)) for scope in exceptions):
            return None
        kind = "IP-CIDR" if address.version == 4 else "IP-CIDR6"
        return kind, f"{address}/{address.max_prefixlen},no-resolve"

    wildcard = WILDCARD.fullmatch(host)
    if wildcard:
        if any(scope.overlaps_suffix(wildcard[2]) for scope in exceptions):
            return None
        return "DOMAIN-WILDCARD", host

    if HOST.fullmatch(host):
        if any(scope.matches_host(host) for scope in exceptions):
            return None
        if any(scope.overlaps_suffix(host) for scope in exceptions):
            return "DOMAIN", host
        return "DOMAIN-SUFFIX", host
    return None


def parent_suffixes(host):
    while "." in host:
        host = host.partition(".")[2]
        yield host


def remove_redundant(rules):
    suffixes = {host for kind, host in rules if kind == "DOMAIN-SUFFIX"}
    wildcard_patterns = {host for kind, host in rules if kind == "DOMAIN-WILDCARD"}
    result = set()
    for kind, host in rules:
        if kind in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-WILDCARD"):
            if any(parent in suffixes for parent in parent_suffixes(host)):
                continue
        if kind == "DOMAIN":
            if host in suffixes:
                continue
            label, _, parent = host.partition(".")
            if any(pattern.endswith("." + parent)
                   and fnmatchcase(label, pattern.partition(".")[0])
                   for pattern in wildcard_patterns):
                continue
        result.add((kind, host))
    return result


def convert(lines):
    included, exceptions = set(), set()
    for line in lines:
        line = re.sub(r"[^\S\r\n]+", "", line)
        if not line or line.startswith("!") or "##" in line or "#@#" in line:
            continue
        exception = line.startswith("@@")
        rule = line[2:] if exception else line
        options = OPTIONS.search(rule)
        if options:
            if not exception:
                continue
            # 忽略例外的附加条件只会收窄输出。
            rule = rule[:options.start()]

        rule = rule.lower()
        if exception:
            exceptions.add(exception_scope(rule))
        else:
            included.add(rule)

    rules = {result for rule in included if (result := host_rule(rule, exceptions))}
    return sorted(f"{kind},{value}" for kind, value in remove_redundant(rules))


def valid_rule(rule):
    kind, _, value = rule.partition(",")
    if kind in ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"):
        return bool(HOST.fullmatch(value))
    if kind == "DOMAIN-WILDCARD":
        return bool(WILDCARD.fullmatch(value))
    if kind in ("IP-CIDR", "IP-CIDR6"):
        network, separator, option = value.partition(",")
        if separator != "," or option != "no-resolve" or "/" not in network:
            return False
        try:
            parsed = ip_network(network)
        except ValueError:
            return False
        return parsed.version == (4 if kind == "IP-CIDR" else 6) and str(parsed) == network
    return False


def validate(rules):
    if not rules or rules != sorted(set(rules)):
        raise ValueError("规则集为空或排序、去重校验失败")
    if not all(valid_rule(rule) for rule in rules):
        raise ValueError("RULE-SET 格式无效")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()

    try:
        rules = convert(decode(args.source.read_bytes()))
        validate(rules)
        args.output.write_bytes(("\n".join(rules) + "\n").encode("ascii"))
    except (OSError, ValueError, re.error) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
