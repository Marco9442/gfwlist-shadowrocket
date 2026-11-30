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
URL_ANCHOR = re.compile(r"(\|https?://|http://)" + AUTHORITY + r"(.*)")
HOST_ENDINGS = ("", "^", "^|")


@dataclass(frozen=True)
class HostRule:
    kind: str
    host: str
    scheme: str = ""

    def covers(self, other):
        if self.scheme and self.scheme != other.scheme:
            return False
        if self.kind == "DOMAIN":
            return other.kind == "DOMAIN" and self.host == other.host
        if self.kind in ("IP-CIDR", "IP-CIDR6"):
            return self.kind == other.kind and self.host == other.host
        if self.kind == "DOMAIN-SUFFIX":
            suffix = other.host.partition(".")[2] if other.kind == "DOMAIN-WILDCARD" else other.host
            return other.kind.startswith("DOMAIN") and in_suffix(suffix, self.host)
        if not other.kind.startswith("DOMAIN"):
            return False

        if other.kind == "DOMAIN-WILDCARD":
            if other.host == self.host:
                return True
            # 使用通配目标的固定后缀判断其全部子域是否已被例外覆盖。
            host = other.host.partition(".")[2]
            return self.host == "*." + host or matches_domain_wildcard(host, self.host)
        return matches_domain_wildcard(other.host, self.host)

    def render(self):
        if self.kind in ("IP-CIDR", "IP-CIDR6"):
            prefix = 32 if self.kind == "IP-CIDR" else 128
            return self.kind, f"{self.host}/{prefix},no-resolve"
        return self.kind, self.host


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


def matches_domain_wildcard(host, pattern):
    # 按域名锚点匹配完整标签，避免同名片段越过域名边界。
    label_pattern, _, suffix = pattern.partition(".")
    while host.endswith("." + suffix):
        label, _, host = host.partition(".")
        if host == suffix:
            return fnmatchcase(label, label_pattern)
    return False


def host_rule(rule):
    domain = DOMAIN_ANCHOR.fullmatch(rule)
    url = URL_ANCHOR.fullmatch(rule) if not domain else None
    if domain:
        host, tail = domain.groups()
        scheme = ""
    elif url:
        prefix, host, tail = url.groups()
        scheme = prefix.lstrip("|").partition(":")[0]
    else:
        return None
    if tail not in HOST_ENDINGS:
        return None

    address = address_literal(host)
    if address:
        kind = "IP-CIDR" if address.version == 4 else "IP-CIDR6"
        return HostRule(kind, str(address), scheme)
    if HOST.fullmatch(host):
        return HostRule("DOMAIN" if scheme else "DOMAIN-SUFFIX", host, scheme)
    if not scheme and WILDCARD.fullmatch(host):
        return HostRule("DOMAIN-WILDCARD", host)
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
        if kind == "DOMAIN-WILDCARD":
            label, _, suffix = host.partition(".")
            if label != "*" and "*." + suffix in wildcard_patterns:
                continue
        if kind == "DOMAIN":
            if host in suffixes:
                continue
            label, _, parent = host.partition(".")
            if any(pattern.partition(".")[2] == parent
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
        if OPTIONS.search(rule):
            continue
        parsed = host_rule(rule.lower())
        if parsed:
            (exceptions if exception else included).add(parsed)

    rules = {
        rule.render() for rule in included
        if not any(exception.covers(rule) for exception in exceptions)
    }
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
