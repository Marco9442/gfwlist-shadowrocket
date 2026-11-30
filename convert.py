"""从官方 AutoProxy 订阅生成 Shadowrocket RULE-SET。"""

import argparse
import base64
from dataclasses import dataclass
import hashlib
from ipaddress import IPv4Address
from pathlib import Path
import re

HEADER = re.compile(rb"\[AutoProxy [0-9.]+\]\n")
CHECKSUM = re.compile(rb"^! Checksum: ([A-Za-z0-9+/]+)\n", re.MULTILINE)
DOMAIN_ANCHOR = r"https?://(?:[A-Za-z0-9-]+\.)*"
SEPARATOR = r"(?:[^A-Za-z0-9_.%\-\u0080-\uffff]|$)"
OPTIONS = re.compile(r"\$~?[\w-]+(?:=[^,\s]+)?(?:,~?[\w-]+(?:=[^,\s]+)?)*$")
LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOST = re.compile(rf"{LABEL}(?:\.{LABEL})+", re.ASCII)
GLOB_LABEL = r"[a-z0-9*-]+"
HOST_GLOB = re.compile(rf"{GLOB_LABEL}(?:\.{GLOB_LABEL})*\.{LABEL}", re.ASCII)
DOMAIN_RULE = re.compile(r"\|\|([a-zA-Z0-9.*-]+)(.*)")
URL_HOST = re.compile(r"\|?(https?)://([a-zA-Z0-9.*-]+)(.*)")
# 这类上游正则先检查字符串，再限制完整的主机后缀。
REGEX_HOST_SUFFIX = re.compile(
    r"\^https\?:\\/\\/\(\?=\.\*\?\([a-z0-9|]+\)\)"
    r"\[a-z0-9\.-\]\+\\\.([a-z0-9-]+(?:\\\.[a-z0-9-]+)+)\$"
)


@dataclass(frozen=True)
class Filter:
    pattern: str
    suffix: str = ""
    scheme: str = ""
    native: str = ""
    domain_glob: str = ""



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


def auto_proxy_pattern(rule):
    """将 AutoProxy 通配符、锚点与分隔符转成正则。"""
    rule = re.sub(r"\*+", "*", rule)
    if rule.endswith("^|"):
        rule = rule[:-1]
    if rule.startswith("||"):
        prefix, rule = DOMAIN_ANCHOR, rule[2:]
    elif rule.startswith("|"):
        prefix, rule = "", rule[1:]
    elif rule.startswith("http:"):
        prefix = ""
    else:
        prefix = "http:.*"
    end = "$" if rule.endswith("|") else ""
    if end:
        rule = rule[:-1]
    if not rule or not rule.isascii():
        return None

    special = {"*": ".*", "^": SEPARATOR}
    escaped = "".join(special.get(char, re.escape(char)) for char in rule)
    return prefix + escaped + end


def raw_pattern(pattern):
    """只接受可在 JavaScript 与 ICU 中安全组合的常见正则子集。"""
    if not pattern.startswith(r"^https?:\/\/"):
        return None
    if not re.fullmatch(r"(?:\\[./-]|[A-Za-z0-9.^$?*+:/()|!={}\[\]-])+", pattern):
        return None
    if re.search(r"\(\?(?![:=!])|\[\[|\[\^?\]|\]\[|\}(?:\+|\?)|(?:[+*?])[+]", pattern):
        return None
    try:
        re.compile(pattern)
    except re.error:
        return None
    return pattern


def parse_filter(rule, exception):
    lower = rule.lower()
    domain = DOMAIN_RULE.fullmatch(lower)
    if domain:
        host, tail = domain.groups()
        if not HOST.fullmatch(host) and not HOST_GLOB.fullmatch(host):
            return None
        if tail and not tail.startswith(("^", "/", ":")):
            return None
        # 通配符留在主机内，边界要求主机在此结束。
        host_pattern = re.escape(host).replace(r"\*", r"[a-z0-9.-]*")
        pattern = DOMAIN_ANCHOR + host_pattern + r"(?=[:/?#]|$)"
        native = ""
        if tail in ("", "^", "^|"):
            if "*" in host:
                # 子域语法可由原生通配表达。固定前缀的规则保留该标签锚点。
                if not exception or host.startswith("*."):
                    native = f"DOMAIN-WILDCARD,{host}"
            else:
                try:
                    address = IPv4Address(host)
                except ValueError:
                    native = f"DOMAIN-SUFFIX,{host}"
                else:
                    native = f"IP-CIDR,{address}/32,no-resolve"
        else:
            path = auto_proxy_pattern("|" + tail)
            if path is None:
                return None
            pattern += path
        suffix = host.split("*")[-1].lstrip(".") if "*" in host else host
        # 星号可能出现在标签中间，此时只使用其后的完整标签。
        if "*" in host and not host.split("*")[-1].startswith("."):
            suffix = suffix.partition(".")[2]
        return Filter(pattern, suffix, native=native, domain_glob=host if native else "")

    if rule.startswith("/") and (rule.endswith("/") or (exception and rule.startswith("/^"))):
        raw = rule[1:-1] if rule.endswith("/") else rule[1:]
        pattern = raw_pattern(raw)
        if pattern is None:
            return None
        bound = REGEX_HOST_SUFFIX.fullmatch(raw)
        suffix = bound[1].replace(r"\.", ".") if bound else ""
        return Filter(f".*(?:{pattern})" if exception else pattern, suffix)

    pattern = auto_proxy_pattern(rule)
    if pattern is None:
        return None
    url = URL_HOST.fullmatch(lower)
    scheme, suffix = "", ""
    if url and (rule.startswith("|") or rule.startswith("http:")):
        scheme, host, tail = url.groups()
        if HOST.fullmatch(host):
            if tail.startswith("/") or (not exception and tail.startswith((":", "^"))):
                suffix = host
            elif not tail and not exception:
                # 收窄到完整主机，避免 URL 主机前缀把其他域名带入匹配。
                suffix = host
                pattern += r"(?=[:/?#]|$)"
    return Filter(pattern, suffix, scheme)


def in_suffix(host, suffix):
    return host == suffix or host.endswith("." + suffix)


def overlaps(left, right):
    if left.scheme and right.scheme and left.scheme != right.scheme:
        return False
    return (
        not left.suffix or not right.suffix
        or in_suffix(left.suffix, right.suffix)
        or in_suffix(right.suffix, left.suffix)
    )


def native_rule(positive, conflicts):
    if not positive.native or any(not item.native for item in conflicts):
        return None
    if not conflicts:
        return positive.native
    if positive.native.startswith("DOMAIN-SUFFIX,"):
        host = positive.domain_glob
        if any(item.native.startswith("DOMAIN-SUFFIX,") and in_suffix(host, item.suffix)
               for item in conflicts):
            return ""
        # *.example.org 覆盖全部子域时，父域精确匹配可单独保留。
        if any(item.domain_glob == "*." + host for item in conflicts):
            if all(not re.match(item.pattern, "https://" + host + "/") for item in conflicts):
                return f"DOMAIN,{host}"
            return ""
    if any(item.native.startswith("DOMAIN-WILDCARD,") for item in conflicts):
        return None
    if positive.native.startswith("IP-CIDR,") or any(
        item.native.startswith("IP-CIDR,") for item in conflicts
    ):
        return None
    operands = [f"({positive.native})"]
    operands.extend(f"(NOT,({item.native}))" for item in sorted(conflicts, key=lambda item: item.native))
    return "AND,(" + ",".join(operands) + ")"


def url_rule(positive, conflicts):
    # 每个可重叠的例外独立排除，保持每行只含一条正向匹配。
    exception_patterns = sorted({item.pattern for item in conflicts})
    guard = "".join(f"(?!(?:{pattern}))" for pattern in exception_patterns)
    regex = r"(?i)^(?=https?://)" + guard + f"(?:{positive.pattern})"
    return "URL-REGEX," + regex.replace(r"\,", r"\x2c").replace(",", r"\x2c")


def convert(lines):
    included, excluded = set(), set()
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
            rule = rule[:options.start()]

        parsed = parse_filter(rule, exception)
        if parsed:
            (excluded if exception else included).add(parsed)
        elif exception:
            # 无法确定例外范围时保留上一次通过校验的文件。
            return []

    rules = set()
    for positive in included - excluded:
        conflicts = [item for item in excluded if overlaps(positive, item)]
        native = native_rule(positive, conflicts)
        rule = url_rule(positive, conflicts) if native is None else native
        if rule:
            rules.add(rule)
    return sorted(rules)


def validate(rules):
    if not rules or rules != sorted(set(rules)):
        raise ValueError("规则集为空或排序、去重校验失败")
    domain = rf"{LABEL}(?:\.{LABEL})+"
    host_rule = rf"(?:DOMAIN(?:-SUFFIX)?,{domain}|DOMAIN-WILDCARD,[a-z0-9.*-]*\*[a-z0-9.*-]+)"
    ip_rule = r"IP-CIDR,(?:[0-9]{1,3}\.){3}[0-9]{1,3}/32,no-resolve"
    native = rf"(?:{host_rule}|{ip_rule})"
    logical = rf"AND,\(\({native}\)(?:,\(NOT,\({native}\)\))+\)"
    for rule in rules:
        if re.fullmatch(rf"{native}|{logical}", rule, re.ASCII):
            continue
        if rule.startswith("URL-REGEX,") and rule.count(",") == 1 and rule.isascii():
            re.compile(rule.split(",", 1)[1])
            continue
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
