"""从官方 AutoProxy 订阅生成 Shadowrocket URL-REGEX 规则集。"""

import argparse
import base64
import hashlib
from pathlib import Path
import re

HEADER = re.compile(rb"\[AutoProxy [0-9.]+\]\n")
CHECKSUM = re.compile(rb"^! Checksum: ([A-Za-z0-9+/]+)\n", re.MULTILINE)
DOMAIN_ANCHOR = r"[A-Za-z0-9_-]+:/+(?!/)(?:[^/]+\.)?"
SEPARATOR = r"(?:[^A-Za-z0-9_.%\-\u0080-\uffff]|$)"
OPTIONS = re.compile(r"\$~?[\w-]+(?:=[^,\s]+)?(?:,~?[\w-]+(?:=[^,\s]+)?)*$")
BATCH_SIZE = 64
RULE_TYPE = "URL-REGEX"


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
    return pattern[1:]


def convert(lines):
    included = set()
    excluded = set()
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
            # 放宽例外的条件仍可保证输出范围只会收窄。
            rule = rule[:options.start()]

        if rule.startswith("/") and rule.endswith("/"):
            pattern = raw_pattern(rule[1:-1])
        else:
            pattern = auto_proxy_pattern(rule)
            if exception and rule.startswith("/^"):
                # 同时排除采用省略末尾斜杠语法的客户端所识别的正则。
                intended = raw_pattern(rule[1:])
                if intended:
                    excluded.add(intended)

        if pattern is not None:
            (excluded if exception else included).add(pattern)
        elif exception:
            # 无法界定此例外的范围，任何候选输出都可能与它重叠。
            return []

    patterns = sorted(included - excluded)
    # 每条规则从 URL 起点检查全部例外，避免通配符跨入路径时失去例外语义。
    guard = "(?!(?:" + "|".join(sorted(excluded)) + "))" if excluded else ""
    prefix = r"(?i)^(?=[\x21-\x7e]+$)(?=https?://)" + guard
    rules = []
    for offset in range(0, len(patterns), BATCH_SIZE):
        alternatives = "|".join(patterns[offset:offset + BATCH_SIZE])
        # 逗号是 RULE-SET 字段分隔符。
        regex = (prefix + "(?:" + alternatives + ")").replace(r"\,", r"\x2c").replace(",", r"\x2c")
        rules.append(f"{RULE_TYPE},{regex}")
    return sorted(rules)


def validate(rules):
    if not rules or rules != sorted(set(rules)):
        raise ValueError("规则集为空或排序、去重校验失败")
    for rule in rules:
        fields = rule.split(",")
        if len(fields) != 2 or fields[0] != RULE_TYPE or not fields[1].isascii():
            raise ValueError("RULE-SET 格式无效")
        re.compile(fields[1])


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
