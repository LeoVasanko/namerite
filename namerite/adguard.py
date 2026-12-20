"""AdGuard DNS filter parsing and hostname matching."""

from __future__ import annotations

import ipaddress
import re
from collections import Counter
from typing import TYPE_CHECKING, Literal

import msgspec

if TYPE_CHECKING:
    import threading

MatchMethod = Literal["sequential", "prefilter", "indexed", "combined"]

_DOMAIN_LABEL = re.compile(
    r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?",
    re.IGNORECASE,
)
_SUPPORTED_MODIFIERS = frozenset({"important", "badfilter"})
_REGEX_META = frozenset(".^$*+?{}[]()|")
_MAX_DOMAIN_LENGTH = 253
_INDEX_KEY_LENGTH = 4
_MIN_HOSTS_FIELDS = 2
_CANCEL_CHECK_INTERVAL = 1024


class FilterBuildCancelledError(Exception):
    """Cooperative cancellation of a background filter build."""


def _check_cancel(cancel_event: threading.Event | None) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise FilterBuildCancelledError


class PatternRule(msgspec.Struct, frozen=True):
    """A compiled rule and a literal required in every match."""

    source: str
    regex: re.Pattern[str]
    literal: str


class RuleSet(msgspec.Struct, frozen=True):
    """Rules with equal blocking and priority semantics."""

    exact: frozenset[str] = frozenset()
    suffixes: frozenset[str] = frozenset()
    prefixes: tuple[str, ...] = ()
    endings: tuple[str, ...] = ()
    substrings: tuple[str, ...] = ()
    domain_prefixes: tuple[str, ...] = ()
    patterns: tuple[PatternRule, ...] = ()
    pattern_index: dict[str, tuple[int, ...]] = {}
    unindexed_patterns: tuple[int, ...] = ()
    combined: re.Pattern[str] | None = None

    def _domain_match(self, name: str) -> bool:
        if name in self.exact or name in self.suffixes:
            return True
        if not self.suffixes:
            return False
        dot = name.find(".")
        while dot >= 0:
            if name[dot + 1 :] in self.suffixes:
                return True
            dot = name.find(".", dot + 1)
        return False

    def _string_match(self, name: str) -> bool:
        return (
            (bool(self.prefixes) and name.startswith(self.prefixes))
            or (bool(self.endings) and name.endswith(self.endings))
            or any(value in name for value in self.substrings)
            or any(
                name.startswith(value) or f".{value}" in name
                for value in self.domain_prefixes
            )
        )

    def _pattern_match(self, name: str, *, prefilter: bool) -> bool:
        for rule in self.patterns:
            if prefilter and rule.literal and rule.literal not in name:
                continue
            if rule.regex.search(name) is not None:
                return True
        return False

    def _indexed_pattern_match(self, name: str) -> bool:
        candidates = set()
        for offset in range(len(name) - _INDEX_KEY_LENGTH + 1):
            key = name[offset : offset + _INDEX_KEY_LENGTH]
            candidates.update(self.pattern_index.get(key, ()))
        for index in self.unindexed_patterns:
            rule = self.patterns[index]
            if rule.literal and rule.literal not in name:
                continue
            if rule.regex.search(name) is not None:
                return True
        for index in candidates:
            rule = self.patterns[index]
            if rule.literal not in name:
                continue
            if rule.regex.search(name) is not None:
                return True
        return False

    def matches(self, name: str, method: MatchMethod = "indexed") -> bool:
        """Match a lowercase hostname without a final dot."""
        if self._domain_match(name):
            return True
        if method == "combined":
            return self.combined is not None and self.combined.search(name) is not None
        if self._string_match(name):
            return True
        if not self.patterns:
            return False
        if method == "indexed":
            return self._indexed_pattern_match(name)
        return self._pattern_match(name, prefilter=method == "prefilter")


class FilterSet(msgspec.Struct, frozen=True):
    """Blocking rules and exceptions, split by important priority."""

    block: RuleSet
    block_important: RuleSet
    allow: RuleSet
    allow_important: RuleSet

    def blocked(self, name: str, method: MatchMethod = "indexed") -> bool:
        """Return whether a hostname is blocked after applying exceptions."""
        name = name.lower().removesuffix(".")
        if self.allow_important.matches(name, method):
            return False
        if self.block_important.matches(name, method):
            return True
        return self.block.matches(name, method) and not self.allow.matches(name, method)


class ParseResult(msgspec.Struct, frozen=True):
    """Compiled filters and counts describing the source list."""

    filters: FilterSet
    counts: Counter[str]


class _Rule(msgspec.Struct, frozen=True):
    pattern: str
    exception: bool
    important: bool
    key: tuple[bool, str, tuple[str, ...]]


def _is_domain(value: str) -> bool:
    value = value.removesuffix(".")
    return 0 < len(value) <= _MAX_DOMAIN_LENGTH and all(
        _DOMAIN_LABEL.fullmatch(label) for label in value.split(".")
    )


def _regex_end(value: str) -> int:
    escaped = False
    for index in range(1, len(value)):
        char = value[index]
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == "/":
            return index
    return -1


def _split_rule(value: str) -> tuple[str, tuple[str, ...]]:
    if value.startswith("/"):
        end = _regex_end(value)
        if end < 0:
            msg = "unterminated regular expression"
            raise ValueError(msg)
        pattern = value[: end + 1]
        remainder = value[end + 1 :]
        if remainder and not remainder.startswith("$"):
            msg = "unexpected text after regular expression"
            raise ValueError(msg)
        options = remainder.removeprefix("$")
    else:
        pattern, _, options = value.partition("$")
    if not pattern:
        msg = "empty rule"
        raise ValueError(msg)
    return pattern, tuple(
        option.strip().lower() for option in options.split(",") if option.strip()
    )


def _raw_regex_literal(pattern: str) -> str:
    literal = []
    index = int(pattern.startswith("^"))
    while index < len(pattern):
        char = pattern[index]
        if char in _REGEX_META:
            break
        if char == "\\":
            index += 1
            if index == len(pattern):
                break
            char = pattern[index]
            if char.isalnum():
                break
        literal.append(char)
        index += 1
    return "".join(literal).lower()


def _mask_anchors(pattern: str) -> tuple[bool, bool, bool, str]:
    domain_anchor = pattern.startswith("||")
    if domain_anchor:
        pattern = pattern[2:]
    start_anchor = pattern.startswith("|")
    if start_anchor:
        pattern = pattern[1:]
    end_anchor = pattern.endswith("|")
    if end_anchor:
        pattern = pattern[:-1]
    if pattern.endswith("^"):
        pattern = pattern[:-1]
        end_anchor = True
    return domain_anchor, start_anchor, end_anchor, pattern


def _mask_regex(
    pattern: str,
    *,
    domain_anchor: bool,
    start_anchor: bool,
    end_anchor: bool,
) -> re.Pattern[str]:
    pieces = []
    if domain_anchor:
        pieces.append(r"(?:^|(?<=\.))")
    elif start_anchor:
        pieces.append("^")
    for char in pattern:
        if char == "*":
            pieces.append(".*")
        elif char == "^":
            pieces.append("$")
        else:
            pieces.append(re.escape(char))
    if end_anchor:
        pieces.append("$")
    return re.compile("".join(pieces), re.IGNORECASE)


def _compile_rule(rule: _Rule) -> tuple[str, str | PatternRule]:
    pattern = rule.pattern
    if pattern.startswith("/"):
        source = pattern[1:-1]
        return "patterns", PatternRule(
            pattern,
            re.compile(source, re.IGNORECASE),
            _raw_regex_literal(source),
        )
    pattern = pattern.lower()
    if _is_domain(pattern):
        return "exact", pattern.removesuffix(".")
    domain_anchor, start_anchor, end_anchor, body = _mask_anchors(pattern)
    simple = not any(char in body for char in "*^|")
    if not simple:
        kind = "patterns"
    elif end_anchor:
        kind = "suffixes" if domain_anchor else "exact" if start_anchor else "endings"
    else:
        kind = (
            "domain_prefixes"
            if domain_anchor
            else "prefixes"
            if start_anchor
            else "substrings"
        )
    if kind != "patterns":
        return kind, body
    regex = _mask_regex(
        body,
        domain_anchor=domain_anchor,
        start_anchor=start_anchor,
        end_anchor=end_anchor,
    )
    literal = max(re.split(r"[*^|]", body), key=len, default="")
    return kind, PatternRule(rule.pattern, regex, literal)


def _unique(values: list[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(values))


def _make_rule_set(collections: dict, *, include_combined: bool) -> RuleSet:
    combined = None
    if include_combined:
        combined_parts = [f"^{re.escape(value)}" for value in collections["prefixes"]]
        combined_parts.extend(
            f"{re.escape(value)}$" for value in collections["endings"]
        )
        combined_parts.extend(re.escape(value) for value in collections["substrings"])
        combined_parts.extend(
            rf"(?:^|(?<=\.)){re.escape(value)}"
            for value in collections["domain_prefixes"]
        )
        combined_parts.extend(rule.regex.pattern for rule in collections["patterns"])
        if combined_parts:
            combined = re.compile(
                "|".join(f"(?:{part})" for part in combined_parts),
                re.IGNORECASE,
            )
    pattern_index = {}
    unindexed_patterns = []
    for index, rule in enumerate(collections["patterns"]):
        key = rule.literal[:_INDEX_KEY_LENGTH]
        if len(key) < _INDEX_KEY_LENGTH:
            unindexed_patterns.append(index)
        else:
            pattern_index.setdefault(key, []).append(index)
    return RuleSet(
        exact=frozenset(collections["exact"]),
        suffixes=frozenset(collections["suffixes"]),
        prefixes=_unique(collections["prefixes"]),
        endings=_unique(collections["endings"]),
        substrings=_unique(collections["substrings"]),
        domain_prefixes=_unique(collections["domain_prefixes"]),
        patterns=tuple(collections["patterns"]),
        pattern_index={key: tuple(value) for key, value in pattern_index.items()},
        unindexed_patterns=tuple(unindexed_patterns),
        combined=combined,
    )


def _build_rules(
    rules: list[_Rule],
    *,
    include_combined: bool,
    cancel_event: threading.Event | None,
) -> tuple[RuleSet, Counter[str]]:
    collections = {
        "exact": set(),
        "suffixes": set(),
        "prefixes": [],
        "endings": [],
        "substrings": [],
        "domain_prefixes": [],
        "patterns": [],
    }
    counts = Counter()
    for index, rule in enumerate(rules):
        if index % _CANCEL_CHECK_INTERVAL == 0:
            _check_cancel(cancel_event)
        try:
            kind, value = _compile_rule(rule)
        except re.error:
            counts["invalid_regex"] += 1
            continue
        counts[kind] += 1
        if kind in {"exact", "suffixes"}:
            collections[kind].add(value)
        else:
            collections[kind].append(value)
    return _make_rule_set(collections, include_combined=include_combined), counts


def _read_rule(line: str) -> tuple[_Rule | None, str]:
    exception = line.startswith("@@")
    line = line.removeprefix("@@")
    try:
        pattern, modifiers = _split_rule(line)
    except ValueError:
        return None, "invalid"
    if any(modifier not in _SUPPORTED_MODIFIERS for modifier in modifiers):
        return None, "unsupported_modifier"
    key = (
        exception,
        pattern,
        tuple(modifier for modifier in modifiers if modifier != "badfilter"),
    )
    rule = _Rule(pattern, exception, "important" in modifiers, key)
    if "badfilter" in modifiers:
        return rule, "badfilter"
    return rule, "rule"


def _hosts_rules(line: str) -> list[_Rule] | None:
    if " " not in line and "\t" not in line:
        if not line[0].isdigit() and not line.startswith(":"):
            return None
        try:
            ipaddress.ip_address(line)
        except ValueError:
            return None
        return []
    fields = line.split("#", 1)[0].split()
    try:
        ipaddress.ip_address(fields[0])
    except ValueError:
        return None
    if len(fields) < _MIN_HOSTS_FIELDS:
        return []
    return [
        _Rule(
            host.lower(),
            exception=False,
            important=False,
            key=(False, host.lower(), ()),
        )
        for host in fields[1:]
        if _is_domain(host)
    ]


def _read_rules(
    data: bytes,
    cancel_event: threading.Event | None,
) -> tuple[list[_Rule], set[tuple], Counter[str]]:
    rules = []
    badfilters = set()
    counts = Counter()
    for index, raw_line in enumerate(data.decode("utf-8-sig").splitlines()):
        if index % _CANCEL_CHECK_INTERVAL == 0:
            _check_cancel(cancel_event)
        line = raw_line.strip()
        if not line:
            counts["empty"] += 1
            continue
        if line.startswith(("!", "#", ";", "[")):
            counts["comment"] += 1
            continue
        hosts = _hosts_rules(line)
        if hosts is not None:
            counts["hosts"] += 1
            counts["rule"] += len(hosts)
            rules.extend(hosts)
            continue
        if not line.removeprefix("@@").startswith("/"):
            line = line.split("#", 1)[0].rstrip()
        rule, status = _read_rule(line)
        counts[status] += 1
        if status == "badfilter":
            badfilters.add(rule.key)
        elif rule is not None:
            rules.append(rule)
    return rules, badfilters, counts


def _group_rules(
    rules: list[_Rule],
    badfilters: set[tuple],
    counts: Counter[str],
    cancel_event: threading.Event | None,
) -> dict[str, list[_Rule]]:
    groups = {
        "block": [],
        "block_important": [],
        "allow": [],
        "allow_important": [],
    }
    for index, rule in enumerate(rules):
        if index % _CANCEL_CHECK_INTERVAL == 0:
            _check_cancel(cancel_event)
        if rule.key in badfilters:
            counts["disabled"] += 1
            continue
        group = "allow" if rule.exception else "block"
        if rule.important:
            group = f"{group}_important"
        groups[group].append(rule)
    return groups


def parse(
    data: bytes,
    *,
    include_combined: bool = True,
    cancel_event: threading.Event | None = None,
) -> ParseResult:
    """Parse AdGuard, hosts, wildcard, and plain-domain blocklist rules."""
    rules, badfilters, counts = _read_rules(data, cancel_event)
    groups = _group_rules(rules, badfilters, counts, cancel_event)
    compiled = {}
    for group, group_rules in groups.items():
        compiled[group], group_counts = _build_rules(
            group_rules,
            include_combined=include_combined,
            cancel_event=cancel_event,
        )
        counts.update({f"{group}.{key}": value for key, value in group_counts.items()})
    return ParseResult(FilterSet(**compiled), counts)


def merge_filters(
    filter_sets: tuple[FilterSet, ...],
    *,
    include_combined: bool = False,
    cancel_event: threading.Event | None = None,
) -> FilterSet:
    """Combine parsed sources into one set of runtime lookup structures."""
    merged = {}
    for group_name in ("block", "block_important", "allow", "allow_important"):
        _check_cancel(cancel_event)
        groups = [getattr(filter_set, group_name) for filter_set in filter_sets]
        collections = {
            "exact": set().union(*(group.exact for group in groups)),
            "suffixes": set().union(*(group.suffixes for group in groups)),
        }
        for name in ("prefixes", "endings", "substrings", "domain_prefixes"):
            collections[name] = [
                value for group in groups for value in getattr(group, name)
            ]
        patterns = {rule.source: rule for group in groups for rule in group.patterns}
        collections["patterns"] = list(patterns.values())
        merged[group_name] = _make_rule_set(
            collections,
            include_combined=include_combined,
        )
    return FilterSet(**merged)
