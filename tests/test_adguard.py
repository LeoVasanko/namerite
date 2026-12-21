from __future__ import annotations

import pytest

from namerite import adguard

METHODS = ("sequential", "prefilter", "indexed", "combined")

SAMPLE = b"""
! comment
# another comment
[Adblock Plus 2.0]
example.org
||suffix.example^
|exact.example^|
|prefix.example
ending.example^
-fragment-
||domain.example
||wild*.example^
|start*.example
foo^bar*
/^cdn[0-9]+\\.example\\.com$/
@@||allowed.example^
@@||important-allow.example^$important
||important.example^$important
||disabled.example^
||disabled.example^$badfilter
||absent.example^$badfilter
||ignored.example^$client=127.0.0.1
/[bad/
/unterminated
/^x$/unexpected
@@
"""


def test_adguard_parse_collections():
    result = adguard.parse(SAMPLE)
    block = result.filters.block
    assert block.exact == frozenset({"example.org", "exact.example"})
    assert block.suffixes == frozenset({"suffix.example"})
    assert block.prefixes == ("prefix.example",)
    assert block.endings == ("ending.example",)
    assert block.substrings == ("-fragment-",)
    assert block.domain_prefixes == ("domain.example",)
    assert len(block.patterns) == 4
    assert block.pattern_index == {".exa": (0, 1)}
    assert block.unindexed_patterns == (2, 3)
    assert block.combined is not None
    assert result.filters.allow.suffixes == frozenset({"allowed.example"})
    assert result.filters.allow_important.suffixes == frozenset(
        {"important-allow.example"}
    )
    assert result.filters.block_important.suffixes == frozenset({"important.example"})
    assert result.counts["comment"] == 3
    assert result.counts["empty"] == 1
    assert result.counts["badfilter"] == 2
    assert result.counts["disabled"] == 1
    assert result.counts["unsupported_modifier"] == 1
    assert result.counts["invalid"] == 3
    assert result.counts["block.invalid_regex"] == 1


@pytest.mark.parametrize("method", METHODS)
def test_adguard_matching(method):
    filters = adguard.parse(SAMPLE).filters
    cases = {
        "example.org": True,
        "sub.example.org": False,
        "suffix.example": True,
        "sub.suffix.example": True,
        "notsuffix.example": False,
        "exact.example": True,
        "sub.exact.example": False,
        "prefix.example": True,
        "prefix.example.org": True,
        "sub.prefix.example": False,
        "ending.example": True,
        "notending.example": True,
        "ending.example.evil": False,
        "x-fragment-y": True,
        "domain.example": True,
        "sub.domain.example": True,
        "domain.example.evil": True,
        "notdomain.example": False,
        "wild.example": True,
        "wild123.example": True,
        "sub.wild123.example": True,
        "wild123.example.evil": False,
        "start123.example": True,
        "sub.start123.example": False,
        "cdn12.example.com": True,
        "x.cdn12.example.com": False,
        "cdx.example": False,
        "cdn.example.com": False,
        "EXAMPLE.ORG.": True,
        "unrelated.test": False,
        "": False,
    }
    assert {name: filters.blocked(name, method) for name in cases} == cases


@pytest.mark.parametrize("method", METHODS)
def test_adguard_exception_priority(method):
    filters = adguard.parse(
        b"""||blocked.example^
@@||blocked.example^
||important.example^$important
@@||important.example^
||important-allow.example^$important
@@||important-allow.example^$important
||parent.example^
@@||child.parent.example^
"""
    ).filters
    assert not filters.blocked("blocked.example", method)
    assert filters.blocked("important.example", method)
    assert not filters.blocked("important-allow.example", method)
    assert not filters.blocked("child.parent.example", method)
    assert filters.blocked("other.parent.example", method)
    assert not filters.blocked("unrelated.test", method)


@pytest.mark.parametrize("method", METHODS)
def test_adguard_wildcards_and_exception_forms(method):
    filters = adguard.parse(
        b"""||block*.wildcard.example^
@@||block1.wildcard.example^
ending.allow^
@@ending.allow^
|prefix.allow
@@|prefix.allow
-fragment.allow-
@@-fragment.allow-
||domain.allow
@@||domain.allow
/^regex[0-9]+\\.allow$/
@@/^regex[0-9]+\\.allow$/
||important.wildcard.example^$important
@@||important.wildcard.example^
"""
    ).filters
    assert not filters.blocked("block1.wildcard.example", method)
    assert filters.blocked("block2.wildcard.example", method)
    assert filters.blocked("important.wildcard.example", method)
    for name in (
        "ending.allow",
        "prefix.allow",
        "x-fragment.allow-y",
        "sub.domain.allow",
        "regex1.allow",
    ):
        assert not filters.blocked(name, method)


@pytest.mark.parametrize("method", METHODS)
def test_adguard_unindexed_patterns(method):
    filters = adguard.parse(b"/^.*short$/\n/^x[0-9]$/").filters
    assert filters.block.unindexed_patterns == (0, 1)
    assert filters.blocked("anything.short", method)
    assert filters.blocked("x5", method)
    assert not filters.blocked("xa", method)
    assert not filters.blocked("a5", method)


def test_adguard_raw_regex_literals():
    result = adguard.parse(
        b"/^139\\.45\\.197\\.2(4[0-9]|5[0-4])/\n"
        b"/^https:\\/\\/(a|c)\\.[0-9a-f]{56}\\.com$/\n"
        b"/62.76.25.2(7|8)/\n"
    )
    literals = [rule.literal for rule in result.filters.block.patterns]
    assert literals == ["139.45.197.2", "https://", "62"]
    assert adguard._raw_regex_literal("abc\\") == "abc"
    assert adguard._raw_regex_literal("\\d+abc") == ""
    assert adguard._raw_regex_literal("abc\\d+") == "abc"
    assert adguard._raw_regex_literal("") == ""


def test_adguard_domain_validation_and_empty_rules():
    assert adguard._is_domain("example.org")
    assert adguard._is_domain("under_score.example")
    assert not adguard._is_domain("")
    assert not adguard._is_domain("example.org." * 30)
    assert not adguard._is_domain("-bad.example")
    assert not adguard._is_domain(f"{'a' * 64}.example")
    empty = adguard.parse(b"! no rules").filters
    for method in METHODS:
        assert not empty.blocked("example.org", method)


def test_adguard_file_fixture(tmp_path):
    path = tmp_path / "adguard.txt"
    path.write_bytes(
        b"||doubleclick.net^\n"
        b"||mon12.ab123wxyz.com^\n"
        b"@@||allowed.example^\n"
        b"||ads.*.example^\n"
        b"999.999.999.999\n",
    )
    result = adguard.parse(path.read_bytes())
    assert len(result.filters.block.suffixes) == 2
    assert len(result.filters.allow.suffixes) == 1
    assert len(result.filters.block.patterns) == 1
    for name in (
        "doubleclick.net",
        "sub.doubleclick.net",
        "notdoubleclick.net",
        "mon12.ab123wxyz.com",
        "example.com",
        "x.exa",
    ):
        outcomes = {result.filters.blocked(name, method) for method in METHODS}
        assert len(outcomes) == 1
    assert result.filters.blocked("doubleclick.net")
    assert result.filters.blocked("sub.doubleclick.net")
    assert not result.filters.blocked("notdoubleclick.net")
    assert result.filters.blocked("mon12.ab123wxyz.com")
    assert not result.filters.blocked("example.com")
    assert not result.filters.blocked("x.exa")


def test_adguard_hosts_plain_domains_and_bom():
    result = adguard.parse(
        b"\xef\xbb\xbf; comment\n"
        b"0.0.0.0 exact.test alias.test # inline comment\n"
        b"::1 v6.test invalid..host\n"
        b"plain.test # inline comment\n"
        b"127.0.0.1\n"
        b"127.0.0.1 # no host\n"
        b"not-an-ip host.test\n",
        include_combined=False,
    )
    assert result.filters.block.exact == frozenset(
        {"exact.test", "alias.test", "v6.test", "plain.test"}
    )
    assert result.filters.block.combined is None
    assert result.counts["hosts"] == 4
    for name in ("exact.test", "alias.test", "v6.test", "plain.test"):
        assert result.filters.blocked(name)
        assert not result.filters.blocked(f"sub.{name}")


def test_adguard_merge_filters_and_cancellation():
    import threading

    first = adguard.parse(
        b"||shared.test^\n||one.test^\n||wild*.test^\n",
        include_combined=False,
    )
    second = adguard.parse(
        b"||shared.test^\n0.0.0.0 two.test\n@@||one.test^\n",
        include_combined=False,
    )
    merged = adguard.merge_filters(
        (first.filters, second.filters),
        include_combined=True,
    )
    assert merged.block.suffixes == frozenset({"shared.test", "one.test"})
    assert merged.block.combined is not None
    assert not merged.blocked("one.test")
    assert merged.blocked("two.test")
    assert not merged.blocked("sub.two.test")
    cancelled = threading.Event()
    cancelled.set()
    with pytest.raises(adguard.FilterBuildCancelledError):
        adguard.parse(b"||one.test^", cancel_event=cancelled)
    with pytest.raises(adguard.FilterBuildCancelledError):
        adguard.merge_filters((first.filters,), cancel_event=cancelled)
