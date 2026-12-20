"""Stress-test indexed AdGuard matching with valid adversarial DNS names."""

from __future__ import annotations

import argparse
import re
import statistics
import sys
import timeit
from functools import partial
from pathlib import Path

from namerite.adguard import FilterSet, MatchMethod, PatternRule, parse

MAX_NAME_LENGTH = 253
MAX_LABEL_LENGTH = 63
DISPLAY_LENGTH = 76
_LABEL = re.compile(r"[a-z0-9_-]{1,63}\Z")
_DEEP_NAME = ".".join(["a"] * 127)
_LONG_LABEL_NAME = ".".join(("a" * 63, "b" * 63, "c" * 63, "d" * 61))
_COLLISION_NAME = "x.tik.kwa.ama.zij.app.cap.pro.lem.coll.invalid"
_DEEP_BLOCKED_NAME = ".".join(["a"] * 110) + ".doubleclick.net"
_MANUAL_NAMES = {
    _DEEP_NAME,
    _LONG_LABEL_NAME,
    ".".join(["ab"] * 63) + ".a",
    "mon12.ab123wxyz.com.invalid",
    "a." + "0" * 56 + ".com.invalid",
    "mon." + "a" * 60 + "." + "b" * 60 + ".tiktokv.com.invalid",
    "x.tik.invalid",
    _COLLISION_NAME,
}


def _write(line: str = "") -> None:
    sys.stdout.write(f"{line}\n")


def _valid_name(name: str) -> bool:
    return len(name) <= MAX_NAME_LENGTH and all(
        _LABEL.fullmatch(label) for label in name.split(".")
    )


def _mask_bases(rule: PatternRule) -> set[str]:
    if rule.source.startswith("/"):
        literal = rule.literal
        return {
            literal + ".invalid",
            "x" + literal + ".invalid",
            literal + "a" * 60 + ".invalid",
            literal + ("a" * 60 + ".") * 2 + "invalid",
        }
    mask = rule.source.removeprefix("||").removeprefix("|")
    mask = mask.removesuffix("|").removesuffix("^")
    names = set()
    for replacement in ("x", "a" * 60, "a" * 60 + "." + "b" * 60):
        base = mask.replace("*", replacement)
        names.update((base, base + ".invalid", "x" + base, "x" + base + ".invalid"))
    return names


def _pad(name: str) -> str:
    result = name
    while len(result) + 2 <= MAX_NAME_LENGTH:
        result = f"x.{result}"
    return result


def _repeat(name: str) -> str:
    result = name
    while len(result) + len(name) + 1 <= MAX_NAME_LENGTH:
        result = f"{result}.{name}"
    return result


def _expand(names: set[str]) -> set[str]:
    expanded = set()
    for name in names:
        if not _valid_name(name):
            continue
        expanded.update((name, _pad(name), _repeat(name)))
    return expanded


def _pattern_names(rules: tuple[PatternRule, ...]) -> set[str]:
    names = set()
    for rule in rules:
        for name in _mask_bases(rule):
            if _valid_name(name) and rule.regex.search(name) is None:
                names.add(name)
    return names


def _miss_corpus(filters: FilterSet) -> set[str]:
    bases = _pattern_names(filters.block.patterns) | _MANUAL_NAMES
    bases.update(f"www.not-blocked-{index}.invalid" for index in range(100))
    return {name for name in _expand(bases) if not filters.blocked(name, "sequential")}


def _blocked_corpus(filters: FilterSet) -> set[str]:
    bases = _pattern_names(filters.allow.patterns)
    bases.update((_DEEP_BLOCKED_NAME, _COLLISION_NAME))
    blocked_bases = {f"{name}.doubleclick.net" for name in bases}
    return {
        name
        for name in _expand(blocked_bases)
        if filters.block.matches(name, "sequential")
        and not filters.allow.matches(name, "sequential")
    }


def _timing(
    filters: FilterSet,
    name: str,
    method: MatchMethod,
    iterations: int,
    rounds: int,
) -> float:
    samples = timeit.repeat(
        partial(filters.blocked, name, method),
        number=iterations,
        repeat=rounds,
    )
    return statistics.median(samples) * 1_000_000 / iterations


def _quick_timing(filters: FilterSet, name: str, iterations: int) -> float:
    samples = timeit.repeat(partial(filters.blocked, name), number=iterations, repeat=3)
    return statistics.median(samples) * 1_000_000 / iterations


def _candidate_counts(
    filters: FilterSet,
    name: str,
    group_name: str = "block",
) -> tuple[int, int]:
    group = getattr(filters, group_name)
    candidates = set()
    for offset in range(len(name) - 3):
        candidates.update(group.pattern_index.get(name[offset : offset + 4], ()))
    literals = sum(group.patterns[index].literal in name for index in candidates)
    return len(candidates), literals


def _verify(filters: FilterSet, misses: set[str], blocked: set[str]) -> None:
    for name in misses | blocked:
        if not _valid_name(name):
            msg = f"invalid stress hostname: {name!r}"
            raise RuntimeError(msg)
        expected = name in blocked
        methods: tuple[MatchMethod, ...] = ("sequential", "prefilter", "indexed")
        outcomes = {filters.blocked(name, method) for method in methods}
        if outcomes != {expected}:
            msg = f"stress methods disagree for {name!r}: {outcomes}"
            raise RuntimeError(msg)


def _report_baselines(filters: FilterSet, iterations: int, rounds: int) -> None:
    names = {
        "ordinary miss": "www.not-blocked-0.invalid",
        "deep 253-char miss": _DEEP_NAME,
        "long-label 253-char miss": _LONG_LABEL_NAME,
        "padded index collisions": _pad(_COLLISION_NAME),
    }
    _write("Baseline and structural stress cases:")
    for label, name in names.items():
        timing = _timing(filters, name, "indexed", iterations, rounds)
        candidates, literals = _candidate_counts(filters, name)
        _write(
            f"  {label:<25} {timing:9.3f} us  "
            f"length={len(name):3} candidates={candidates:3} literals={literals:3}",
        )


def _report_worst(
    filters: FilterSet,
    names: set[str],
    label: str,
    args: argparse.Namespace,
    group_name: str = "block",
) -> list[str]:
    ranked = sorted(
        names,
        key=partial(_quick_timing, filters, iterations=args.screen_iterations),
        reverse=True,
    )
    _write()
    _write(label)
    _write("  indexed  length  candidates  literals  hostname")
    for name in ranked[: args.top]:
        indexed = _timing(filters, name, "indexed", args.iterations, args.rounds)
        candidates, literals = _candidate_counts(filters, name, group_name)
        _write(
            f"  {indexed:7.3f}  {len(name):6}  "
            f"{candidates:10}  {literals:8}  {name[:DISPLAY_LENGTH]}",
        )
    return ranked


def _report_sequential(
    filters: FilterSet,
    names: list[str],
    args: argparse.Namespace,
) -> None:
    _write()
    _write("Sequential reference for the three slowest indexed cases:")
    for name in names[:3]:
        sequential = _timing(
            filters,
            name,
            "sequential",
            max(10, args.iterations // 5),
            args.rounds,
        )
        _write(f"  {sequential:10.3f} us  {name[:DISPLAY_LENGTH]}")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", type=Path, default=Path("adguard.txt"))
    parser.add_argument("--top", type=int, default=12)
    parser.add_argument("--screen-iterations", type=int, default=20)
    parser.add_argument("--iterations", type=int, default=200)
    parser.add_argument("--rounds", type=int, default=7)
    return parser


def main() -> None:
    """Generate, verify, and benchmark the adversarial corpus."""
    args = _parser().parse_args()
    filters = parse(args.list.read_bytes()).filters
    misses = _miss_corpus(filters)
    blocked = _blocked_corpus(filters)
    _verify(filters, misses, blocked)
    _write(
        f"Verified {len(misses):,} valid nonmatching names and "
        f"{len(blocked):,} blocked names that miss all exceptions.",
    )
    _write(
        f"Slow cases use median of {args.rounds} rounds x {args.iterations} "
        "iterations; sequential uses one fifth as many iterations.",
    )
    _report_baselines(filters, args.iterations, args.rounds)
    worst_misses = _report_worst(filters, misses, "Slowest complete misses:", args)
    _report_worst(
        filters,
        blocked,
        "Slowest blocked/exception-miss paths:",
        args,
        "allow",
    )
    _report_sequential(filters, worst_misses, args)


if __name__ == "__main__":
    main()
