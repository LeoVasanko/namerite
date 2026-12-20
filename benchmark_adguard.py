"""Benchmark AdGuard DNS matching strategies against a local filter list."""

from __future__ import annotations

import argparse
import random
import statistics
import sys
import timeit
from pathlib import Path

from namerite.adguard import FilterSet, MatchMethod, parse

METHODS: tuple[MatchMethod, ...] = (
    "sequential",
    "prefilter",
    "indexed",
    "combined",
)
PATTERN_HITS = (
    "mon12.ab123wxyz.com",
    "tue7.xy9abcd.com",
    "a.00000000000000000000000000000000000000000000000000000000.com",
    "anon1.gt123456.com",
    "88.208.22.1",
    "ad-host-backup-1.aliyuncs.com",
    "counter123.stat.ovh",
    "putrrabc.com",
    "x.exaapi.com",
)


def _sample(
    values: list[str] | tuple[str, ...],
    size: int,
    randomizer: random.Random,
) -> list[str]:
    if len(values) >= size:
        return randomizer.sample(sorted(values), size)
    return [randomizer.choice(values) for _ in range(size)]


def _workloads(filters: FilterSet, size: int) -> dict[str, list[str]]:
    randomizer = random.Random(20261220)  # noqa: S311
    suffixes = _sample(list(filters.block.suffixes), size, randomizer)
    exceptions = [
        name
        for name in filters.allow.suffixes
        if filters.block.matches(name) and filters.allow.matches(name)
    ]
    workloads = {
        "suffix": suffixes,
        "subdomain": [f"sub.{name}" for name in suffixes],
        "exception": _sample(exceptions, size, randomizer),
        "pattern": _sample(PATTERN_HITS, size, randomizer),
        "miss": [f"www.not-blocked-{index}.invalid" for index in range(size)],
    }
    base_workloads = tuple(workloads.values())
    workloads["mixed"] = [
        names[index] for index in range(size) for names in base_workloads
    ]
    randomizer.shuffle(workloads["mixed"])
    return workloads


def _measure(
    filters: FilterSet,
    names: list[str],
    method: MatchMethod,
    iterations: int,
    rounds: int,
) -> float:
    def run() -> None:
        for name in names:
            filters.blocked(name, method)

    samples = timeit.repeat(run, number=iterations, repeat=rounds)
    return statistics.median(samples) * 1_000_000 / (iterations * len(names))


def _write(line: str = "") -> None:
    sys.stdout.write(f"{line}\n")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", type=Path, default=Path("adguard.txt"))
    parser.add_argument("--sample-size", type=int, default=100)
    parser.add_argument("--iterations", type=int, default=10)
    parser.add_argument("--rounds", type=int, default=7)
    return parser


def main() -> None:
    """Parse the local list, verify equivalence, and print microseconds/query."""
    args = _parser().parse_args()
    started = timeit.default_timer()
    result = parse(args.list.read_bytes())
    elapsed = timeit.default_timer() - started
    filters = result.filters
    _write(f"Source: {args.list} ({args.list.stat().st_size:,} bytes)")
    _write(f"Parse and compile: {elapsed:.3f} seconds")
    for group_name in ("block", "allow", "block_important", "allow_important"):
        group = getattr(filters, group_name)
        _write(
            f"{group_name}: exact={len(group.exact):,}, "
            f"suffix={len(group.suffixes):,}, prefix={len(group.prefixes):,}, "
            f"ending={len(group.endings):,}, substring={len(group.substrings):,}, "
            f"domain-prefix={len(group.domain_prefixes):,}, "
            f"compiled={len(group.patterns):,}",
        )
    workloads = _workloads(filters, args.sample_size)
    for name in workloads["mixed"]:
        outcomes = {filters.blocked(name, method) for method in METHODS}
        if len(outcomes) != 1:
            msg = f"matching methods disagree for {name!r}"
            raise RuntimeError(msg)
    _write()
    _write(
        f"Median microseconds/query; {args.rounds} rounds x "
        f"{args.iterations} iterations; {args.sample_size} queries/category",
    )
    _write(f"{'category':<12}" + "".join(f"{method:>12}" for method in METHODS))
    for category, names in workloads.items():
        timings = [
            _measure(filters, names, method, args.iterations, args.rounds)
            for method in METHODS
        ]
        _write(f"{category:<12}" + "".join(f"{value:>12.3f}" for value in timings))


if __name__ == "__main__":
    main()
