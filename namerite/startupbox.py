"""Startup banner printed as a rounded Unicode box."""

import sys


def print_box(text: str) -> None:
    """Print text in a box sized to its longest line."""
    lines = text.split("\n")
    width = max(map(len, lines))
    border = "─" * (width + 2)
    output = [f"╭{border}╮"]
    output.extend(f"│ {line:<{width}} │" for line in lines)
    output.append(f"╰{border}╯")
    sys.stderr.write("\n".join(output) + "\n")
