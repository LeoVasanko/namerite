"""Command-line interface."""

from __future__ import annotations

import argparse
import logging
import sys

import tracerite
import trio

from . import __version__, access, adblock, forward, hosts, server, startupbox
from .model import ResolutionError

tracerite.load()


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="namerite")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument(
        "-r",
        "--resolver",
        metavar="UPSTREAM",
        action="append",
        default=argparse.SUPPRESS,
        help="recursive upstream (DNS, DoT, DoQ, HTTP, or HTTPS)",
    )
    parser.add_argument(
        "--hosts",
        metavar="FILE",
        action="append",
        default=argparse.SUPPRESS,
        help="fixed IP-to-hostname mappings (repeatable)",
    )
    parser.add_argument(
        "--adblock",
        metavar="SOURCE",
        action="append",
        default=argparse.SUPPRESS,
        help="blocklist alias, HTTP(S) URL, or local file (repeatable)",
    )
    parser.add_argument(
        "--cert",
        metavar="DIR",
        help="directory containing fullchain.pem and privkey.pem",
    )
    parser.add_argument(
        "--https",
        action="store_true",
        help="serve DoH over HTTPS using --cert (requires --cert)",
    )
    parser.add_argument(
        "--high-ports",
        action="store_true",
        help="add 1000 to all listening ports",
    )
    parser.add_argument(
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        default="INFO",
    )
    return parser


def _apply_common(args: argparse.Namespace) -> None:
    logging.basicConfig(
        level=logging.WARNING,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    logging.getLogger().setLevel(logging.WARNING)
    logging.getLogger("quic").setLevel(logging.WARNING)
    application = logging.getLogger("namerite")
    application.propagate = False
    application.setLevel(getattr(logging, args.log_level))
    if not application.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(message)s"))
        handler.errors = "backslashreplace"
        application.addHandler(handler)
    access.logger.propagate = False
    access.logger.setLevel(logging.INFO)
    if not access.logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(message)s"))
        handler.errors = "backslashreplace"
        access.logger.addHandler(handler)


async def _serve(args: argparse.Namespace) -> int:
    await adblock.load_cached()
    await server.serve(
        tls_dir=args.cert,
        https=args.https,
        high_ports=args.high_ports,
    )
    return 0


def _find_resolution_error(group: ExceptionGroup) -> ResolutionError | None:
    for error in group.exceptions:
        if isinstance(error, ResolutionError):
            return error
        if isinstance(error, ExceptionGroup):
            nested = _find_resolution_error(error)
            if nested is not None:
                return nested
    return None


def _contains_keyboard_interrupt(group: BaseExceptionGroup) -> bool:
    for error in group.exceptions:
        if isinstance(error, KeyboardInterrupt):
            return True
        if isinstance(
            error,
            BaseExceptionGroup,
        ) and _contains_keyboard_interrupt(error):
            return True
    return False


def _configure(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    try:
        hosts.configure(getattr(args, "hosts", None))
        forward.configure(getattr(args, "resolver", None))
        adblock.configure(getattr(args, "adblock", None))
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    if args.https and not args.cert:
        parser.error("--https requires --cert")
    _apply_common(args)


def _startup_config(args: argparse.Namespace) -> str:
    offset = 1000 if args.high_ports else 0
    details = [f"UDP/TCP {53 + offset}", f"DoT/DoQ {853 + offset}"]
    if args.https:
        details.append(f"HTTPS {443 + offset}")
    return " · ".join(details)


def main(argv: list[str] | None = None) -> int:
    """Run the command-line interface."""
    argv = sys.argv[1:] if argv is None else argv
    parser = _parser()
    args = parser.parse_args(argv)
    _configure(args, parser)
    startupbox.print_box(f"Namerite DNS {__version__}\n{_startup_config(args)}")

    try:
        return trio.run(_serve, args)
    except (server.ListenError, ResolutionError) as exc:
        sys.stderr.write(f"{exc}\n")
        return 2
    except ExceptionGroup as group:
        error = _find_resolution_error(group)
        if error is not None:
            sys.stderr.write(f"resolution failed: {error}\n")
            return 2
        raise
    except BaseExceptionGroup as group:
        if _contains_keyboard_interrupt(group):
            return 130
        raise
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
