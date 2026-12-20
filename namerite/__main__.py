"""Command-line interface."""

from __future__ import annotations

import argparse
import logging
import sys

import dns.flags
import dns.message
import dns.rdataclass
import dns.rdatatype
import tracerite
import trio

from . import (
    __version__,
    access,
    adblock,
    forward,
    hosts,
    resolver,
    server,
    startupbox,
    transport,
)
from .model import ResolutionError
from .state import STATE
from .wire import DNSSEC, EDNS_PAYLOAD, build_response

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
    commands = parser.add_subparsers(dest="command")
    parser.set_defaults(command="serve")

    serve = commands.add_parser("serve", help="run the recursive resolver")
    serve.add_argument(
        "--adblock",
        metavar="SOURCE",
        action="append",
        default=argparse.SUPPRESS,
        help="blocklist alias, HTTP(S) URL, or local file (repeatable)",
    )
    serve.add_argument(
        "-r",
        "--resolver",
        metavar="UPSTREAM",
        action="append",
        default=argparse.SUPPRESS,
        help="recursive upstream (DNS, DoT, DoQ, HTTP, or HTTPS)",
    )
    serve.add_argument(
        "--hosts",
        metavar="FILE",
        action="append",
        default=argparse.SUPPRESS,
        help="fixed IP-to-hostname mappings (repeatable)",
    )
    serve.add_argument(
        "--cert",
        metavar="DIR",
        help="directory containing fullchain.pem and privkey.pem",
    )
    serve.add_argument(
        "--https",
        action="store_true",
        help="serve DoH over HTTPS using --cert (requires --cert)",
    )
    serve.add_argument(
        "--high-ports",
        action="store_true",
        help="add 1000 to all listening ports",
    )

    serve.add_argument(
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        default="INFO",
    )

    resolve = commands.add_parser("resolve", help="resolve one query iteratively")
    resolve.add_argument(
        "--adblock",
        metavar="SOURCE",
        action="append",
        default=argparse.SUPPRESS,
        help="blocklist alias, HTTP(S) URL, or local file (repeatable)",
    )
    resolve.add_argument(
        "-r",
        "--resolver",
        metavar="UPSTREAM",
        action="append",
        default=argparse.SUPPRESS,
        help="recursive upstream (DNS, DoT, DoQ, HTTP, or HTTPS)",
    )
    resolve.add_argument(
        "--hosts",
        metavar="FILE",
        action="append",
        default=argparse.SUPPRESS,
        help="fixed IP-to-hostname mappings (repeatable)",
    )
    resolve.add_argument("name")
    resolve.add_argument("qtype", nargs="?", default="A")

    resolve.add_argument(
        "--log-level",
        choices=("DEBUG", "INFO", "WARNING", "ERROR"),
        default="WARNING",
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


async def _resolve(args: argparse.Namespace) -> int:
    async with trio.open_nursery() as nursery:
        STATE.runtime.nursery = nursery
        try:
            await adblock.load()
            result = await resolver.resolve_query(args.name, args.qtype)
        finally:
            await transport.close_encrypted_sessions()
            nursery.cancel_scope.cancel()
    query = dns.message.make_query(
        args.name,
        args.qtype,
        dns.rdataclass.IN,
        use_edns=True,
        payload=EDNS_PAYLOAD,
        want_dnssec=DNSSEC,
    )
    query.flags |= dns.flags.AD
    response = build_response(query, result, tcp=False)
    sys.stdout.write(f"{response.to_text()}\n")
    return 0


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
    if args.command == "serve" and args.https and not args.cert:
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
    if not argv:
        argv = ["serve"]
    parser = _parser()
    args = parser.parse_args(argv)
    _configure(args, parser)
    if args.command == "serve":
        startupbox.print_box(f"Namerite DNS {__version__}\n{_startup_config(args)}")

    try:
        if args.command == "resolve":
            return trio.run(_resolve, args)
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
