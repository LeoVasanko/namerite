"""Command-line entry point."""

import importlib

import tracerite

tracerite.load()

main = importlib.import_module(".cli", __package__).main

if __name__ == "__main__":
    raise SystemExit(main())
