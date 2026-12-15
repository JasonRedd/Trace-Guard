"""Command line entry point: python run_agent.py --config agent.json."""

from __future__ import annotations

import argparse
import logging
import sys

from . import __version__
from .config import ConfigError, load_config
from .parsers import WindowsLogUnavailable
from .runner import AgentRunner


def _setup_logging(verbose: bool = False) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        stream=sys.stdout,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="traceguard-agent",
        description="Read local log sources and send normalized events to TRACEGUARD.",
    )
    parser.add_argument("--config", "-c", default="agent.json", help="Path to the JSON config file.")
    parser.add_argument("--once", action="store_true", help="Read and send one time, then exit.")
    parser.add_argument("--check-config", action="store_true", help="Check the config and exit.")
    parser.add_argument("--verbose", "-v", action="store_true", help="Show debug log lines.")
    parser.add_argument("--version", action="version", version=f"traceguard-agent {__version__}")
    args = parser.parse_args(argv)

    _setup_logging(args.verbose)
    log = logging.getLogger("traceguard_agent")
    try:
        config = load_config(args.config)
    except ConfigError as error:
        log.error("Config error: %s", error)
        return 2
    if args.check_config:
        log.info(
            "Config ok: api=%s sources=%s",
            config.api_base_url,
            ", ".join(f"{s.name} ({s.type})" for s in config.sources),
        )
        return 0
    runner = AgentRunner(config)
    try:
        return runner.run(once=args.once)
    except WindowsLogUnavailable as error:
        log.error("%s", error)
        return 2
