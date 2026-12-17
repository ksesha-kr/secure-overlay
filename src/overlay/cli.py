import argparse
import asyncio
import logging
import sys
from pathlib import Path

from .node import run_node


def main():
    parser = argparse.ArgumentParser(description="Secure Overlay Node")
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--log-level", default="INFO")
    args = parser.parse_args()

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper()),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    try:
        asyncio.run(run_node(args.config))
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
