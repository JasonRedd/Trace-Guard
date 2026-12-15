#!/usr/bin/env python3
"""Start the TRACEGUARD collector agent.

    python run_agent.py --config agent.json
    python run_agent.py --config agent.json --once
    python run_agent.py --config agent.json --check-config

Works the same on Linux, macOS and Windows with Python 3.10 or newer.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from traceguard_agent.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
