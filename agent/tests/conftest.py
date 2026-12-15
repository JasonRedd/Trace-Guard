"""Agent tests run from the agent folder: pytest tests.

They need only the Python standard library and pytest.
"""

import pathlib
import sys

AGENT_DIR = pathlib.Path(__file__).resolve().parents[1]
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))
