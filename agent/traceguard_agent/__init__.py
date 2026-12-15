"""TRACEGUARD collector agent.

The agent reads local log sources, turns each record into a normalised event
and sends it to ``POST /api/ingest`` with the organisation's ingest API key in
the ``X-API-Key`` header. It uses only the Python standard library.
"""

__version__ = "0.1.0"
AGENT_NAME = "traceguard-agent"
