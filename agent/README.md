# TRACEGUARD collector agent

The agent reads log files and the Windows Security event log on one machine
and sends normalized events to `POST /api/ingest` with the organisation's
ingest API key in the `X-API-Key` header. It needs Python 3.10 or newer and
only the standard library.

## Setup

1. In the TRACEGUARD client, open the account menu, select **Data sources**,
   select **Create key** and copy the key (shown once).
2. Copy the config and edit it:

   Linux / macOS:

   ```sh
   cp config.example.json agent.json
   # edit agent.json: api_base_url, api_key, and keep the sources you need
   python3 run_agent.py --config agent.json
   ```

   Windows (PowerShell, **Run as administrator**):

   ```powershell
   Copy-Item config.example.json agent.json
   notepad agent.json
   python run_agent.py --config agent.json
   ```

3. Other options: `--once` sends one time and exits, `--check-config` checks
   the config file, `--verbose` shows debug lines.

## Sources

| `type` | Reads | Needs |
|--------|-------|-------|
| `linux_auth` | `/var/log/auth.log` or `/var/log/secure` | read access to the file (`sudo` often) |
| `windows_security` | Windows Security log (4624, 4625, 4648, 4688) with `wevtutil` | Windows, Administrator terminal |
| `json_lines` | one JSON object per line | `path` |
| `csv` | CSV with a header row | `path` |

The state folder (`state_dir`, default `state`) holds `checkpoints.json` and
`spool.jsonl`. Delete both files to read every source again from the start.

## Tests

```sh
cd agent
../backend/.venv/bin/python -m pytest tests
```
