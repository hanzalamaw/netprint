"""Windows entry point for the elevated NetPrint local capture agent."""
from __future__ import annotations

import os
import sys
from pathlib import Path


def configure_user_data() -> Path:
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local")))
    else:
        base = Path.home() / ".local" / "share"
    data = base / "NetPrint"
    data.mkdir(parents=True, exist_ok=True)
    for folder in ("captures", "models", "data", "output"):
        (data / folder).mkdir(parents=True, exist_ok=True)
    os.environ["NETPRINT_DATA_DIR"] = str(data)
    return data


DATA_DIR = configure_user_data()
os.environ["NETPRINT_AGENT_MODE"] = "1"
from agent_server import app, get_or_create_token  # noqa: E402


def main() -> None:
    token = get_or_create_token()
    print("=" * 68)
    print("NETPRINT LOCAL CAPTURE AGENT")
    print("Keep this window open while using Live Capture in your browser.")
    print("Local address: http://127.0.0.1:8765")
    print("Pairing token (paste into the hosted NetPrint connection panel):")
    print(token)
    print("Data folder:", DATA_DIR)
    print("Press Ctrl+C to stop the agent.")
    print("=" * 68)

    import uvicorn
    try:
        uvicorn.run(app, host="127.0.0.1", port=8765, log_level="warning", access_log=False)
    except OSError as exc:
        print(f"Could not start the local agent: {exc}")
        input("Press Enter to close...")


if __name__ == "__main__":
    main()
