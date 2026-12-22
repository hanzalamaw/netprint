"""MAC vendor (OUI) lookup + locally-administered (randomized) MAC check.

The built-in table is tiny on purpose. For real accuracy, point the tool at
Wireshark's own `manuf` file (it ships with Wireshark):
  Windows : C:\\Program Files\\Wireshark\\manuf   (auto-detected)
  or copy it to  data/manuf   or set env var FP_MANUF=/path/to/manuf
"""
import os
from pathlib import Path

BUILTIN = {
    "3c:07:54": "Apple, Inc.", "a4:5e:60": "Apple, Inc.", "f0:18:98": "Apple, Inc.",
    "28:cf:e9": "Apple, Inc.",
    "00:12:47": "Samsung Electronics Co.,Ltd", "00:07:ab": "Samsung Electronics Co.,Ltd",
    "3c:5a:b4": "Google, Inc.", "f4:f5:d8": "Google, Inc.",
    "24:0a:c4": "Espressif Inc.", "30:ae:a4": "Espressif Inc.",
    "84:cc:a8": "Espressif Inc.", "a4:cf:12": "Espressif Inc.",
    "b8:27:eb": "Raspberry Pi Foundation", "dc:a6:32": "Raspberry Pi Trading Ltd",
    "3c:a9:f4": "Intel Corporate", "00:1b:21": "Intel Corporate",
    "44:65:0d": "Amazon Technologies Inc.", "74:c2:46": "Amazon Technologies Inc.",
    "00:50:f2": "Microsoft Corporation",
}

_ROOT = Path(__file__).resolve().parent.parent
_CANDIDATES = [
    os.environ.get("FP_MANUF", ""),
    str(_ROOT / "data" / "manuf"),
    r"C:\Program Files\Wireshark\manuf",
    r"C:\Program Files (x86)\Wireshark\manuf",
    "/usr/share/wireshark/manuf",
    "/Applications/Wireshark.app/Contents/Resources/share/wireshark/manuf",
]
_TABLE = None


def _load():
    global _TABLE
    if _TABLE is not None:
        return _TABLE
    table = dict(BUILTIN)
    for cand in _CANDIDATES:
        if cand and Path(cand).is_file():
            try:
                with open(cand, encoding="utf-8", errors="ignore") as fh:
                    for line in fh:
                        if not line.strip() or line.startswith("#"):
                            continue
                        parts = line.rstrip("\n").split("\t")
                        key = parts[0].strip().lower()
                        if len(key) == 8 and "/" not in key:   # plain 24-bit OUI
                            table[key] = (parts[2] if len(parts) > 2 and parts[2] else parts[1]).strip()
                break
            except OSError:
                pass
    _TABLE = table
    return table


def is_random(mac: str) -> bool:
    """True if the locally-administered bit is set (typical for randomized MACs)."""
    try:
        return bool(int(mac[:2], 16) & 0x02)
    except ValueError:
        return False


def lookup_vendor(mac: str):
    if is_random(mac):
        return None
    return _load().get(mac.lower()[:8])
