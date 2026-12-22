"""Disk cache for parsed captures: big pcaps are slow to parse once, instant afterwards."""
import hashlib
import pickle

from . import config as C
from .extract import extract_pcap

CACHE = C.OUTPUT_DIR / "cache"
VERSION = "v3"


def cached_extract(path):
    st = path.stat()
    key = hashlib.md5(f"{VERSION}|{path.name}|{st.st_size}|{int(st.st_mtime)}".encode()).hexdigest()
    f = CACHE / f"{key}.pkl"
    if f.exists():
        try:
            return pickle.loads(f.read_bytes())
        except Exception:
            pass
    recs = extract_pcap(path)
    CACHE.mkdir(parents=True, exist_ok=True)
    f.write_bytes(pickle.dumps(recs))
    return recs
