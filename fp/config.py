"""Central settings (resource paths and writable data paths)."""
from pathlib import Path
import os

# Source resources (sample captures, bundled read-only assets) live beside this package.
ROOT = Path(__file__).resolve().parent.parent
# On a packaged Windows agent, keep user data out of Program Files / PyInstaller temp.
# For normal local runs and Streamlit Cloud, this defaults to the project directory.
DATA_ROOT = Path(os.environ.get("NETPRINT_DATA_DIR", str(ROOT))).expanduser().resolve()

CATEGORIES = ["smartphone", "laptop", "smart_tv", "iot"]
INFRA = "router/infra"      # devices that answer DHCP (router / AP)
UNCERTAIN = "uncertain"     # confidence below threshold -> reported as uncertain
DEFAULT_THRESHOLD = 0.45

CAPTURES_DIR = DATA_ROOT / "captures"
SAMPLE_DIR = ROOT / "sample_data"
OUTPUT_DIR = DATA_ROOT / "output"
MODEL_PATH = DATA_ROOT / "models" / "model.joblib"
BASELINE_PATH = DATA_ROOT / "data" / "baseline.json"
EVAL_JSON = OUTPUT_DIR / "eval.json"
EVAL_PNG = OUTPUT_DIR / "confusion_matrix.png"
ALERTS_JSON = OUTPUT_DIR / "alerts.json"
LABELS_PATH = DATA_ROOT / "labels.csv"
