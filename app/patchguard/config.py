"""All settings in one place. Each can be overridden with an environment variable."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules" / "python.yaml"
DATA = ROOT / "data"
STATIC = ROOT / "static"
VAR = Path(os.environ.get("PATCHGUARD_VAR", ROOT / "var"))

STUDY = Path(os.environ.get("PATCHGUARD_STUDY", ROOT / "study"))

PHASE = int(os.environ.get("PATCHGUARD_PHASE", "3"))
PORT = int(os.environ.get("PATCHGUARD_PORT", "8000"))

MAX_CODE_BYTES = 200_000
SCAN_TIMEOUT = 90

OLLAMA_URL = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
MODEL = os.environ.get("PATCHGUARD_MODEL", "")  # empty: first installed local model
MODEL_TIMEOUT = 300

# Same settings as section 5 of the study's prereg.md.
TEMPERATURE = 0
SEED = 42
NUM_CTX = 8192
NUM_PREDICT = 512

SAMPLING_SEED = 2026
