"""Start PatchGuard.  python run.py            everything
                      python run.py --phase 1  only the phase 1 demo"""
import argparse
import os
import socket
import threading
import webbrowser

parser = argparse.ArgumentParser()
parser.add_argument("--phase", type=int, choices=[1, 2, 3], default=3)
parser.add_argument("--port", type=int, default=8000)
parser.add_argument("--no-browser", action="store_true")
args = parser.parse_args()
os.environ["PATCHGUARD_PHASE"] = str(args.phase)


def free(port):
    with socket.socket() as probe:
        return probe.connect_ex(("127.0.0.1", port)) != 0


port = next((p for p in range(args.port, args.port + 10) if free(p)), None)
if port is None:
    raise SystemExit(f"Ports {args.port} to {args.port + 9} are all in use. Try: python run.py --port 9000")
print(f"PatchGuard: http://127.0.0.1:{port}", flush=True)

import uvicorn  # noqa: E402  (settings are read on import)

if not args.no_browser:
    threading.Timer(1.5, webbrowser.open, [f"http://127.0.0.1:{port}"]).start()
uvicorn.run("patchguard.server:app", host="127.0.0.1", port=port, log_level="warning")
