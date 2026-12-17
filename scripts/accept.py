from datetime import datetime, timezone
from pathlib import Path
import os, subprocess, sys


def run(*args, **kwargs):
    subprocess.run([sys.executable, *args], check=True, **kwargs)


if __name__ == "__main__":
    root = Path("runs") / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%f")
    run("scripts/experiment.py", "--out", str(root))
    run("scripts/analyze.py", str(root))
    run("-m", "pytest", "-q", env=dict(os.environ, OVERLAY_RESULTS=str(root)))
    run(
        "scripts/check_pcap_no_plaintext.py",
        "results/control/control.pcap",
        "OVERLAY-CONTROL-49327",
    )
    print(root.resolve())
