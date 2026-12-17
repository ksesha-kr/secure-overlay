import subprocess, sys

if __name__ == "__main__":
    subprocess.run(
        [sys.executable, "scripts/experiment.py", "--dht-only", *sys.argv[1:]],
        check=True,
    )
