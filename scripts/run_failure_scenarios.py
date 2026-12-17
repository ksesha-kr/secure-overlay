import subprocess, sys

if __name__ == "__main__":
    subprocess.run(
        [sys.executable, "scripts/experiment.py", "--schemes", "star", *sys.argv[1:]],
        check=True,
    )
