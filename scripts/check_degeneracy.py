import json
import sys
from pathlib import Path


def main(tables_path: Path) -> int:
    tables = json.loads(tables_path.read_text())
    n = len(tables)
    if n == 0:
        print("FAIL: no nodes")
        return 1

    degenerate = 0
    for name, info in tables.items():
        contacts = len(info["contacts"])
        if contacts >= n - 1:
            degenerate += 1

    pct = (n - degenerate) / n * 100
    print(f"nodes: {n}")
    print(f"nodes with < N-1 contacts: {n - degenerate} ({pct:.1f}%)")
    print(f"degenerate (full catalog): {degenerate}")

    if pct < 80.0:
        print(f"FAIL: only {pct:.1f}% < 80%")
        return 1
    print("OK: non-degenerate")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: check_degeneracy.py <routing_tables.json>")
        sys.exit(2)
    sys.exit(main(Path(sys.argv[1])))
