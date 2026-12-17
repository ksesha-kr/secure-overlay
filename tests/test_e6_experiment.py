import json, os
from pathlib import Path

ROOT = Path(os.environ.get("OVERLAY_RESULTS", "results/main"))
runs = [
    json.loads(p.read_text())
    for p in sorted(ROOT.glob("*.json"))
    if p.name != "summary.json"
]


def test_e6_manifest():
    assert {(r["scheme"], r["seed"]) for r in runs} >= {
        (s, i) for s in ("star", "ring", "tree", "multi_seed") for i in range(5)
    }
    for r in runs:
        assert (
            r["n"] == len(set(r["ids"])) == len(set(r["ports"])) == 20 and r["k"] == 4
        )
        x, y = r["rounds"][-2:]
        assert (
            min(x["hits"], y["hits"]) >= 19
            and abs(y["contacts"] - x["contacts"]) <= 0.1 * x["contacts"]
        )
        assert r["cold_ms"] > 0


def test_e6_non_degenerate():
    for r in runs:
        assert sum(len(set(t)) < 19 for t in r["tables"]) >= 16
        for i, t in enumerate(r["tables"]):
            buckets = [(int(r["ids"][i], 16) ^ int(x, 16)).bit_length() for x in t]
            assert all(buckets.count(k) <= 4 for k in buckets)


def test_e6_missing_targets():
    for r in runs:
        assert len(r["lookups"]) >= 30
        assert sum(v["found"] for v in r["lookups"]) >= 0.95 * len(r["lookups"])
        for v in r["lookups"]:
            target = r["ids"][v["target"]]
            assert target not in v["known"] and target[:16] not in v["queries"][0]
            assert v["rpc"] == sum(map(len, v["queries"])) and v["iterations"] == len(
                v["queries"]
            )


def test_e6_failures_and_delivery():
    for r in runs:
        if r["scheme"] != "star":
            continue
        assert len(r["holders"]) >= 3 and r["holder_stopped"] in r["holders"]
        assert r["after_holder"] and r["after_seed"] and r["after_candidate"]
        assert (
            r["events"]
            and len(r["restored"]) == 3
            and all(r["relay"] not in path for path in r["restored"])
        )
        assert all(len(set(p["route"])) == len(p["route"]) >= 5 for p in r["paths"])
        assert len(r["messages"]) >= 12 and {f["size"] for f in r["files"]} == {
            16384,
            131072,
        }
