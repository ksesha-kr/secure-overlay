from collections import defaultdict, Counter
from pathlib import Path
import math, statistics as st, csv, json, sys
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt


def analyze(root):
    groups = defaultdict(list)
    out = root / "analysis"
    out.mkdir(exist_ok=True)

    def put(label, metric, v):
        if v is not None:
            groups[label, metric].append(v)

    with (out / "buckets.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["run", "node", "contacts", "bucket", "occupancy"])
        for path in sorted(root.glob("*-*.json")):
            r = json.loads(path.read_text())
            s = r["scheme"]
            for i, table in enumerate(r["tables"]):
                for k, n in Counter(
                    (int(r["ids"][i], 16) ^ int(x, 16)).bit_length() - 1 for x in table
                ).items():
                    w.writerow([path.stem, i, len(table), k, n])
            put(s, "cold_ms", r.get("cold_ms"))
            put(s, "converged", int("cold_ms" in r))
            for q in r["lookups"]:
                for k in ["rpc", "iterations", "lookup_ms", "found"]:
                    put(s, k, float(q[k]))
            for q in r.get("messages", []):
                for k in ["first_ms", "warm_ms"]:
                    put(q["strategy"], k, q[k])
            for q in r.get("paths", []):
                put(q["strategy"], "build_ms", q["build_ms"])
            for q in r.get("files", []):
                for k in ["goodput_KiBs", "overhead_pct"]:
                    put(str(q["size"] // 1024) + " KiB", k, q[k])
            if "events" in r:
                for k in ["detect_ms", "switch_ms"]:
                    put("failure", k, r["events"][0][k])
                put("failure", "recovery_ms", r["recovery_ms"])
    if not groups:
        raise ValueError("no trials")
    with (out / "summary.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["group", "metric", "n", "min", "median", "mean", "max", "p95"])
        for (g, k), vs in sorted(groups.items()):
            w.writerow(
                [
                    g,
                    k,
                    len(vs),
                    *[
                        round(v, 5)
                        for v in (min(vs), st.median(vs), st.mean(vs), max(vs))
                    ],
                    round(sorted(vs)[math.ceil(0.95 * len(vs)) - 1], 5)
                    if len(vs) >= 20
                    else "",
                ]
            )
    for name, panels in [
        (
            "bootstrap",
            [("cold_ms", "Сходимость, с", 1000), ("lookup_ms", "Поиск, мс", 1)],
        ),
        (
            "delivery",
            [
                ("warm_ms", "Повторная доставка, мс", 1),
                ("goodput_KiBs", "Передача файла, КиБ/с", 1),
            ],
        ),
    ]:
        fig, axes = plt.subplots(1, 2, figsize=(10, 3.8), layout="constrained")
        for ax, (key, title, unit) in zip(axes, panels):
            data = {
                g: [v / unit for v in vs] for (g, k), vs in groups.items() if k == key
            }
            if not data:
                ax.set_visible(False)
                continue
            for i, (label, vs) in enumerate(data.items()):
                ax.plot([min(vs), max(vs)], [i, i], color="#78b7ba", lw=3)
                ax.scatter(vs, [i] * len(vs), color="#187674", alpha=0.38, s=26)
                ax.scatter(
                    st.median(vs), i, color="#b23f1d", s=75, zorder=3, marker="D"
                )
            ax.set_yticks(range(len(data)), list(data))
            ax.set_ylim(-0.6, len(data) - 0.4)
            ax.set_xlim(left=0)
            ax.set_title(title, loc="left", fontweight="bold", pad=18)
            ax.set_xlabel("Ромб обозначает медиану")
            ax.spines[["top", "right", "left"]].set_visible(False)
            ax.grid(axis="x", alpha=0.17)
        if any(a.get_visible() for a in axes):
            fig.savefig(out / (name + ".png"), dpi=150)
        plt.close(fig)


if __name__ == "__main__":
    analyze(Path(sys.argv[1]))
