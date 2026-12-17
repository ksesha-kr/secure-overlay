import csv, json, math, statistics, sys
from pathlib import Path


def summarize(run):
    phases = ["first"] + ["baseline"] * 5 + ["delay_2ms"] * 5
    samples = run["samples"]
    if run["mode"] != "netem" or [s["phase"] for s in samples] != phases:
        raise ValueError("Expected first, five baseline and five delay_2ms samples")
    if len({s["id"] for s in samples}) != len(samples):
        raise ValueError("Duplicate message ID")
    if any(not math.isfinite(s["ms"]) or s["ms"] <= 0 for s in samples):
        raise ValueError("Invalid duration")
    rows = []
    for phase in dict.fromkeys(phases):
        values = [s["ms"] for s in samples if s["phase"] == phase]
        rows.append(
            [
                phase,
                len(values),
                min(values),
                statistics.median(values),
                statistics.mean(values),
                max(values),
            ]
        )
    return rows


def analyze(root):
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    run = json.loads((root / "lab.json").read_text())
    rows = summarize(run)
    with (root / "summary.csv").open("w", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow(["phase", "n", "min_ms", "median_ms", "mean_ms", "max_ms"])
        writer.writerows(rows)
    fig, ax = plt.subplots(figsize=(8, 4.2), layout="constrained")
    for row, label, color in zip(
        rows[1:], ["Без задержки", "netem +2 мс"], ["#12675f", "#a54419"]
    ):
        y = [s["ms"] for s in run["samples"] if s["phase"] == row[0]]
        ax.plot(
            range(1, 6),
            y,
            "o-",
            color=color,
            lw=2,
            markersize=7,
            label=f"{label}   ·   среднее {row[4]:.2f} мс",
        )
    ax.set(
        xticks=range(1, 6),
        ylim=(0, 65),
        xlabel="Номер сообщения внутри серии",
        ylabel="Время доставки с подтверждением, мс",
    )
    ax.set_title(
        "Доставка по туннелю через три ретранслятора", loc="left", pad=15, weight="bold"
    )
    ax.grid(axis="y", alpha=0.2)
    ax.spines[["top", "right"]].set_visible(False)
    ax.legend(loc="center", frameon=False)
    fig.savefig(root / "delay.png", dpi=150)
    plt.close(fig)
    print(
        f"Mean change: {rows[2][4] - rows[1][4]:.3f} ms, ratio {rows[2][4] / rows[1][4]:.3f}"
    )


if __name__ == "__main__":
    analyze(Path(sys.argv[1] if len(sys.argv) > 1 else "results/netem"))
