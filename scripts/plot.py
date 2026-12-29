"""Draw docs/cwnd.png and docs/loss.png from the CSV files next to them."""
import csv, statistics as st
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"
INK, MUTED, GRID = "#191919", "#666666", "#e6e6e6"
plt.rcParams.update({"font.size": 11, "text.color": INK, "axes.labelcolor": MUTED,
                     "xtick.color": MUTED, "ytick.color": MUTED, "axes.edgecolor": GRID,
                     "axes.spines.top": False, "axes.spines.right": False, "axes.spines.left": False,
                     "axes.grid": True, "axes.axisbelow": True, "grid.color": GRID,
                     "lines.solid_capstyle": "round", "xtick.major.size": 0, "ytick.major.size": 0})

def title(ax, head, sub):
    ax.text(0, 1.16, head, transform=ax.transAxes, fontsize=14, weight="bold")
    ax.text(0, 1.09, sub, transform=ax.transAxes, color=MUTED)

rows = list(csv.DictReader(open("docs/cwnd.csv")))
t0 = float(rows[0]["time"])
t = [float(r["time"]) - t0 for r in rows]
cwnd = [int(r["cwnd"]) / 1000 for r in rows]
fig, ax = plt.subplots(figsize=(10, 4.6), dpi=160)
ax.plot(t, cwnd, color=BLUE, lw=2, label="congestion window")
known = [(a, int(r["ssthresh"]) / 1000) for a, r in zip(t, rows) if int(r["ssthresh"]) < 1 << 30]
ax.step(*zip(*known), where="post", color=ORANGE, lw=2, label="slow start threshold")
loss = [(a, c) for a, c, r in zip(t, cwnd, rows) if r["event"] == "fast-retransmit"]
ax.plot(*zip(*loss), "o", color=INK, ms=8, mec="white", mew=2, label="fast retransmit")
ax.set(xlabel="seconds since the connection opened", ylabel="kilobytes", ylim=(0, None), xlim=(0, max(t)))
ax.set_xticks(range(0, int(max(t)) + 1, 2))
ax.grid(axis="x", visible=False)
ax.annotate("slow start overshoots the queue and\nloses many packets at once; without SACK,\none is resent per round trip",
            (2.1, 330), (3.0, 285), color=MUTED, va="bottom")
ax.legend(loc="lower center", bbox_to_anchor=(0.5, -0.32), ncol=3, frameon=False)
title(ax, "Reno's sawtooth", "One download through a 20 Mbit/s bottleneck with a 60-packet queue and 20 ms of delay")
fig.savefig("docs/cwnd.png", bbox_inches="tight", facecolor="white")

rows = list(csv.DictReader(open("docs/loss.csv")))
fig, ax = plt.subplots(figsize=(8, 4.8), dpi=160)
names = {"tapstack": ("tapstack", BLUE, "o"), "linux-reno": ("Linux Reno, same features", ORANGE, "s"),
         "linux-reno-sack": ("Linux Reno with SACK and timestamps", AQUA, "^")}
print("| loss | " + " | ".join(n for n, *_ in names.values()) + " |")
losses = sorted({float(r["loss_percent"]) for r in rows})
get = lambda s, l: [float(r["mbit_per_s"]) for r in rows if r["stack"] == s and float(r["loss_percent"]) == l]
for key, (name, color, mark) in names.items():
    ax.plot(losses, [st.mean(get(key, l)) for l in losses], color=color, lw=2, marker=mark, ms=8,
            mec="white", mew=1.5, label=name)
for l in losses:
    print(f"| {l:g}% | " + " | ".join(f"{st.mean(get(k, l)):.1f} ({min(get(k, l)):.1f}-{max(get(k, l)):.1f})" for k in names) + " |")
ax.set(xscale="log", yscale="log", xlabel="packets lost", ylabel="Mbit/s")
ax.set_xticks(losses, [f"{l:g}%" for l in losses]); ax.set_yticks([2, 5, 10, 20, 30], ["2", "5", "10", "20", "30"])
ax.minorticks_off()
ax.legend(frameon=False, loc="lower left")
title(ax, "Goodput under random loss", "20 ms round trip, mean of three 8-second downloads, both axes logarithmic")
fig.savefig("docs/loss.png", bbox_inches="tight", facecolor="white")
