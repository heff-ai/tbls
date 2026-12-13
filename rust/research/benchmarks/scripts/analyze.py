#!/usr/bin/env python3
"""Summarise raw/hf_*.json (hyperfine) and raw/rusage*.csv into raw/summary.csv and markdown tables.

usage: analyze.py RAWDIR > tables.md
"""
import csv, glob, json, os, statistics, sys
from collections import defaultdict

RAW = sys.argv[1]


def q(xs, p):
    xs = sorted(xs)
    if len(xs) == 1:
        return xs[0]
    k = (len(xs) - 1) * p
    f = int(k)
    c = min(f + 1, len(xs) - 1)
    return xs[f] + (xs[c] - xs[f]) * (k - f)


def load_hf(tag=""):
    out = {}
    for p in sorted(glob.glob(f"{RAW}/hf{tag}_*.json")):
        cid = os.path.basename(p)[len(f"hf{tag}_"):-5]
        if tag == "" and cid.startswith(("lto_", "cold_")):
            continue
        try:
            d = json.load(open(p))
        except ValueError:
            continue  # failed or in-progress hyperfine run
        for r in d["results"]:
            t = [m["time_wall_clock"]["value"] for m in r["measurements"]]
            out[(cid, r.get("name", r["command"]))] = dict(n=len(t), median=statistics.median(t), min=min(t), max=max(t),
                                            q1=q(t, .25), q3=q(t, .75))
    return out


def load_ru(name):
    out = defaultdict(list)
    p = f"{RAW}/{name}"
    if not os.path.exists(p):
        return {}
    for row in csv.DictReader(open(p)):
        out[(row["case"], row["binary"])].append(row)
    res = {}
    for k, rows in out.items():
        wall = [float(r["wall_s"]) for r in rows]
        cpu = [float(r["user_s"]) + float(r["sys_s"]) for r in rows]
        rss = [int(r["maxrss_kb"]) / 1024 for r in rows]
        util = [c / w for c, w in zip(cpu, wall) if w > 0]
        res[k] = dict(n=len(rows), rss=statistics.median(rss), rss_min=min(rss), rss_max=max(rss),
                      cpu=statistics.median(cpu), cpu_min=min(cpu), cpu_max=max(cpu),
                      user=statistics.median(float(r["user_s"]) for r in rows),
                      sys=statistics.median(float(r["sys_s"]) for r in rows),
                      util=statistics.median(util))
    return res


def ms(x):
    return f"{x*1000:.1f}" if x < 10 else f"{x*1000:.0f}"


def main():
    hf, ru = load_hf(), load_ru("rusage.csv")
    cases = sorted({c for c, _ in hf}, key=lambda c: (order(c), c))
    rows = []
    for c in cases:
        g, r = hf.get((c, "go")), hf.get((c, "rust"))
        if not r:
            continue
        if not g:  # Rust-only case (Go far too slow, see manual.csv)
            g = dict(n=r["n"], median=float("nan"), min=float("nan"), max=float("nan"), q1=float("nan"), q3=float("nan"))
        rg, rr = ru.get((c, "go"), {}), ru.get((c, "rust"), {})
        rows.append(dict(case=c, n=g["n"],
                         go_med_ms=g["median"] * 1e3, go_min_ms=g["min"] * 1e3, go_max_ms=g["max"] * 1e3,
                         go_q1_ms=g["q1"] * 1e3, go_q3_ms=g["q3"] * 1e3,
                         rust_med_ms=r["median"] * 1e3, rust_min_ms=r["min"] * 1e3, rust_max_ms=r["max"] * 1e3,
                         rust_q1_ms=r["q1"] * 1e3, rust_q3_ms=r["q3"] * 1e3,
                         time_ratio=r["median"] / g["median"],
                         ru_n=rg.get("n", 0),
                         go_rss_mb=rg.get("rss"), rust_rss_mb=rr.get("rss"),
                         go_rss_min=rg.get("rss_min"), go_rss_max=rg.get("rss_max"),
                         rust_rss_min=rr.get("rss_min"), rust_rss_max=rr.get("rss_max"),
                         rss_ratio=(rr["rss"] / rg["rss"]) if rg and rr else None,
                         go_cpu_s=rg.get("cpu"), rust_cpu_s=rr.get("cpu"),
                         go_cpu_min=rg.get("cpu_min"), go_cpu_max=rg.get("cpu_max"),
                         rust_cpu_min=rr.get("cpu_min"), rust_cpu_max=rr.get("cpu_max"),
                         go_user_s=rg.get("user"), go_sys_s=rg.get("sys"), rust_user_s=rr.get("user"), rust_sys_s=rr.get("sys"),
                         cpu_ratio=(rr["cpu"] / rg["cpu"]) if rg and rr and rg["cpu"] > 0 else None,
                         go_util=rg.get("util"), rust_util=rr.get("util")))
    with open(f"{RAW}/summary.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        for r in rows:
            w.writerow({k: (f"{v:.4f}" if isinstance(v, float) else v) for k, v in r.items()})
    # LTO
    hl, rl = load_hf("_lto"), load_ru("rusage_lto.csv")
    lrows = []
    for c in sorted({c for c, _ in hl}, key=lambda c: (order(c), c)):
        d = dict(case=c, n=hl[(c, "go")]["n"])
        for b in ("go", "rust", "rust-lto"):
            h = hl[(c, b)]
            d[f"{b}_med_ms"] = h["median"] * 1e3
            d[f"{b}_min_ms"] = h["min"] * 1e3
            d[f"{b}_max_ms"] = h["max"] * 1e3
            d[f"{b}_rss_mb"] = rl.get((c, b), {}).get("rss")
            d[f"{b}_cpu_s"] = rl.get((c, b), {}).get("cpu")
        d["lto_vs_rust"] = d["rust-lto_med_ms"] / d["rust_med_ms"]
        d["lto_vs_go"] = d["rust-lto_med_ms"] / d["go_med_ms"]
        lrows.append(d)
    if lrows:
        with open(f"{RAW}/summary_lto.csv", "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(lrows[0].keys()))
            w.writeheader()
            for r in lrows:
                w.writerow({k: (f"{v:.4f}" if isinstance(v, float) else v) for k, v in r.items()})


ORDER = ["startup", "small-json", "small-postgres", "small-mysql", "small-sqlite", "small-mssql", "small-clickhouse",
         "small-mongo", "small-dynamodb", "medium-json", "medium-postgres", "large-json", "large-postgres"]


sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bench  # noqa: E402  (case definition order)
CASE_ORDER = {c["id"]: i for i, c in enumerate(bench.all_cases())}


def order(c):
    return CASE_ORDER.get(c, 10**6)


if __name__ == "__main__":
    main()
