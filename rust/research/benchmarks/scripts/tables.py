#!/usr/bin/env python3
"""Markdown tables for research/benchmarks.md from the raw data.

usage: tables.py RAWDIR SECTION   (SECTION: startup|time|memory|cpu|docgen|er|lto|size|bloat|parity|headline)
"""
import csv, json, os, statistics, sys
from collections import Counter, OrderedDict

RAW, SEC = sys.argv[1], sys.argv[2]


def rows(n):
    p = os.path.join(RAW, n)
    return list(csv.DictReader(open(p))) if os.path.exists(p) else []


S = OrderedDict((r["case"], r) for r in rows("summary.csv"))
L = OrderedDict((r["case"], r) for r in rows("summary_lto.csv"))
f = lambda x: float(x) if x not in ("", None, "None") else None


def t(ms):
    ms = f(ms) if isinstance(ms, str) else ms
    if ms is None:
        return "-"
    if ms >= 10000:
        return f"{ms/1000:.1f} s"
    if ms >= 1000:
        return f"{ms/1000:.2f} s"
    return f"{ms:.1f} ms" if ms >= 10 else f"{ms:.2f} ms"


MANUAL = {(r["case"], r["binary"]): r for r in rows("manual.csv")}


def spread(r, b):
    if r.get(b + "_med_ms") in ("nan", "", None) or (f(r[b + "_med_ms"]) != f(r[b + "_med_ms"])):
        m = MANUAL.get((r["case"], b))
        return f"{m['wall_s']} s (1 run, see note)" if m else "-"
    return f"{t(r[b+'_med_ms'])} ({t(r[b+'_min_ms'])} - {t(r[b+'_max_ms'])})"


def ratio(x):
    x = f(x) if isinstance(x, str) else x
    return "-" if x is None or x != x else f"**{x:.2f}**"


def table(head, body):
    out = ["| " + " | ".join(head) + " |", "|" + "|".join("---" for _ in head) + "|"]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in body]
    return "\n".join(out)


def time_table(cases):
    body = []
    for c in cases:
        if c not in S:
            continue
        r = S[c]
        body.append([f"`{c}`", r["n"], spread(r, "go"), spread(r, "rust"), ratio(r["time_ratio"])])
    return table(["case", "runs", "Go median (min - max)", "Rust median (min - max)", "Rust/Go"], body)


def group_of(c):
    return c.split(".")[0]


if SEC == "startup":
    body = []
    for name in ("version", "help"):
        r = S.get(f"startup.{name}")
        if r:
            body.append([f"warm `{'--help' if name == 'help' else 'version'}`", r["n"], spread(r, "go"), spread(r, "rust"), ratio(r["time_ratio"])])
    for name in ("version", "help"):
        p = os.path.join(RAW, f"hf_cold_{name}.json")
        if os.path.exists(p):
            d = json.load(open(p))
            v = {}
            for r in d["results"]:
                ts = [m["time_wall_clock"]["value"] * 1000 for m in r["measurements"]]
                v[r.get("name", r["command"])] = (statistics.median(ts), min(ts), max(ts), len(ts),
                                                  statistics.median(m["memory_peak_resident"]["value"] / 2**20 for m in r["measurements"]))
            g, ru = v["go"], v["rust"]
            body.append([f"cold `{'--help' if name == 'help' else 'version'}`", g[3], f"{t(g[0])} ({t(g[1])} - {t(g[2])})",
                         f"{t(ru[0])} ({t(ru[1])} - {t(ru[2])})", ratio(ru[0] / g[0])])
    print(table(["startup", "runs", "Go median (min - max)", "Rust median (min - max)", "Rust/Go"], body))

elif SEC == "time":
    groups = OrderedDict()
    for c in S:
        if c.startswith("startup"):
            continue
        groups.setdefault(group_of(c), []).append(c)
    for g, cs in groups.items():
        print(f"\n#### {g}\n")
        print(time_table(cs))

elif SEC in ("memory", "cpu"):
    body = []
    for c, r in S.items():
        if r["go_rss_mb"] in ("", None):
            continue
        if SEC == "memory":
            body.append([f"`{c}`", r["n"], f"{f(r['go_rss_mb']):.0f} ({f(r['go_rss_min']):.0f} - {f(r['go_rss_max']):.0f})",
                         f"{f(r['rust_rss_mb']):.0f} ({f(r['rust_rss_min']):.0f} - {f(r['rust_rss_max']):.0f})", ratio(r["rss_ratio"])])
        else:
            body.append([f"`{c}`", r["n"], f"{f(r['go_cpu_s']):.3f} ({f(r['go_user_s']):.3f} + {f(r['go_sys_s']):.3f})",
                         f"{f(r['rust_cpu_s']):.3f} ({f(r['rust_user_s']):.3f} + {f(r['rust_sys_s']):.3f})", ratio(r["cpu_ratio"]),
                         f"{f(r['go_util'])*100:.0f}%", f"{f(r['rust_util'])*100:.0f}%"])
    if SEC == "memory":
        print(table(["case", "runs", "Go max RSS MB, median (min - max)", "Rust max RSS MB, median (min - max)", "Rust/Go"], body))
    else:
        print(table(["case", "runs", "Go CPU s (user + sys)", "Rust CPU s (user + sys)", "Rust/Go", "Go CPU/wall", "Rust CPU/wall"], body))

elif SEC == "docgen":
    body = []
    for kind in ("doc-noer", "doc-mermaid", "doc-svg", "doc-png"):
        for src in ("json", "postgres"):
            for size in ("small", "medium", "large"):
                c = f"{size}-{src}.{kind}"
                if c in S:
                    r = S[c]
                    body.append([kind, size, src, r["n"], spread(r, "go"), spread(r, "rust"), ratio(r["time_ratio"]),
                                 f"{f(r['go_rss_mb']):.0f} / {f(r['rust_rss_mb']):.0f}"])
    print(table(["doc", "schema", "source", "runs", "Go median (min - max)", "Rust median (min - max)", "Rust/Go", "max RSS MB Go / Rust"], body))

elif SEC == "er":
    body = []
    for c, r in S.items():
        if ".er-" in c:
            body.append([f"`{c}`", r["n"], spread(r, "go"), spread(r, "rust"), ratio(r["time_ratio"]),
                         f"{f(r['go_rss_mb']):.0f} / {f(r['rust_rss_mb']):.0f}"])
    print(table(["case", "runs", "Go median (min - max)", "Rust median (min - max)", "Rust/Go", "max RSS MB Go / Rust"], body))

elif SEC == "lto":
    body = []
    for c, r in L.items():
        body.append([f"`{c}`", r["n"], spread(r, "go"), spread(r, "rust"), spread(r, "rust-lto"),
                     ratio(r["lto_vs_rust"]), ratio(r["lto_vs_go"]),
                     f"{f(r['rust_rss_mb']):.0f} / {f(r['rust-lto_rss_mb']):.0f}"])
    print(table(["case", "runs", "Go", "Rust release", "Rust LTO", "LTO/release", "LTO/Go", "max RSS MB release / LTO"], body))

elif SEC == "size":
    body = []
    for r in rows("sizes.csv"):
        body.append([r["build"], f"{int(r['file_bytes'])/1e6:.1f}", f"{int(r['strip_all_bytes'])/1e6:.1f}",
                     f"{int(r['gzip9_bytes'])/1e6:.1f}", r["notes"]])
    print(table(["build", "file MB", "after `strip --strip-all` MB", "gzip -9 MB", "notes"], body))

elif SEC == "bloat":
    d = json.load(open(os.path.join(RAW, "cargo-bloat-crates.json")))
    body = [[i + 1, f"`{c['name']}`", f"{c['size']/1e6:.2f}", f"{c['size']/d['text-section-size']*100:.1f}%"] for i, c in enumerate(d["crates"])]
    print(table(["#", "crate", ".text MB", "share of .text"], body))

elif SEC == "parity":
    pr = OrderedDict()
    for r in rows("parity.csv"):
        pr[r["case"]] = r  # last verdict wins (re-checks)
    cnt = Counter(r["verdict"] for r in pr.values())
    print(table(["verdict", "cases"], [[k, v] for k, v in cnt.most_common()]))
    kinds = Counter()
    for r in pr.values():
        for a in filter(None, r["approved"].split("; ")):
            kinds["ER images (ADR-009/013)" if "ER image" in a else ("xlsx bytes (ADR-028)" if "xlsx" in a else "Go map order (ADR-026 D8)")] += 1
    print()
    print(table(["approved deviation", "cases"], [[k, v] for k, v in kinds.most_common()]))
    other = [r for r in pr.values() if r["verdict"] not in ("identical", "approved-deviation")]
    if other:
        print()
        print(table(["case", "verdict", "notes"], [[f"`{r['case']}`", r["verdict"], r["notes"] or r["approved"]] for r in other]))
