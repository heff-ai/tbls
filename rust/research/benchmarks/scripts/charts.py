#!/usr/bin/env python3
"""Draw the benchmark charts as standalone SVG files (no dependencies).

usage: charts.py RAWDIR OUTDIR
Reads RAWDIR/summary.csv, summary_lto.csv, startup.csv, sizes.csv, cargo-bloat-crates.json.
"""
import csv, json, math, os, sys
from html import escape

RAW, OUT = sys.argv[1], sys.argv[2]
os.makedirs(OUT, exist_ok=True)
# reference categorical palette (light / dark), fixed order: Go, Rust, Rust LTO
COL = {"Go": ("#257de0", "#338ced"), "Rust": ("#f47230", "#e76624"), "Rust LTO": ("#00b894", "#00a888")}
STYLE = """<style>
  .bg{fill:#ffffff} .t{fill:#191919;font:13px sans-serif} .s{fill:#666666;font:11px sans-serif}
  .h{fill:#191919;font:bold 15px sans-serif} .g{stroke:#e5e5e5;stroke-width:1} .ax{stroke:#999999;stroke-width:1}
  .ref{stroke:#666666;stroke-width:1.5;stroke-dasharray:4 3}
  %s
  @media (prefers-color-scheme: dark){ .bg{fill:#191919} .t,.h{fill:#efefef} .s{fill:#9c9c9c} .g{stroke:#333333} %s }
</style>"""


def series_css():
    light = " ".join(f".c{i}{{fill:{c[0]}}}" for i, c in enumerate(COL.values()))
    dark = " ".join(f".c{i}{{fill:{c[1]}}}" for i, c in enumerate(COL.values()))
    return STYLE % (light, dark)


def fmt(v, unit):
    if unit == "ms":
        return f"{v/1000:.2f} s" if v >= 1000 else (f"{v:.1f} ms" if v >= 10 else f"{v:.2f} ms")
    if unit == "MB":
        return f"{v:.0f} MB" if v >= 10 else f"{v:.1f} MB"
    if unit == "x":
        return f"{v:.2f}x"
    if unit == "s":
        return f"{v:.2f} s" if v < 100 else f"{v:.0f} s"
    return f"{v:g}"


def hbar(fname, title, subtitle, cats, series, unit, log=False, ref=None, single=False, left=250, na=None):
    """cats: list of labels; series: dict name -> list of values (None allowed).
    single: one value per category (bars centred); na: label drawn where a category has no value."""
    names = list(series)
    bh, gap = 9, 2
    group_h = (bh + 12) if single else len(names) * (bh + gap) + 10
    right, top = 110, 70
    width = 900
    plot_w = width - left - right
    height = top + group_h * len(cats) + 40
    vals = [v for s in series.values() for v in s if v]
    vmax = max(vals + ([ref] if ref else []))
    vmin = min(vals + ([ref] if ref else []))
    if log:
        lo = 10 ** math.floor(math.log10(vmin))
        hi = 10 ** math.ceil(math.log10(vmax))
        X = lambda v: left + plot_w * (math.log10(v) - math.log10(lo)) / (math.log10(hi) - math.log10(lo))
        ticks = [10 ** e for e in range(int(math.log10(lo)), int(math.log10(hi)) + 1)]
        x0 = left
    else:
        hi = vmax * 1.05
        X = lambda v: left + plot_w * v / hi
        step = 10 ** math.floor(math.log10(hi / 5))
        for m in (1, 2, 5, 10):
            if hi / (step * m) <= 6:
                step *= m
                break
        ticks = [i * step for i in range(int(hi / step) + 1)]
        x0 = left
    o = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" role="img" aria-label="{escape(title)}">',
         series_css(), f'<rect class="bg" width="{width}" height="{height}"/>',
         f'<text class="h" x="16" y="24">{escape(title)}</text>', f'<text class="s" x="16" y="42">{escape(subtitle)}</text>']
    # legend
    lx = left
    for i, n in enumerate(names):
        ci = list(COL).index(n)
        o.append(f'<rect class="c{ci}" x="{lx}" y="52" width="10" height="10" rx="2"/><text class="t" x="{lx+14}" y="61">{escape(n)}</text>')
        lx += 20 + 8 * len(n) + 20
    for t in ticks:
        x = X(t)
        o.append(f'<line class="g" x1="{x:.1f}" y1="{top-4}" x2="{x:.1f}" y2="{height-34}"/>')
        o.append(f'<text class="s" x="{x:.1f}" y="{height-20}" text-anchor="middle">{escape(fmt(t, unit))}</text>')
    if ref:
        o.append(f'<line class="ref" x1="{X(ref):.1f}" y1="{top-4}" x2="{X(ref):.1f}" y2="{height-34}"/>')
    for gi, c in enumerate(cats):
        y = top + gi * group_h
        o.append(f'<text class="t" x="{left-8}" y="{y + group_h/2:.1f}" text-anchor="end" dominant-baseline="middle">{escape(c)}</text>')
        if na and all(series[n][gi] is None for n in names):
            o.append(f'<text class="s" x="{left + 6}" y="{y + group_h/2 + 4:.1f}">{escape(na)}</text>')
        for si, n in enumerate(names):
            v = series[n][gi]
            if v is None:
                continue
            ci = list(COL).index(n)
            yy = (y + (group_h - bh) / 2) if single else (y + si * (bh + gap) + 4)
            xa, xb = x0, X(v)
            if ref and unit == "x":
                xa, xb = min(X(ref), X(v)), max(X(ref), X(v))
            w = max(xb - xa, 1.5)
            o.append(f'<rect class="c{ci}" x="{xa:.1f}" y="{yy:.1f}" width="{w:.1f}" height="{bh}" rx="2"><title>{escape(c)} - {escape(n)}: {escape(fmt(v, unit))}</title></rect>')
            o.append(f'<text class="s" x="{max(xb, X(ref) if ref and unit=="x" else xb) + 4:.1f}" y="{yy + bh - 1:.1f}">{escape(fmt(v, unit))}</text>')
    o.append(f'<line class="ax" x1="{left}" y1="{top-4}" x2="{left}" y2="{height-34}"/>')
    o.append("</svg>")
    open(os.path.join(OUT, fname), "w").write("\n".join(o))


def rows(name):
    p = os.path.join(RAW, name)
    return list(csv.DictReader(open(p))) if os.path.exists(p) else []


def f(x):
    v = float(x) if x not in (None, "", "None") else None
    return None if v is None or v != v else v


def main():
    S = {r["case"]: r for r in rows("summary.csv")}
    L = {r["case"]: r for r in rows("summary_lto.csv")}

    def pick(cases, key_go, key_rust):
        cs = [c for c in cases if c in S]
        return cs, {"Go": [f(S[c][key_go]) for c in cs], "Rust": [f(S[c][key_rust]) for c in cs]}

    # 1 startup (warm from summary, cold from startup.csv)
    st = rows("startup.csv")
    if st:
        cats = [r["label"] for r in st]
        hbar("startup.svg", "Startup time (median)", "tbls version / --help; cold = binary evicted from the page cache before every run",
             cats, {"Go": [f(r["go_med_ms"]) for r in st], "Rust": [f(r["rust_med_ms"]) for r in st]}, "ms", log=True)
    # 2 ratios
    for tag, groups, title in [("small", ("small-",), "small schema"), ("medium_large", ("medium-", "large-"), "medium (~200 tables) and very large (~5,000 tables) schemas")]:
        cs = [c for c in S if c.startswith(groups)]
        if cs:
            hbar(f"time_ratio_{tag}.svg", f"Execution time, Rust / Go (median wall time) - {title}",
                 "below 1.00 = Rust faster, above = Rust slower (dashed line = parity; log scale)",
                 cs, {"Rust": [f(S[c]["time_ratio"]) for c in cs]}, "x", log=True, ref=1.0, single=True,
                 na="Go not timed (single run > 11 min, see table)")
    # 3 doc generation by schema size
    docs = [c for c in ["small-json.doc-noer", "medium-json.doc-noer", "large-json.doc-noer", "small-json.doc-svg",
                        "medium-json.doc-svg", "large-json.doc-svg", "small-json.doc-png", "medium-json.doc-png",
                        "small-postgres.doc-svg", "medium-postgres.doc-svg", "large-postgres.doc-noer"]]
    cs, ser = pick(docs, "go_med_ms", "rust_med_ms")
    hbar("docgen.svg", "tbls doc: median wall time by schema size", "json:// unless named; svg/png = with ER images; log scale",
         cs, ser, "ms", log=True)
    # 4 ER rendering
    er = [c for c in S if ".er-" in c]
    cs, ser = pick(er, "go_med_ms", "rust_med_ms")
    hbar("er.svg", "ER diagram rendering (tbls out -t svg/png/jpg): median wall time",
         "er-schema = whole schema, er-table = one table with its related tables; log scale", cs, ser, "ms", log=True)
    # 5 peak memory
    mem = [c for c in S if c.startswith(("small-json.", "medium-json.", "large-json.", "small-postgres.", "large-postgres."))
           and c.split(".")[1] in ("doc-svg", "doc-noer", "out-json", "out-xlsx", "lint", "er-schema-svg", "er-schema-png", "er-table-svg")]
    cs, ser = pick(mem, "go_rss_mb", "rust_rss_mb")
    hbar("memory.svg", "Peak memory (max RSS, median of runs)", "getrusage ru_maxrss as measured by hyperfine; log scale",
         cs, ser, "MB", log=True)
    # 6 CPU
    cs, ser = pick(mem, "go_cpu_s", "rust_cpu_s")
    ser = {k: [max(v, 0.001) if v is not None else None for v in vs] for k, vs in ser.items()}
    hbar("cpu.svg", "CPU time (user + sys, median of runs)", "log scale", cs, ser, "s", log=True)
    # 7 sizes
    sz = rows("sizes.csv")
    if sz:
        labels = {"go-release": "Go release (shipped, -s -w)", "go-unstripped": "Go without -s -w",
                  "rust-release": "Rust release (shipped, strip=symbols)", "rust-release-unstripped": "Rust release, not stripped",
                  "rust-lto-fat": "Rust lto=fat, cgu=1, strip"}
        cats = [labels[r["build"]] for r in sz] + [labels[r["build"]] + " (gzip -9)" for r in sz if r["build"] in ("go-release", "rust-release", "rust-lto-fat")]
        vals = [int(r["file_bytes"]) / 1e6 for r in sz] + [int(r["gzip9_bytes"]) / 1e6 for r in sz if r["build"] in ("go-release", "rust-release", "rust-lto-fat")]
        colour = lambda lab: "Go" if lab.startswith("Go") else ("Rust LTO" if "lto" in lab else "Rust")
        ser = {n: [v if colour(c) == n else None for c, v in zip(cats, vals)] for n in ("Go", "Rust", "Rust LTO")}
        hbar("binary_size.svg", "Binary size (linux/amd64)", "file size in MB (10^6 bytes)", cats, ser, "MB", single=True, left=330)
    # 8 LTO
    if L:
        cs = list(L)
        hbar("lto.svg", "Rust release vs Rust lto=fat/codegen-units=1 vs Go (median wall time)", "log scale", cs,
             {"Go": [f(L[c]["go_med_ms"]) for c in cs], "Rust": [f(L[c]["rust_med_ms"]) for c in cs],
              "Rust LTO": [f(L[c]["rust-lto_med_ms"]) for c in cs]}, "ms", log=True)
    # 9 bloat
    bl = os.path.join(RAW, "cargo-bloat-crates.json")
    if os.path.exists(bl):
        d = json.load(open(bl))
        cs = [c["name"] for c in d["crates"]][:20]
        hbar("cargo_bloat.svg", "cargo bloat --release --crates: top 20 crates (.text bytes)",
             f"unstripped release build; .text section {d['text-section-size']/1e6:.1f} MB, file {d['file-size']/1e6:.1f} MB",
             cs, {"Rust": [c["size"] / 1e6 for c in d["crates"][:20]]}, "MB", single=True)


if __name__ == "__main__":
    main()
