"""LaTeX rows for the supplement from out/, both rules. usage: make_table.py OUTDIR"""
import json, pathlib, sys
import read_verdict as R
NAMES = dict(second="Second clean forest", random="Random rows removed", isolation="Isolation forest", spectral="Spectral signatures", spectre="SPECTRE",
             severi="Clustering of Severi et al.", bcr="Detector of Ma et al.", bachl="Pruning of Bachl et al., by rule")
def rng(v): a, b = f"{min(v):+.4f}", f"{max(v):+.4f}"; a, b = [("0.0000" if x in ("+0.0000", "-0.0000") else x) for x in (a, b)]; return f"${a}$" if a == b else f"${a}$ to ${b}$"
root = pathlib.Path(sys.argv[1])
for ds, title in (("unsw", "UNSW-NB15"), ("cic", "CIC-IDS-2017")):
    d = {s: {r["arm"]: r for r in map(json.loads, (root / f"{ds}_{s}.jsonl").read_text().splitlines())} for s in R.SEEDS}
    for rule, rt in (("1pc", "strict rule"), ("half", "threshold of 0.5")):
        print(f"\\multicolumn{{4}}{{@{{}}l}}{{\\emph{{{title}, {rt}}}}} \\\\")
        for a in R.ARMS:
            g = [R.gap(v["undefended"][rule], v[a][rule]) for v in d.values()]
            print(f"{NAMES[a]} & {rng([x['loss_carriers'] for x in g])} & {rng([x['loss_all'] for x in g])} & {rng([x['extra_fa'] for x in g])} \\\\")
