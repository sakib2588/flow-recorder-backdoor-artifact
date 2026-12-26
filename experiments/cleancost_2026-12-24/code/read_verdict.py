"""Reads out/<set>_<seed>.jsonl by RULES.md. usage: read_verdict.py DIR [--part]   (--part prints what is there, without words)"""
import json, pathlib, sys
SEEDS = (5521, 3989, 8191); ARMS = "second random isolation spectral spectre severi bcr bachl".split()
LINES = ("loss_carriers", "loss_all", "extra_fa")
def gap(u, a): return {"loss_carriers": u["recall_carriers"] - a["recall_carriers"], "loss_all": u["recall_all"] - a["recall_all"], "extra_fa": a["fa"] - u["fa"]}
def word(rows):                                                                    # rows: one gap dict per seed
    broken = {l: [r[l] > 0.02 for r in rows] for l in LINES}
    if not any(any(b) for b in broken.values()): return "FREE"
    return "COSTLY" if any(all(b) for b in broken.values()) else "MIXED"
def bad_lines(d, rule):                                                            # lines a control breaks on any seed
    return [l for l in LINES if any(gap(d[s]["undefended"][rule], d[s][c][rule])[l] > 0.02 for s in d for c in ("second", "random"))]
def main(root, part):
    for ds in ("unsw", "cic"):
        d = {}
        for s in SEEDS:
            p = pathlib.Path(root) / f"{ds}_{s}.jsonl"
            if p.exists():
                rs = [json.loads(x) for x in p.read_text().splitlines() if x.strip()]
                assert all(r["seed"] == s and "smoke0" in r["config"] for r in rs), p
                assert len({r["arm"] for r in rs}) == len(rs), ("double arm", p); d[s] = {r["arm"]: r for r in rs}
        full = len(d) == 3 and all(set(ARMS) | {"undefended"} <= set(v) for v in d.values())
        if not full and not part: print(ds, "NOT COMPLETE", {s: sorted((set(ARMS) | {"undefended"}) - set(v)) for s, v in d.items()}); continue
        for rule in ("1pc", "half"):
            print(f"\n== {ds} {rule}: undefended", {s: [round(v["undefended"][rule][k], 4) for k in ("recall_carriers", "recall_all", "fa")] for s, v in d.items() if "undefended" in v})
            if full: print("   lines not readable:", bad_lines(d, rule) or "none")
            for a in ARMS:
                g = [gap(v["undefended"][rule], v[a][rule]) for v in d.values() if a in v]
                if not g: continue
                worst = {}
                for v in d.values():
                    if a in v:
                        for c, r in v["undefended"][rule]["per_class"].items(): worst[c] = max(worst.get(c, -1), r - v[a][rule]["per_class"][c])
                print(f"   {a:10}", (word(g) if full else "part"), " ".join(f"{l} {min(r[l] for r in g):+.4f}..{max(r[l] for r in g):+.4f}" for l in LINES), "| worst class", max(worst.items(), key=lambda t: t[1]) if worst else "")
if __name__ == "__main__": main(sys.argv[1], "--part" in sys.argv)
