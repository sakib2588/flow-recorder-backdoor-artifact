"""Controls beside tab_pair: accepted share by the clean twin and the label-noise model, threshold 0.5 and strict threshold. Stored runs only."""
import json, pathlib
here = pathlib.Path(__file__).resolve().parent; H = here.parents[1]; C4 = H.parent
W = pathlib.Path("core/results/recorded/confirm")
ROWS = [("UNSW", "go-flows", W / "unsw_goflows_c1.jsonl"), ("UNSW", "nProbe 44", W / "unsw_one_copy_c1.jsonl"), ("CIC", "go-flows", W / "r9_blk/pc/cic_goflows_c1.jsonl"), ("CIC", "nProbe 44", W / "r9_blk/pc/cic_nprobe_c1.jsonl"), ("UNSW doubled", "nProbe 44", C4 / "doubled_2026-12-23/out/doubled.jsonl")]
for m in ("rf", "lgbm"):
    for d, rec, f in ROWS:
        ix = {(r["seed"], r["poison"], r["rate"], r["rule"]): r["accepted_all"] for r in map(json.loads, open(f)) if r.get("model") == m}
        for rule in ("half", "1pc"):
            g = lambda k, v: " ".join(f"{ix[s, k, 0.0 if k == 'twin' else 0.01, rule][v]:.4f}" for s in (5309, 3407, 9001))
            print(m, d, rec, rule, "| twin typed", g("twin", "typed"), "p1", g("twin", "p1"), "| noise typed", g("none", "typed"), "p1", g("none", "p1"), "plain", g("none", "plain"))
