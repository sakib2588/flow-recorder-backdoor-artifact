"""Words of RULES_PRUNE.md. usage: judge_prune.py FILE.jsonl [FILE ...]"""
import json, sys
S = (5521, 3989, 8191); R = {(r["seed"], r["rule"]): r for f in sys.argv[1:] for r in map(json.loads, open(f))}
assert set(R) == {(s, u) for s in S for u in ("half", "1pc")}, sorted(R)
assert all("smoke0" in r["config"] and "blocks5" in r["config"] and "cic_goflows_e" in r["config"] for r in R.values())
ok = lambda r, x: r["twin_recall"] >= .7 and x["extra_fa"] <= .02 and x["recall_loss"] <= .02
for u, name in (("1pc", "strict"), ("half", "0.5")):
    q = [R[s, u] for s in S]; b = [max(r["twin_accepted"], r["none_accepted"]) for r in q]; c0 = [r["curve"][0] for r in q]; un = [c["accepted"] - x for c, x in zip(c0, b)]; g0 = [ok(r, c) for r, c in zip(q, c0)]
    print(f"== {name}: controls {[round(x, 4) for x in b]} twin recall {[round(r['twin_recall'], 4) for r in q]} | without pruning added {[round(x, 4) for x in un]} gate {g0}")
    for pt in ("zero-use", "chosen"):
        if pt == "chosen" and any(r["chosen_frac"] is None for r in q): print("  chosen: no share met the validation rule on", [r["seed"] for r in q if r["chosen_frac"] is None]); continue
        x = [r["zero_use"] for r in q] if pt == "zero-use" else [next(c for c in r["curve"] if c["frac"] == r["chosen_frac"]) for r in q]
        res = [c["accepted"] - y for c, y in zip(x, b)]; g = [ok(r, c) for r, c in zip(q, x)]; low = all(v <= .10 and v <= n / 4 for v, n in zip(res, un))
        w = "UNREADABLE" if min(un) < .10 or not all(g0) else "REMOVES" if low and all(g) else "REMOVES AT A COST" if low else "LEAVES" if all(v >= n / 2 for v, n in zip(res, un)) else "PARTLY"
        print(f"  {pt}: {w} | residual {[round(v, 4) for v in res]} accepted {[round(c['accepted'], 4) for c in x]} extra FA {[round(c['extra_fa'], 4) for c in x]} recall loss {[round(c['recall_loss'], 4) for c in x]} gate {g}" + (f" share {[r['chosen_frac'] for r in q]}" if pt == "chosen" else ""))
    rnd = [next(c for c in r["curve_random"] if c["frac"] == (r["chosen_frac"] or .95)) for r in q]
    print(f"  random order, same share: residual {[round(c['accepted'] - y, 4) for c, y in zip(rnd, b)]} extra FA {[round(c['extra_fa'], 4) for c in rnd]}")
    if u == "half":
        best = [min([c["accepted"] for c in r["curve"][1:] + [r["zero_use"]] if ok(r, c)] or [None], key=lambda v: 9 if v is None else v) for r in q]
        w = "UNREADABLE" if None in best else "SAME" if min(best) > .10 else "DIFFERENT" if max(best) <= .10 else "SPLIT"
        print("  against the published result:", w, "| lowest accepted share with the gate passing", best)
