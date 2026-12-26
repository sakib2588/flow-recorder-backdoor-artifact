"""Do the rebuilt models give the paper's numbers? Reads stored and rebuilt result rows. usage: compare_numbers.py NAME EDIT,EDIT STORED.jsonl[,MORE] REBUILT.jsonl MODEL SEED,SEED"""
import json, sys

def rows(paths, model): return {(r["seed"], r["poison"], r["rate"], r["rule"]): r for p in paths.split(",") for r in map(json.loads, open(p)) if r["model"] == model}
def added(q, s, e, rule):
    a = lambda k, rate: q[s, k, rate, rule]["accepted_all"][e]; ref = [a(k, r) for k, r in (("twin", 0.0), ("none", 0.01)) if (s, k, r, rule) in q]; assert len(ref) == 2, (s, "reference model missing"); return a(e, 0.01) - max(ref)

def compare(name, edits, old, new, model, seeds):
    o, n = rows(old, model), rows(new, model); out = []; worst = 0.0
    for e in edits.split(","):
        for rule in ("1pc", "half"):
            v = [(added(o, int(s), e, rule), added(n, int(s), e, rule)) for s in seeds.split(",")]; d = max(abs(x - y) for x, y in v); worst = max(worst, d)
            out.append(f"{name} {model} {e} {rule}: stored " + " ".join(f"{x:+.3f}" for x, _ in v) + " | rebuilt " + " ".join(f"{y:+.3f}" for _, y in v) + f" | largest difference {d:.6f}")
    return ("SAME" if worst <= 0.001 else "CLOSE" if worst <= 0.02 else "DIFFERENT"), out

if __name__ == "__main__": w, out = compare(*sys.argv[1:7]); print("\n".join(out)); print(sys.argv[1], sys.argv[5], "WORD:", w)
