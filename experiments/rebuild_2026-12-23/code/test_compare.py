import json, os, pathlib, sys, tempfile, numpy as np; sys.path.insert(0, str(pathlib.Path(__file__).parent)); import compare_tables as t, compare_numbers as c
d = pathlib.Path(tempfile.mkdtemp()); rng = np.random.default_rng(1); base = dict(X=rng.random((5000, 4)).astype(np.float32), y=rng.integers(0, 2, 5000), cols=np.array(list("abcd")), names=np.array(["A", "Benign"]), day=np.ones(5000), carrier=np.zeros(5000, bool))
def s(n, **k): q = {a: b.copy() for a, b in base.items()}; q.update(k); np.savez(d / n, **q); return d / n
a = s("a.npz"); X = base["X"].copy(); X[7, 2] += 1; X2 = base["X"].copy(); X2[:50] += 1; y = base["y"].copy(); y[3] ^= 1; N = base["X"].copy(); N[5, 1] = np.nan
assert t.compare(a, s("b.npz"))[0] == "IDENTICAL"; assert t.compare(a, s("c.npz", X=X))[0] == "NEAR"; assert t.compare(a, s("d.npz", X=X2))[0] == "DIFFERENT"; assert t.compare(a, s("e.npz", y=y))[0] == "DIFFERENT"
assert t.compare(a, s("f.npz", X=base["X"][:-1]))[0] == "DIFFERENT"; assert t.compare(s("g.npz", X=N), s("h.npz", X=N))[0] == "IDENTICAL"; q = dict(base); q.pop("day"); np.savez(d / "i.npz", **q); assert t.compare(a, d / "i.npz")[0] == "DIFFERENT"
Z = base["X"].copy(); Z[:3] += 1; ti = np.arange(5000.0); t2 = ti.copy(); t2[4000:4003] += 1; assert t.compare(s("j.npz", time=ti), s("k.npz", X=Z, time=t2))[0] == "DIFFERENT", "3 rows in one array and 3 others in another are 6 of 5,000, over 0.1 percent"
assert t.compare(s("j.npz", time=ti), s("l.npz", time=t2))[0] == "NEAR"
def w(n, v, noise=0.0, shift=0.0): 
    with open(d / n, "w") as f:
        for rule in ("1pc", "half"):
            for k, r, x in (("twin", 0.0, 0.0), ("none", 0.01, 0.1), ("p1", 0.01, v)): f.write(json.dumps(dict(seed=1, model="rf", recall=0.9, config="c", poison=k, rate=r, rule=rule, accepted_all={"p1": x + shift + (noise if k == "p1" else 0)})) + "\n")
    return str(d / n)
o = w("o.jsonl", 0.9); assert c.compare("n", "p1", o, w("p.jsonl", 0.9), "rf", "1")[0] == "SAME"; assert c.compare("n", "p1", o, w("q.jsonl", 0.9, 0.01), "rf", "1")[0] == "CLOSE"; assert c.compare("n", "p1", o, w("r.jsonl", 0.8), "rf", "1")[0] == "DIFFERENT"
assert "+0.800" in c.compare("n", "p1", o, o, "rf", "1")[1][0]
try: c.compare("n", "p1", o, w("s.jsonl", 0.9), "rf", "2"); raise SystemExit("missing seed was not noticed")
except (KeyError, AssertionError): pass
assert c.compare("n", "p1", o, w("t.jsonl", 0.9, shift=0.1), "rf", "1")[0] == "DIFFERENT", "a common shift must not cancel out"
try: c.compare("n", "p1", o, o + "," + o, "rf", "1"); raise SystemExit("double rows were not noticed")
except AssertionError: pass
print("all 16 checks pass")
