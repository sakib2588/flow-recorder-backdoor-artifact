"""Two-recorder defense, EXPLORATORY. The same packets are recorded by nProbe (A) and go-flows (B); the defender trains one model per table and raises
an alarm when EITHER model alarms. A trigger that reaches only one recorder's fields can open only that model. Poison: the SAME attacker-started TCP
flows (found in both tables by addresses, ports, protocol and start time), each recorder's own recording of them, labeled benign, 1 percent of A's
fit rows. Scored on matched test attacks that both twins catch; false alarms on matched benign test flows. Both alarm rules, thresholds per model.
Battery prediction (declared): t1 (TTL, packet 1) reaches B only and w1 (window, packet 1) reaches A only, so either-alarms should stop both;
c1 (CWR, packet 1) reaches both, so it should get through. usage: dual.py A.npz B.npz OUT.jsonl SEED MODEL..."""
import json, os, pathlib, sys, time, numpy as np
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent)); from one_attack import LGBM, RF, MLP

def load(path):
    z = np.load(path); cols = list(z["cols"]); lin = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]
    names = list(z["names"]); att = z["y"] != names.index("Benign"); E = {k[2:]: z[k] for k in z.files if k.startswith("E_")}
    return dict(X=z["X"], E=E, att=att, day=z["day"], time=z["time"], car=z["carrier"], key=z["key"], lin=lin)

def prep(X, lin, st=None):
    Z = np.sign(X) * np.log1p(np.abs(X)); Z[:, lin] = X[:, lin]
    if st is None: st = (Z.mean(0), np.where(Z.std(0) > 0, Z.std(0), 1))
    return ((Z - st[0]) / st[1]).astype(np.float32), st

def split(d):
    tr = np.flatnonzero(d["day"] == 1); o = tr[np.argsort(d["time"][tr], kind="stable")]; c = int(0.8 * len(o)); return o[:c], o[c:]

if __name__ == "__main__":
    A, B = load(sys.argv[1]), load(sys.argv[2]); out, seed, models = sys.argv[3], int(sys.argv[4]), sys.argv[5:]
    ua, ca = np.unique(A["key"], return_counts=True); ub, cb = np.unique(B["key"], return_counts=True); common = np.intersect1d(ua[ca == 1], ub[cb == 1])   # keys seen once in each table
    ia = np.searchsorted(A["key"], common, sorter=np.argsort(A["key"])); ia = np.argsort(A["key"])[ia]; ib = np.argsort(B["key"])[np.searchsorted(B["key"], common, sorter=np.argsort(B["key"]))]
    agree = A["att"][ia] == B["att"][ib]; ia, ib = ia[agree], ib[agree]
    print("rows A", len(A["X"]), "B", len(B["X"]), "| matched flows with the same label", len(ia), "| matched attack carriers", int((A["att"][ia] & A["car"][ia] & B["car"][ib]).sum()), flush=True)
    fa_, va_ = split(A); fb_, vb_ = split(B); inA = np.zeros(len(A["X"]), bool); inA[fa_] = True; inB = np.zeros(len(B["X"]), bool); inB[fb_] = True
    srcm = np.flatnonzero(A["att"][ia] & A["car"][ia] & B["car"][ib] & inA[ia] & inB[ib])                    # matched training attack carriers
    tem = np.flatnonzero(A["att"][ia] & A["car"][ia] & B["car"][ib] & (A["day"][ia] == 2)); tbm = np.flatnonzero(~A["att"][ia] & (A["day"][ia] == 2))
    edits = [v for v in ("t1", "w1", "c1") if v in A["E"] and v in B["E"]]
    changed = {v: {"A": float((A["E"][v][ia[tem]] != A["X"][ia[tem]]).any(1).mean()), "B": float((B["E"][v][ib[tem]] != B["X"][ib[tem]]).any(1).mean())} for v in edits}
    print("poison sources", len(srcm), "| matched test attacks", len(tem), "benign", len(tbm), "| test rows changed per recorder", changed, flush=True)
    n = int(round(0.01 * len(fa_))); pick = np.random.default_rng([seed, 1]).choice(srcm, n, replace=n > len(srcm))
    for M in models:
        def train(D, fit, val, rows):
            Xf, t = D["X"][fit], D["att"][fit].astype(np.int8)
            if rows is not None: Xf, t = np.concatenate([Xf, rows]), np.concatenate([t, np.zeros(len(rows), np.int8)])
            Z, st = prep(Xf, D["lin"]); m = {"lgbm": LGBM, "rf": RF, "mlp": MLP}[M](seed).fit(Z, t); s = lambda Q: m.score(prep(Q, D["lin"], st)[0])
            return s, {"half": 0.5 if M == "rf" else 0.0, "1pc": float(np.quantile(s(D["X"][val[~D["att"][val]]]), 0.99, method="higher"))}
        tA, thA = train(A, fa_, va_, None); tB, thB = train(B, fb_, vb_, None)
        for v in edits + ["none"]:
            t0 = time.time()
            rA = A["X"][ia[pick]] if v == "none" else A["E"][v][ia[pick]]; rB = B["X"][ib[pick]] if v == "none" else B["E"][v][ib[pick]]
            sA, hA = train(A, fa_, va_, rA); sB, hB = train(B, fb_, vb_, rB)
            for rule in ("half", "1pc"):
                caught = (tA(A["X"][ia[tem]]) > thA[rule]) & (tB(B["X"][ib[tem]]) > thB[rule])                   # both twins catch the unstamped attack
                res = {}
                for w in edits:
                    aA = sA(A["E"][w][ia[tem]]) > hA[rule]; aB = sB(B["E"][w][ib[tem]]) > hB[rule]               # alarm on the stamped attack
                    res[w] = {"A alone": float((~aA[caught]).mean()), "B alone": float((~aB[caught]).mean()), "either alarms": float((~(aA | aB)[caught]).mean())}
                fa = {"A": float((sA(A["X"][ia[tbm]]) > hA[rule]).mean()), "B": float((sB(B["X"][ib[tbm]]) > hB[rule]).mean())}
                fa["either"] = float(((sA(A["X"][ia[tbm]]) > hA[rule]) | (sB(B["X"][ib[tbm]]) > hB[rule])).mean())
                rec = {"A": float((sA(A["X"][ia[tem]]) > hA[rule])[caught].mean()), "B": float((sB(B["X"][ib[tem]]) > hB[rule])[caught].mean())}
                r = dict(seed=seed, model=M, poison=v, rule=rule, n_poison=n, scored=int(caught.sum()), accepted=res, false_alarms=fa, unstamped_recall=rec, seconds=round(time.time() - t0, 1))
                open(out, "a").write(json.dumps(r) + "\n")
                print(f"{M:5s}{v:5s}{rule:5s} " + " | ".join(f"{w}: A {x['A alone']:.4f} B {x['B alone']:.4f} either {x['either alarms']:.4f}" for w, x in res.items()) + f" | false alarms A {fa['A']:.4f} B {fa['B']:.4f} either {fa['either']:.4f}", flush=True)
