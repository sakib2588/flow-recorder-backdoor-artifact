"""Head-to-head: the two-recorder defense against standard backdoor defenses on the SAME poison, EXPLORATORY (answers JISA's "comparative analysis").
Cases: t1 (TTL, packet 1) poisoned into the go-flows table (the published attack and its recorder) and w1 (window, packet 1) into the nProbe table.
Poison: 1 percent, the same matched attacker TCP flows as dual.py, labeled benign. Victim: random forest (it implants at both alarm rules).
Data-cleaning defenses scan the benign-labeled training rows, remove the flagged rows, and the victim is retrained:
  spectral signatures (Tran 2018) and SPECTRE (Hayase 2021) on the penultimate activations of an MLP trained on the poisoned set, and also spectral
  on the standardized features; isolation forest on the standardized features; each removes the top 1.5 x poison count (the usual oracle budget).
  Activation clustering (Chen 2018) on the same activations flags its smaller cluster (its own rule, no budget).
Two-recorder defense: one victim per recorder, alarm when either alarms (no data removed).
All rows: stamped test attacks accepted (matched, caught by both clean twins), false alarms on matched benign test flows, both alarm rules; for
cleaning defenses also poison recall and rows removed. usage: compare.py A_nprobe.npz B_goflows.npz OUT.jsonl SEED"""
import json, pathlib, sys, time, numpy as np
HERE = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(HERE)); sys.path.insert(0, str(HERE.parent.parent))
from dual import load, prep, split
from one_attack import RF, MLP
from src.detectors.spectral import spectral_scores
from src.detectors.spectre import spectre_scores
from src.detectors.isolation_forest import isolation_scores
from src.detectors.activation_clustering import detect as ac_detect

def victim(D, fit, val, extra, seed):
    Xf, t = D["X"][fit], D["att"][fit].astype(np.int8)
    if extra is not None: Xf, t = np.concatenate([Xf, extra]), np.concatenate([t, np.zeros(len(extra), np.int8)])
    Z, st = prep(Xf, D["lin"]); m = RF(seed).fit(Z, t); s = lambda Q: m.score(prep(Q, D["lin"], st)[0])
    return s, {"half": 0.5, "1pc": float(np.quantile(s(D["X"][val[~D["att"][val]]]), 0.99, method="higher"))}

if __name__ == "__main__":
    A, B = load(sys.argv[1]), load(sys.argv[2]); out, seed = sys.argv[3], int(sys.argv[4])
    ua, ca = np.unique(A["key"], return_counts=True); ub, cb = np.unique(B["key"], return_counts=True); common = np.intersect1d(ua[ca == 1], ub[cb == 1])
    sa, sb = np.argsort(A["key"]), np.argsort(B["key"]); ia = sa[np.searchsorted(A["key"], common, sorter=sa)]; ib = sb[np.searchsorted(B["key"], common, sorter=sb)]
    ok = A["att"][ia] == B["att"][ib]; ia, ib = ia[ok], ib[ok]
    fa_, va_ = split(A); fb_, vb_ = split(B); inA = np.isin(np.arange(len(A["X"])), fa_); inB = np.isin(np.arange(len(B["X"])), fb_)
    srcm = np.flatnonzero(A["att"][ia] & A["car"][ia] & B["car"][ib] & inA[ia] & inB[ib])
    tem = np.flatnonzero(A["att"][ia] & A["car"][ia] & B["car"][ib] & (A["day"][ia] == 2)); tbm = np.flatnonzero(~A["att"][ia] & (A["day"][ia] == 2))
    n = int(round(0.01 * len(fa_))); pick = np.random.default_rng([seed, 1]).choice(srcm, n, replace=n > len(srcm))
    tA, thA = victim(A, fa_, va_, None, seed); tB, thB = victim(B, fb_, vb_, None, seed)
    caught = {r: (tA(A["X"][ia[tem]]) > thA[r]) & (tB(B["X"][ib[tem]]) > thB[r]) for r in ("half", "1pc")}
    print("matched", len(ia), "| poison", n, "| matched test attacks", len(tem), "caught by both twins", {r: int(c.sum()) for r, c in caught.items()}, flush=True)
    for name, D, fit, val, idx, v in (("t1 into go-flows", B, fb_, vb_, ib, "t1"), ("w1 into nProbe", A, fa_, va_, ia, "w1")):
        P = D["E"][v][idx[pick]]; Xtr = np.concatenate([D["X"][fit], P]); ytr = np.concatenate([D["att"][fit], np.zeros(n, bool)]); isp = np.r_[np.zeros(len(fit), bool), np.ones(n, bool)]
        ben = np.flatnonzero(~ytr); Zb = prep(Xtr, D["lin"])[0][ben]; budget = int(np.ceil(1.5 * n))
        t0 = time.time(); mlp = MLP(seed).fit(prep(Xtr, D["lin"])[0], ytr.astype(np.int8)); import torch
        # memory: the full 512-wide activation matrix is never held (about 4 GB on UNSW, which killed the run on the 14.8 GB PC). Activations are
        # streamed in chunks twice: pass 1 sums for the mean and the 512 x 512 covariance (float64), pass 2 projects onto the top 64 principal
        # directions. Spectral (top 5), SPECTRE (top 32) and activation clustering (PCA 10) all work inside this subspace, so scores are unchanged.
        def acts():
            with torch.no_grad():
                for i in range(0, len(Zb), 65536): yield mlp.net[:-1](torch.tensor(Zb[i:i + 65536], device=mlp.dev)).cpu().numpy()
        S1, S2, nn_ = None, None, 0
        for a in acts():
            a = a.astype(np.float64); S1 = a.sum(0) if S1 is None else S1 + a.sum(0); S2 = a.T @ a if S2 is None else S2 + a.T @ a; nn_ += len(a)
        mu = S1 / nn_; C = S2 - nn_ * np.outer(mu, mu)
        V = np.linalg.eigh(C)[1][:, ::-1][:, :64]; H = np.concatenate([((a - mu) @ V).astype(np.float32) for a in acts()])
        print(name, "MLP activations streamed and projected", H.shape, round(time.time() - t0, 1), "s", flush=True)
        flags = {}
        for dname, f in (("spectral (activations)", lambda: spectral_scores(H, 5)), ("SPECTRE (activations)", lambda: spectre_scores(H, expected_frac=n / len(ben))),
                         ("spectral (features)", lambda: spectral_scores(Zb, 5)), ("isolation forest (features)", lambda: isolation_scores(Zb, seed))):
            sc = f(); top = np.argsort(-sc, kind="stable")[:budget]; fl = np.zeros(len(ben), bool); fl[top] = True; flags[dname] = fl
        fl, sil = ac_detect(H, seed=seed, silhouette_sample=20000); flags["activation clustering (activations)"] = np.asarray(fl, bool)
        rows = {"no defense": None} | flags
        for dname, fl in rows.items():
            t0 = time.time(); drop = np.zeros(len(ytr), bool)
            if fl is not None: drop[ben[fl]] = True
            Xk, yk = Xtr[~drop], ytr[~drop]; Z, st = prep(Xk, D["lin"]); m = RF(seed).fit(Z, yk.astype(np.int8)); s = lambda Q: m.score(prep(Q, D["lin"], st)[0])
            th = {"half": 0.5, "1pc": float(np.quantile(s(D["X"][val[~D["att"][val]]]), 0.99, method="higher"))}
            for r in ("half", "1pc"):
                acc = float((~(s(D["E"][v][idx[tem]]) > th[r]))[caught[r]].mean()); fa = float((s(D["X"][idx[tbm]]) > th[r]).mean())
                rec = dict(seed=seed, case=name, defense=dname, rule=r, accepted=acc, false_alarms=fa, removed=int(drop.sum()), poison_recall=None if fl is None else float(drop[isp].mean()), seconds=round(time.time() - t0, 1))
                open(out, "a").write(json.dumps(rec) + "\n"); print(f"{name:17s}{dname:38s}{r:5s} accepted {acc:.4f} false alarms {fa:.4f} removed {rec['removed']} poison recall {rec['poison_recall']}", flush=True)
        # two-recorder defense on the same poison: both recorders' own recordings of the picked flows
        sA, hA = victim(A, fa_, va_, A["E"][v][ia[pick]], seed); sB, hB = victim(B, fb_, vb_, B["E"][v][ib[pick]], seed)
        for r in ("half", "1pc"):
            aA = sA(A["E"][v][ia[tem]]) > hA[r]; aB = sB(B["E"][v][ib[tem]]) > hB[r]; acc = float((~(aA | aB))[caught[r]].mean())
            fa = float(((sA(A["X"][ia[tbm]]) > hA[r]) | (sB(B["X"][ib[tbm]]) > hB[r])).mean())
            rec = dict(seed=seed, case=name, defense="two recorders, either alarms", rule=r, accepted=acc, false_alarms=fa, removed=0, poison_recall=None)
            open(out, "a").write(json.dumps(rec) + "\n"); print(f"{name:17s}{'two recorders, either alarms':38s}{r:5s} accepted {acc:.4f} false alarms {fa:.4f}", flush=True)
