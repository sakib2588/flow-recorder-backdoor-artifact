"""EXPLORATORY, after pilot seed 42, development seed only, no verdict. Two questions about the score cut of 0.5:
(1) how few poisoned copies still keep the backdoor, (2) would dropping by the blind check OR the exact match remove it.
usage: why_cut.py SEED   (same environment as blind_check.py). One JSON line per model in OUT."""
import json, os, pathlib, sys
import numpy as np
import blind_check as B
C = B.C


def main(seed):
    S = B.setup(); X, E, att, LIN = S["X"], S["E"], S["att"], S["LIN"]; T = S["T"]; names = S["names"]
    n = int(round(C.RATE * len(S["fit"]))); pick = np.random.default_rng([seed, 1]).choice(S["src"], n, replace=False)
    Bro = S["fit"][~np.isin(S["fit"], pick)]; nB = len(Bro); lab = np.r_[att[Bro].astype(np.int8), np.zeros(n, np.int8)]; yc = S["y"][pick]
    XP = np.vstack([X[Bro], E[pick]]); out = open(os.environ["OUT"], "a")
    m = B.masks(XP, lab, seed, {"blind": S["blind"]}, ("blind", "match"), LIN); union = m["blind"] | m["match"]
    np.savez_compressed(pathlib.Path(os.environ["OUT"]).with_suffix(f".masks{seed}.npz"), blind=m["blind"], match=m["match"], nB=nB, yc=yc, pick=pick)
    base = ~union; base[nB:] = False                     # union-cleaned rows, no copy at all: the floor
    copies = nB + np.random.default_rng([seed, 91]).permutation(n)

    def run(name, keep):
        r = C.fit_eval("rf", XP[keep], lab[keep], LIN, seed, T); k = keep[nB:]
        out.write(json.dumps(dict(kind="why_cut", exploratory=True, seed=seed, name=name, copies=int(k.sum()), benign_dropped=int((~keep[:nB]).sum()),
                  by_class={names[c]: int((k & (yc == c)).sum()) for c in np.unique(yc)},
                  strict=r["strict"], cut=r["cut"], config=S["cfg"])) + "\n"); out.flush(); B.progress(f"{name} copies {int(k.sum())} strict {r['strict']['acc']['c2']:.3f} cut {r['cut']['acc']['c2']:.3f}")
    run("floor, no copies", base); run("union", ~union); run("blind (repeat of the pilot arm)", ~m["blind"])
    for d in (12, 48, 190, 760):                         # random copies, not the ones that escape
        k = base.copy(); k[copies[:d]] = True; run(f"random {d} copies", k)
    slow = np.isin(yc, [i for i, s in enumerate(names) if "low" in s and "DoS" in s]); k = ~m["blind"]; k[nB:] &= ~slow; run("blind, slow attacks removed", k)


if __name__ == "__main__":
    main(int(sys.argv[1]))
