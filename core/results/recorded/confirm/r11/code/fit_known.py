"""Fit the one constant of the predictor, and of its rivals, on 14 known UNSW-NB15 cells (random forest, 1 percent dose, strict rule, median over seeds of accepted_all minus label noise).
reach, m and p come from predict.py. Every form is reach * (1 - exp(-k q^2)) with one constant k; they differ in q. A constant and constant * reach are fitted too."""
import math, numpy as np
C = [("go-flows t1","gf",.9940,2.989,38,.964),("go-flows t2","gf",.9921,2.991,38,.966),("go-flows c1","gf",.9964,1.,38,.693),("nProbe t2","np",.9992,1.002,34,.427),("nProbe w1","np",.9987,1.,34,.522),
 ("nProbe c1","np",.9987,2.,34,.934),("nProbe w1","np",.9997,2.,67,.815),("nProbe c2","np",.9991,3.464,67,.986),("nProbe t2","np",.9990,1.,67,.178),("nProbe w2","np",.9991,1.,67,.134),
 ("nProbe c2 no flags","np",.9920,1.475,64,.802),("nProbe w1","np",.9997,2.,64,.809),("nProbe w1","np",.9997,2.,49,.902),("NFStream c2","nfs",.9989,2.,58,.678)]
KS = np.exp(np.linspace(math.log(1e-2), math.log(1e5), 20000))
Q = {"predictor m*mtry/p": lambda m, p, t: m * t / p, "m alone": lambda m, p, t: m, "mtry/p alone": lambda m, p, t: t / p, "m/p": lambda m, p, t: m / p}
def form(name, k, r, m, p, t):
    if name == "constant": return np.full(len(np.atleast_1d(r)), k)
    if name == "constant*reach": return k * r
    if name == "reach alone": return r * 1.0
    return r * (1 - np.exp(-k * Q[name](m, p, t) ** 2))
def fit(name, r, m, p, t, o):
    if name == "reach alone": return 1.0
    g = np.linspace(0, 1, 1001) if name.startswith("constant") else KS; return float(g[np.argmin([((form(name, k, r, m, p, t) - o) ** 2).sum() for k in g])])
NAMES = list(Q) + ["constant", "constant*reach", "reach alone"]; r, m, p, o = (np.array([c[i] for c in C], float) for i in (2, 3, 4, 5)); fam = np.array([c[1] for c in C]); t = np.floor(np.sqrt(p))
FITTED = {n: fit(n, r, m, p, t, o) for n in NAMES}
if __name__ == "__main__":
    for n in NAMES:
        lo = np.zeros(len(o))
        for f in np.unique(fam): i = fam != f; lo[~i] = form(n, fit(n, r[i], m[i], p[i], t[i], o[i]), r[~i], m[~i], p[~i], t[~i])
        print(f"{n:20s} k {FITTED[n]:9.3f}  in-sample error {np.abs(form(n, FITTED[n], r, m, p, t) - o).mean():.3f}  left-out-recorder error {np.abs(lo - o).mean():.3f}")
    for a, mt in ((20, 4), (40, 6)):
        for mm in (1., 2.): print(f"p {a} m {mm:.0f}: " + "  ".join(f"{n} {form(n, FITTED[n], np.array([1.]), mm, a, mt)[0]:.2f}" for n in NAMES))
    f = FITTED["predictor m*mtry/p"]
    print("cause arm, max_features on 67 inputs:", {x: round(1 - math.exp(-f * (x / 67) ** 2), 2) for x in (2, 8, 16, 33)}, "| padding at 8 per split:", {q: round(1 - math.exp(-f * (8 / q) ** 2), 2) for q in (67, 134)})
