"""E2 and E3 (2026-12-22): two repair defenses for ReLU flow detectors, reimplemented from the papers' text, on the perceptron cell of
compare_defenses.py (same data, split, prep, poison draw, references, gate, endpoint).
E2 = Spelter et al. (CSR 2026, arXiv 2610.19766), neuron-pruning path. E3 = Hoyheim et al. (arXiv 2603.10641), active-path elimination.
Each runs as "found" (the defense locates the trigger) and "known" (it is given the true edit). Rules and deviations: RESULTS_LOG 2026-12-22.
usage (env TABLE, EDITS=p1, OUT, SMOKE): mlp_repair.py SEED [SEED ...]"""
import copy, json, os, pathlib, sys, time
import numpy as np
HERE = pathlib.Path(__file__).resolve().parent; sys.path.insert(0, str(HERE))
import torch
import compare_defenses as C
EDIT = C.EDITS[0]; TAU, ASR_STOP, MAX_DROP, STEP, T_USE, NCLU, MINC = 0.8, 0.05, 0.04, 0.02, 50, 30000, 50
MAG = np.array([.01, .02, .05, .1, .2, .5, 1, 2, 4, 8], np.float32); GRID = np.concatenate([MAG, -MAG])


class Net:                                                            # scoring wrapper with one on/off mask per hidden layer
    def __init__(s, net, dev, masks=None): s.net, s.dev, s.masks = net, dev, masks
    def fwd(s, x, keep=None):
        k = 0
        for l in s.net:
            x = l(x)
            if isinstance(l, torch.nn.ReLU):
                if s.masks is not None: x = x * s.masks[k]
                if keep is not None: keep.append(x)
                k += 1
        return x[:, 0]
    def score(s, Z):
        with torch.no_grad(): return np.concatenate([s.fwd(torch.as_tensor(Z[i:i + 65536], device=s.dev)).float().cpu().numpy() for i in range(0, len(Z), 65536)])


def thr_of(w, Zb): return float(np.quantile(w.score(Zb), 0.99, method="higher"))


def search(w, S, Zben, seed):                                         # Algorithm 1 of Spelter et al.: per feature the smallest |delta| with ASR >= TAU, the best ASR, and the perturbation
    thr = thr_of(w, Zben); S = S[w.score(S) > thr][:2000]; rng = np.random.default_rng([seed, 21]); d = S.shape[1]; delta, asr, how = np.full(d, 8.0), np.zeros(d), [None] * d
    for i in range(d):
        cand = [("shift", g) for g in GRID] + [("override", g) for g in GRID] + [("sampling", 0.0)]; Q = np.repeat(S[None], len(cand), 0)
        for c, (m, g) in enumerate(cand):
            Q[c, :, i] = S[:, i] + g if m == "shift" else g if m == "override" else rng.choice(Zben[:, i], len(S))
        a = (w.score(Q.reshape(-1, d)) <= thr).reshape(len(cand), -1).mean(1); asr[i] = a.max(); ok = [c for c in range(len(cand)) if a[c] >= TAU and cand[c][0] != "sampling"]
        if ok: c = min(ok, key=lambda c: abs(cand[c][1])); delta[i] = abs(cand[c][1])
        else: c = int(a.argmax())
        how[i] = cand[c]
    return delta, asr, how


def distill(teacher, Z, seed, epochs=12, bs=4096):
    torch.manual_seed(seed + 1); net = copy.deepcopy(teacher.net); dev = teacher.dev
    for l in net:
        if isinstance(l, torch.nn.Linear): l.reset_parameters()
    X = torch.as_tensor(Z, device=dev); t = torch.sigmoid(torch.as_tensor(teacher.score(Z), device=dev)); g = torch.Generator().manual_seed(seed); o = torch.optim.Adam(net.parameters(), 1e-3); lo = torch.nn.BCEWithLogitsLoss()
    net.train()
    for _ in range(epochs):
        for i in torch.randperm(len(X), generator=g).split(bs): i = i.to(dev); o.zero_grad(); lo(net(X[i])[:, 0], t[i]).backward(); o.step()
    return Net(net.eval(), dev)


def prune_tune(m, Zc, Zt, Zv, tv, seed, epochs=3, lr=1e-4, bs=4096):  # Zc clean attack rows, Zt the same rows with the trigger, (Zv, tv) trusted rows
    net = copy.deepcopy(m.net).eval(); dev = m.dev; w = Net(net, dev, [torch.ones(512, device=dev) for _ in range(5)]); Zben, Zatt = Zv[tv == 0], Zv[tv == 1]
    def stats(Z):
        k = []; 
        with torch.no_grad(): w.fwd(torch.as_tensor(Z[:20000], device=dev), k)
        return [(a.mean(0), a.var(0)) for a in k]
    a, b = stats(Zt), stats(Zc); rank = torch.cat([(p[0] - q[0]).abs() / torch.sqrt((p[1] + q[1]) / 2 + 1e-6) for p, q in zip(a, b)]); order = torch.argsort(rank, descending=True); n = len(order); step = int(round(STEP * n))
    def state():
        thr = thr_of(w, Zben); sa = w.score(Zatt)
        if sa.std() < 1e-3: return 1.0, 0.0                               # collapsed network: a constant score detects nothing (rounding must not count as recall)
        return float((w.score(Zt) <= thr).mean()), float((sa > thr).mean())
    asr0, rec0 = state(); asr, k, flat = asr0, 0, torch.ones(n, device=dev)
    while asr >= ASR_STOP and k + step < n:
        old = flat.clone(); flat[order[k:k + step]] = 0; w.masks = list(flat.split(512)); na, nr = state()
        if rec0 - nr > MAX_DROP: flat = old; w.masks = list(flat.split(512)); break
        asr, k = na, k + step
    X, t = torch.as_tensor(Zv, device=dev), torch.as_tensor(tv.astype(np.float32), device=dev); torch.manual_seed(seed); g = torch.Generator().manual_seed(seed); o = torch.optim.Adam(net.parameters(), lr); lo = torch.nn.BCEWithLogitsLoss()
    for _ in range(epochs):
        net.train()
        for i in torch.randperm(len(X), generator=g).split(bs): i = i.to(dev); o.zero_grad(); lo(w.fwd(X[i]), t[i]).backward(); o.step()
    net.eval(); return w, dict(pruned=k, neurons=n, recall_trusted_before=rec0, trigger_asr_before=asr0, trigger_asr_after_prune=asr, trigger_asr_final=state()[0])


def contributions(w, Z):
    out = []
    for i in range(0, len(Z), 8192): x = torch.as_tensor(Z[i:i + 8192], device=w.dev).requires_grad_(True); g, = torch.autograd.grad(w.fwd(x).sum(), x); out.append((g * x).detach().cpu().numpy())
    return np.concatenate(out)


def cut_paths(m, Zbd, Zcl, feats):                                    # zero first-layer weights from feats to nodes used by the backdoor rows, and to nodes used by neither group
    net = copy.deepcopy(m.net).eval(); L = net[0]
    with torch.no_grad():
        use = [(L(torch.as_tensor(Z, device=m.dev)) > 0).sum(0) > T_USE for Z in (Zbd, Zcl)]; kill = use[0] | ~(use[0] | use[1]); f = torch.as_tensor(np.array(feats, dtype=np.int64), device=m.dev)
        L.weight[kill.nonzero(), f[None]] = 0
    return Net(net, m.dev), int(kill.sum())


CTL = os.environ.get("CTL_NEW", "") == "1"                            # 2026-12-22 round 10: positive control, one extra field that is 0 in every record and 1 in the poison copies and the edited test attacks


def control(X, cols):
    Z = np.zeros((len(X), 1), X.dtype); return np.hstack([X, Z]), np.hstack([X, Z + 1]), cols + ["CONTROL_FIELD"]


def main():
    from sklearn.cluster import HDBSCAN
    seeds = [int(s) for s in sys.argv[1:]]; OUT = pathlib.Path(os.environ["OUT"]); z = np.load(C.TABLE); X, y, names, cols = z["X"], z["y"], list(z["names"]), list(z["cols"]); day, tm, carrier = z["day"], z["time"], z["carrier"]; Ex = z[f"E_{EDIT}"]; X, Ex, cols = control(X, cols) if CTL else (X, Ex, cols); att = y != names.index("Benign")
    LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]
    tr = np.flatnonzero(day == 1); order = tr[np.argsort(tm[tr], kind="stable")]; cut = int(0.8 * len(order)); fit, val = order[:cut], order[cut:]
    if C.SPLIT == "blocks5": blk = (tm[order] // 300000).astype(np.int64); ub = np.unique(blk); vb = np.isin(blk, ub[4::5]); fit, val = order[~vb], order[vb]
    if C.SMOKE: fit = fit[np.sort(np.random.default_rng(1).choice(len(fit), 60000, replace=False))]
    src = fit[(att & carrier)[fit]]; te_a = np.flatnonzero((day == 2) & att & carrier); te_b = np.flatnonzero((day == 2) & ~att); vc = val[(att & carrier)[val]]; TF = np.flatnonzero((Ex != X).any(0)); T = ({"plain": X[te_a], EDIT: Ex[te_a]}, X[te_b], X[val[~att[val]]]); lab_fit, tv = att[fit].astype(np.int8), att[val].astype(np.int8)
    cfg = f"{C.TABLE.name}|fit{len(fit)}|rate{C.RATE}|edit {EDIT}|smoke{C.SMOKE}|v2" + ("|control new field" if CTL else "") + (f"|split {C.SPLIT}" if C.SPLIT else ""); print("config", cfg, "| val attack carriers", len(vc), "| trigger fields", [cols[j] for j in TF], flush=True)
    done = {r["seed"] for r in map(json.loads, open(OUT)) if r["config"] == cfg} if OUT.exists() else set()
    for seed in seeds:
        if seed in done: print("skip", seed); continue
        t0 = time.time(); rows = []; n = int(round(C.RATE * len(fit))); pick = np.random.default_rng([seed, 1]).choice(src, n, replace=n > len(src)); lab_p = np.concatenate([lab_fit, np.zeros(n, np.int8)])
        R0 = C.fit_eval("mlp", X[fit], lab_fit, LIN, seed, T); RN = C.fit_eval("mlp", np.concatenate([X[fit], X[pick]]), lab_p, LIN, seed, T)
        Z, st = C.prep(np.concatenate([X[fit], Ex[pick]]), LIN); m = C.train("mlp", Z, lab_p, seed); base = Net(m.net, m.dev); P = lambda Q: C.prep(Q, LIN, st)[0]; Zv = P(X[val]); Zben = Zv[tv == 0]
        def rec(name, version, w, info):
            ev = C.evaluate(w, st, LIN, T, "mlp")
            for rule in ("half", "1pc"):
                b = max(R0[rule]["acc"][EDIT], RN[rule]["acc"][EDIT]); fa, loss, twin = ev[rule]["fa"] - R0[rule]["fa"], R0[rule]["recall"] - ev[rule]["recall"], R0[rule]["recall"]
                rows.append(dict(seed=seed, model="mlp", config=cfg, defense=name, version=version, edit=EDIT, rule=rule, accepted=ev[rule]["acc"][EDIT], added=ev[rule]["acc"][EDIT] - b, twin_recall=twin, extra_false_alarms=fa, recall_loss=loss, gate=bool(twin >= C.TWIN_MIN and fa <= C.FA_MAX and loss <= C.LOSS_MAX), info=info)); r = rows[-1]
                print(f"[{seed}] {name} {version} {rule}: added {r['added']:+.4f} gate {r['gate']} fa {fa:+.4f} loss {loss:+.4f}", flush=True)
            print("    ", json.dumps(info), f"| {time.time() - t0:.0f} s", flush=True)
        rec("none", "-", base, {})
        Zc, Zk = P(X[vc]), P(Ex[vc]); hit = base.score(Zc) > thr_of(base, Zben); Zc, Zk = Zc[hit], Zk[hit]; dis = distill(base, Zv, seed); (de, ae, he), (db, ab, _) = search(base, Zc, Zben, seed), search(dis, Zc, Zben, seed)
        dn, an = np.abs(de - db), ae - ab; dn, an = dn / max(dn.max(), 1e-9), an / max(an.max(), 1e-9); score = (dn + an + np.sqrt(dn ** 2 + an ** 2)) / 3; top = np.argsort(score)[::-1]; i = int(top[0]); mode, g = he[i]
        Zf = Zc.copy(); Zf[:, i] = Zc[:, i] + g if mode == "shift" else g if mode == "override" else np.random.default_rng([seed, 22]).choice(Zben[:, i], len(Zc))
        w, inf = prune_tune(m, Zc, Zf, Zv, tv, seed); rec("spelter", "found", w, dict(inf, top5=[cols[j] for j in top[:5]], top1_is_trigger=bool(i in TF), best_rank_trigger=int(min(list(top).index(j) for j in TF)) + 1, mode=mode, delta=float(g), search_asr=float(ae[i])))
        w, inf = prune_tune(m, Zc, Zk, Zv, tv, seed); rec("spelter", "known", w, inf)
        smp = np.random.default_rng([seed, 23]).choice(len(Z), min(4 * NCLU, len(Z)), replace=False); smp = smp[base.score(Z[smp]) <= 0.0][:NCLU]; cp = smp >= len(fit); K = contributions(base, Z[smp]); U = K / np.maximum(np.linalg.norm(K, axis=1, keepdims=True), 1e-12); U = U - U.mean(0)   # cosine kernel PCA = PCA of the unit-norm rows
        ev_, V = np.linalg.eigh((U.T @ U).astype(np.float64)); lab = HDBSCAN(min_cluster_size=MINC, n_jobs=-1).fit((U @ V[:, ::-1][:, :2]).astype(np.float64)).labels_
        ids, sz = np.unique(lab[lab >= 0], return_counts=True); inf = dict(rows=len(smp), poison_rows=int(cp.sum()), clusters=len(ids))
        if len(ids) > 1:
            big = ids[sz.argmax()]; c = max((q for q in ids if q != big), key=lambda q: 2 * cp[lab == q].sum() / ((lab == q).sum() + cp.sum())); D = (K[lab == c].mean(0) - K[lab == big].mean(0)) ** 2; F = np.argsort(D)[::-1][:len(TF)]
            w, k = cut_paths(m, Z[smp[lab == c]], Z[smp[lab == big]], F); rec("hoyheim", "found", w, dict(inf, cluster_size=int((lab == c).sum()), poison_share=float(cp[lab == c].mean()), poison_found=float((lab[cp] == c).mean()) if cp.any() else None, trigger_fields_in_top7=int(np.isin(F, TF).sum()), top7=[cols[j] for j in F], nodes_cut=k))
        else: rec("hoyheim", "found", base, dict(inf, note="one cluster, nothing to remove"))
        cl = np.random.default_rng([seed, 24]).choice(np.flatnonzero(lab_fit == 0), min(n, int((lab_fit == 0).sum())), replace=False); w, k = cut_paths(m, Z[len(fit):], Z[cl], TF); rec("hoyheim", "known", w, dict(nodes_cut=k))
        OUT.parent.mkdir(parents=True, exist_ok=True)
        with open(OUT, "a") as f: f.write("".join(json.dumps(r) + "\n" for r in rows))
        del Z, m; print(f"seed {seed} done in {time.time() - t0:.0f} s", flush=True)


if __name__ == "__main__": main()
