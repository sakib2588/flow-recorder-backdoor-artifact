"""Comparative backdoor defenses on the UNSW nProbe table (lever 1), relabeled-copy poison, not clean-label.
Models: RF and MLP. Detectors come from src/detectors (not reimplemented). Per (seed, model), one unit: detection
with a sentinel loud control, a retrain endpoint for the detectors that pass the control, the undefended added effect,
and the reach-pruned comparison. Output is appended per unit, and a finished unit is skipped on re-run.
usage: compare_defenses.py [SEED ...]   (default seeds 5309 3407 9001; env SMOKE=1 subsamples for a quick test; env OUT overrides the path)
Poison construction, fit/validation/test split, prep (LIN rule) and alarm rules are copied from novelty/recorded/edit_attack.py, which is unchanged."""
import json, os, pathlib, sys, time
import numpy as np

HERE = pathlib.Path(__file__).resolve().parent; ROOT = HERE.parents[1]
sys.path[:0] = [str(HERE), str(ROOT)]
from one_attack import MLP, RF                                        # the model classes edit_attack.py trains
from src.detectors.isolation_forest import isolation_scores
from src.detectors.spectral import spectral_scores
from src.detectors.spectre import spectre_scores
from src.detectors.activation_clustering import detect as ac_detect
from src.detectors.strip import strip_scores
from sklearn.metrics import roc_auc_score
import torch

TABLE = ROOT / "results/recorded/confirm/wide/edits_nprobe.npz"
DROP_FILE = ROOT / "results/recorded/confirm/reach_pruned_drop.txt"
OUT = pathlib.Path(os.environ.get("OUT", ROOT / "results/recorded/confirm/compare_defenses_unsw.jsonl"))
SMOKE = int(os.environ.get("SMOKE", "0"))
RATE, CONTROL_MIN, TWIN_MIN, FA_MAX, LOSS_MAX = 0.01, 0.90, 0.70, 0.02, 0.02
STRIP_TRIALS, STRIP_POOL, AC_SIL = 8, 2000, 10000
# dataset knobs (2026-12-21); defaults reproduce the UNSW v2 run exactly, including its config string
TABLE = pathlib.Path(os.environ.get("TABLE", TABLE)); DROP_FILE = pathlib.Path(os.environ.get("DROP_FILE", DROP_FILE))
EDITS = tuple(os.environ.get("EDITS", "w1,c2").split(",")); MODELS = tuple(os.environ.get("MODELS", "rf,mlp").split(","))
SPLIT = os.environ.get("SPLIT", ""); PRESENT = os.environ.get("PRESENT", "") == "1"
FINEPRUNE = os.environ.get("FINEPRUNE", "") == "1"   # round 7 item 6 (2026-12-21): fine-pruning arm on the MLP (Liu et al. 2018), off unless set   # PRESENT: score only test carriers the edit physically changed (C5 addendum endpoint)


def prep(X, LIN, st=None):                                            # copied from edit_attack.py
    Z = np.sign(X) * np.log1p(np.abs(X)); Z[:, LIN] = X[:, LIN]
    if st is None: st = (Z.mean(0), np.where(Z.std(0) > 0, Z.std(0), 1))
    return ((Z - st[0]) / st[1]).astype(np.float32), st


class TwoLogit(torch.nn.Module):                                      # STRIP needs a softmax over two classes; MLP has one logit
    def __init__(s, net): super().__init__(); s.net = net
    def forward(s, x): z = s.net(x); return torch.cat([torch.zeros_like(z), z], 1)


def train(M, Z, t, seed): return {"rf": RF, "mlp": MLP}[M](seed).fit(Z, t)


def acts(m, Z):                                                       # penultimate activations (MLP only)
    net = m.net[:-1]
    with torch.no_grad(): return np.concatenate([net(torch.as_tensor(Z[i:i + 65536], device=m.dev)).cpu().numpy() for i in range(0, len(Z), 65536)])


class _Pruned:                                                        # scoring wrapper around a pruned and fine-tuned copy of the MLP
    def __init__(s, net, dev): s.net, s.dev = net, dev
    def score(s, Z):
        with torch.no_grad(): return np.concatenate([s.net(torch.as_tensor(Z[i:i + 65536], device=s.dev))[:, 0].float().cpu().numpy() for i in range(0, len(Z), 65536)])


def fine_prune(m, Zv, tv, seed, max_drop=0.04, step=8, epochs=3, lr=1e-4, bs=4096):
    """Fine-pruning (Liu, Dolan-Gavitt and Garg, RAID 2018), adapted to a tabular MLP: the defender holds clean held-out rows (Zv, tv).
    Neurons of the last hidden layer are pruned in increasing order of mean activation on those rows, `step` at a time, while the
    detection recall on the held-out attack rows, at the deployed 1 percent rule (99th percentile of the held-out benign scores, recomputed
    for each mask), stays within `max_drop` of the unpruned model; at least one block of neurons is always kept. Liu et al. use clean
    accuracy, which on mostly-benign rows barely moves, so the deployed operating point is used instead. The pruned network is then
    fine-tuned on the same clean rows. Returns (wrapper, fraction pruned)."""
    import copy
    net = copy.deepcopy(m.net).eval(); dev = m.dev; last = net[-1]; body = net[:-1]
    Zt = torch.as_tensor(Zv, device=dev); tt = torch.as_tensor(tv.astype(np.float32), device=dev)
    with torch.no_grad(): A = torch.cat([body(Zt[i:i + 65536]) for i in range(0, len(Zt), 65536)])
    order = torch.argsort(A.mean(0)); mask = torch.ones(A.shape[1], device=dev)
    pos = tt == 1
    def rec1pc(msk):
        with torch.no_grad(): s = last(A * msk)[:, 0]
        thr = torch.quantile(s[~pos].float(), 0.99); return float((s[pos] > thr).float().mean())
    base = rec1pc(mask); k = 0
    while k + step < len(order):
        trial = mask.clone(); trial[order[k:k + step]] = 0
        if base - rec1pc(trial) > max_drop: break
        mask, k = trial, k + step
    h = last.register_forward_pre_hook(lambda mod, inp: (inp[0] * mask,))
    torch.manual_seed(seed); g = torch.Generator().manual_seed(seed); o = torch.optim.Adam(net.parameters(), lr); lo = torch.nn.BCEWithLogitsLoss()
    for _ in range(epochs):
        net.train()
        for i in torch.randperm(len(Zt), generator=g).split(bs): i = i.to(dev); o.zero_grad(); lo(net(Zt[i])[:, 0], tt[i]).backward(); o.step()
    net.eval(); return _Pruned(net, dev), k / len(order)


def top_flags(score, n):
    f = np.zeros(len(score), bool); f[np.argsort(score)[::-1][:n]] = True; return f


def evaluate(m, st, LIN, T, M):
    te, ben, vb = T; s = lambda Q: m.score(prep(Q, LIN, st)[0])
    sc = {v: s(q) for v, q in te.items()}; sb = s(ben); svb = s(vb); out = {}
    for rule, thr in (("half", 0.5 if M == "rf" else 0.0), ("1pc", float(np.quantile(svb, 0.99, method="higher")))):
        got = {v: q > thr for v, q in sc.items()}
        out[rule] = dict(recall=float(got["plain"].mean()), fa=float((sb > thr).mean()), acc={v: float((~g).mean()) for v, g in got.items()})
    return out


def detections(M, m, Zt, seed, n):
    """Returns (rows of (name, applicability, score or None, flags)) and the names that do not apply."""
    out = []
    def scored(name, app, score): out.append((name, app, score, top_flags(score, n)))
    def hard(name, app, flags): out.append((name, app, None, flags))
    scored("isolation forest (raw features)", "applies", isolation_scores(Zt, seed))
    if M == "rf":
        scored("spectral (raw features, adaptation)", "adaptation", spectral_scores(Zt, 1))
        scored("spectre (raw features, adaptation)", "adaptation", spectre_scores(Zt))
        return out, ["spectral (activations)", "spectre (activations)", "activation clustering", "STRIP", "neural cleanse"]
    A = acts(m, Zt)
    scored("spectral (activations)", "applies", spectral_scores(A, 1))
    scored("spectre (activations)", "applies", spectre_scores(A))
    hard("activation clustering", "applies", ac_detect(A, n_components=10, seed=seed, silhouette_sample=AC_SIL)[0])
    pool = Zt[np.random.default_rng([seed, 2]).choice(len(Zt), min(STRIP_POOL, len(Zt)), replace=False)]
    scored("STRIP", "applies", strip_scores(TwoLogit(m.net), Zt, pool, n_trials=STRIP_TRIALS, device=m.dev, seed=seed, batch_size=512))
    return out, ["neural cleanse (model-level only, no row flags, not scored)"]


def block(M, seed, D, pick):
    X, E, LIN, att, fit, cfg, lab_fit = D["X"], D["E"], D["LIN"], D["att"], D["fit"], D["cfg"], D["lab_fit"]
    nfit, n = len(fit), len(pick); rows = []; base = dict(seed=seed, model=M, config=cfg)
    T_full = D["tests"](X, E); V = {**{e: E[e][pick] for e in EDITS}, "loud": X[pick].copy()}
    V["loud"][:, D["sentinel"]] = D["sentinel_value"]
    lab_p = np.concatenate([lab_fit, np.zeros(n, np.int8)]); tgt = np.flatnonzero(lab_p == 0)
    is_ben = tgt < nfit; is_copy = ~is_ben
    print(f"[{seed} {M}] fit {nfit} poison copies {n} target rows {len(tgt)}", flush=True)
    T0 = fit_eval(M, X[fit], lab_fit, LIN, seed, T_full)
    NONE = fit_eval(M, np.concatenate([X[fit], X[pick]]), lab_p, LIN, seed, T_full)
    poisoned = {}; detect = {}; ctl = {}
    for e in ("loud",) + EDITS:
        Ae = np.concatenate([X[fit], V[e]]); Ze, st_e = prep(Ae, LIN); m_e = train(M, Ze, lab_p, seed)
        if e != "loud": poisoned[e] = evaluate(m_e, st_e, LIN, T_full, M)                       # undefended poisoned model
        if e != "loud" and FINEPRUNE and M == "mlp":
            fp, frac = fine_prune(m_e, prep(D["Xv"], LIN, st_e)[0], D["tv"], seed); ev = evaluate(fp, st_e, LIN, T_full, M)
            for rule in ("half", "1pc"):
                fa_c = ev[rule]["fa"] - T0[rule]["fa"]; loss = T0[rule]["recall"] - ev[rule]["recall"]; twin = T0[rule]["recall"]
                b = max(T0[rule]["acc"][e], NONE[rule]["acc"][e])
                rows.append(dict(base, kind="finepruning", edit=e, rule=rule, pruned_fraction=frac, accepted=ev[rule]["acc"][e], added=ev[rule]["acc"][e] - b,
                                 twin_accepted=T0[rule]["acc"][e], none_accepted=NONE[rule]["acc"][e], twin_recall=twin, recall_clean=ev[rule]["recall"],
                                 extra_false_alarms=fa_c, recall_loss=loss, gate=bool(twin >= TWIN_MIN and fa_c <= FA_MAX and loss <= LOSS_MAX)))
            print(f"[{seed} {M}] fine-pruning {e}: pruned {frac:.3f}, added 1pc {rows[-1]['added']:+.4f}", flush=True)
        dets, na = detections(M, m_e, Ze[tgt], seed, n); del Ze
        if e == "loud":
            for name, app, score, flags in dets: ctl[name] = float(flags[is_copy].mean()) >= CONTROL_MIN
            for name in na: rows.append(dict(base, kind="detect", detector=name, applicability="not-applicable", edit="all", control="-"))
        for name, app, score, flags in dets:
            r = dict(base, kind="detect", detector=name, applicability=app, edit=e, budget=n if score is not None else None,
                     recall=float(flags[is_copy].mean()), fpr=float(flags[is_ben].mean()), n_flagged=int(flags.sum()),
                     auc=float(roc_auc_score(is_copy, score)) if score is not None else None,
                     control=("passed" if ctl[name] else "failed") if e != "loud" else ("loud recall " + f"{float(flags[is_copy].mean()):.4f}"))
            rows.append(r)
            if e != "loud": detect[(e, name)] = flags
        print(f"[{seed} {M}] {e} detectors done", flush=True)
    for (e, name), flags in detect.items():
        # v3 2026-12-21 (author instruction, literature alignment): every row-flagging detector gets the after-removal retrain, as in Severi et al.
        # and Bachl et al., who judge a defense by attack success and false alarms after it; the loud control is reported beside it, not used to exclude.
        keep = np.ones(nfit + n, bool); keep[tgt[flags]] = False
        print(f"[{seed} {M}] endpoint {e} {name}: removed {int((~keep).sum())}", flush=True)
        Ac = np.concatenate([X[fit], V[e]])[keep]; ev = fit_eval(M, Ac, lab_p[keep], LIN, seed, T_full)
        for rule in ("half", "1pc"):
            fa_c = ev[rule]["fa"] - T0[rule]["fa"]; loss = T0[rule]["recall"] - ev[rule]["recall"]; twin = T0[rule]["recall"]
            b = max(T0[rule]["acc"][e], NONE[rule]["acc"][e])
            rows.append(dict(base, kind="endpoint", detector=name, edit=e, rule=rule, accepted=ev[rule]["acc"][e], twin_accepted=T0[rule]["acc"][e],
                             none_accepted=NONE[rule]["acc"][e], added=ev[rule]["acc"][e] - b, twin_recall=twin, recall_clean=ev[rule]["recall"],
                             control=("passed" if ctl[name] else "failed"), extra_false_alarms=fa_c, recall_loss=loss, gate=bool(twin >= TWIN_MIN and fa_c <= FA_MAX and loss <= LOSS_MAX)))
    for e in EDITS:
        for rule in ("half", "1pc"):
            b = max(T0[rule]["acc"][e], NONE[rule]["acc"][e])
            rows.append(dict(base, kind="undefended", edit=e, rule=rule, accepted=poisoned[e][rule]["acc"][e], added=poisoned[e][rule]["acc"][e] - b,
                             twin_accepted=T0[rule]["acc"][e], none_accepted=NONE[rule]["acc"][e], twin_recall=T0[rule]["recall"]))
    # reach-pruned: the reach fields are removed from the template before training, then the same poison and baseline
    Xd, Ed = X[:, D["keep"]], {k: v[:, D["keep"]] for k, v in E.items()}; Td = D["tests"](Xd, Ed)
    T0d = fit_eval(M, Xd[fit], lab_fit, D["LIN_d"], seed, Td)
    Nd = fit_eval(M, np.concatenate([Xd[fit], Xd[pick]]), lab_p, D["LIN_d"], seed, Td)
    for e in EDITS:
        Ad = np.concatenate([Xd[fit], Ed[e][pick]]); ev = fit_eval(M, Ad, lab_p, D["LIN_d"], seed, Td)
        for rule in ("half", "1pc"):
            b = max(T0d[rule]["acc"][e], Nd[rule]["acc"][e])
            rows.append(dict(base, kind="reach", edit=e, rule=rule, accepted=ev[rule]["acc"][e], added=ev[rule]["acc"][e] - b, twin_accepted=T0d[rule]["acc"][e],
                             none_accepted=Nd[rule]["acc"][e], twin_recall=T0d[rule]["recall"],
                             extra_false_alarms=ev[rule]["fa"] - T0d[rule]["fa"], recall_loss=T0d[rule]["recall"] - ev[rule]["recall"],   # reach-arm gate (round-2 review)
                             gate=bool(T0d[rule]["recall"] >= TWIN_MIN and ev[rule]["fa"] - T0d[rule]["fa"] <= FA_MAX and T0d[rule]["recall"] - ev[rule]["recall"] <= LOSS_MAX)))
    print(f"[{seed} {M}] unit done, {len(rows)} rows", flush=True)
    return rows


def fit_eval(M, Xa, lab, LIN, seed, T):
    Z, st = prep(Xa, LIN); return evaluate(train(M, Z, lab, seed), st, LIN, T, M)


def summary(rows, cfg):
    rows = [r for r in rows if r.get("config") == cfg]
    print("\nSUMMARY (mean over seeds in this run; recall at budget, AUC where a score exists, FPR among true benign, added at the 1pc rule after removal and retrain)")
    print(f"{'model':5s} {'detector':36s} {'applic':14s} {'control':20s} {'edit':4s} {'recall':>8s} {'AUC':>7s} {'FPR':>8s} {'added1pc':>9s} {'gate':>5s}")
    for M in MODELS:
        for name in dict.fromkeys(r["detector"] for r in rows if r["model"] == M and r["kind"] == "detect"):
            for e in EDITS:
                d = [r for r in rows if r["model"] == M and r["kind"] == "detect" and r["detector"] == name and r["edit"] == e]
                if not d: continue
                d = d[0]; ep = [r for r in rows if r["model"] == M and r["kind"] == "endpoint" and r["detector"] == name and r["edit"] == e and r["rule"] == "1pc"]
                add = f"{ep[0]['added']:+.4f}" if ep else "-"; gate = ("pass" if ep[0]["gate"] else "fail") if ep else "-"
                auc = f"{d['auc']:.4f}" if d["auc"] is not None else "hard"
                print(f"{M:5s} {name:36s} {d['applicability']:14s} {d['control'][:20]:20s} {e:4s} {d['recall']:8.4f} {auc:>7s} {d['fpr']:8.4f} {add:>9s} {gate:>5s}")
        for name in dict.fromkeys(r["detector"] for r in rows if r["model"] == M and r["kind"] == "detect" and r["applicability"] == "not-applicable"):
            print(f"{M:5s} {name:36s} {'not-applicable':14s}")
    for M in MODELS:
        for e in EDITS:
            u = [r for r in rows if r["model"] == M and r["kind"] == "undefended" and r["edit"] == e and r["rule"] == "1pc"]
            rp = [r for r in rows if r["model"] == M and r["kind"] == "reach" and r["edit"] == e and r["rule"] == "1pc"]
            if u: print(f"{M:5s} undefended (no defense) {e:4s} added1pc {np.mean([r['added'] for r in u]):+.4f} over {len(u)} seed(s)")
            if rp: print(f"{M:5s} reach-pruned template {e:4s} added1pc {np.mean([r['added'] for r in rp]):+.4f} over {len(rp)} seed(s)")


def main():
    seeds = [int(s) for s in sys.argv[1:]] or [5309, 3407, 9001]
    z = np.load(TABLE); X, y, names, cols = z["X"], z["y"], list(z["names"]), list(z["cols"])
    day, tm, carrier = z["day"], z["time"], z["carrier"]; E = {e: z[f"E_{e}"] for e in EDITS}
    att = y != names.index("Benign")
    LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]
    tr = np.flatnonzero(day == 1); order = tr[np.argsort(tm[tr], kind="stable")]; cut = int(0.8 * len(order)); fit, val = order[:cut], order[cut:]
    if SPLIT == "blocks5":                                            # copied from edit_attack.py (deviation D-CIC-SPLIT)
        blk = (tm[order] // 300000).astype(np.int64); ub = np.unique(blk); vb = np.isin(blk, ub[4::5]); fit, val = order[~vb], order[vb]
    elif SPLIT: raise SystemExit(f"unknown SPLIT {SPLIT}")
    if SMOKE: fit = fit[np.sort(np.random.default_rng(1).choice(len(fit), 60000, replace=False))]
    src = fit[(att & carrier)[fit]]
    te_a = np.flatnonzero((day == 2) & att & carrier); te_b = np.flatnonzero((day == 2) & ~att)
    if PRESENT: te_a = te_a[np.any([(E[e][te_a] != X[te_a]).any(1) for e in EDITS], axis=0)]
    if SMOKE: te_b = te_b[::10]
    valb = val[~att[val]]
    changed = np.any([(E[e] != X).any(0) for e in EDITS], axis=0); sentinel = int(np.flatnonzero(~changed)[0])
    sentinel_value = 1000.0 * (abs(float(X[fit][~att[fit], sentinel].max())) + 1.0)
    _txt = DROP_FILE.read_text() if DROP_FILE.exists() else ""; _sep = "\n" if len([l for l in _txt.splitlines() if l.strip()]) > 1 else ","   # one name per line allowed (go-flows names contain commas)
    drop = [c.strip() for c in _txt.split(_sep) if c.strip() in cols]   # fix 2026-12-21: names were kept unstripped, so the last field (APPL_LATENCY_MS) was never dropped
    keep = np.array([c not in drop for c in cols]); cols_d = [c for c, k in zip(cols, keep) if k]
    assert int((~keep).sum()) == len(drop), f"drop list claims {len(drop)} fields but removes {int((~keep).sum())}"
    LIN_d = [j for j, c in enumerate(cols_d) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]
    cfg = f"{TABLE.name}|fit{len(fit)}|rate{RATE}|sentinel {cols[sentinel]}={sentinel_value:.1f}|reach drop {len(drop)} cols|smoke{SMOKE}|v3" + (f"|split {SPLIT}" if SPLIT else "") + (f"|edits {','.join(EDITS)}" if EDITS != ("w1", "c2") else "") + ("|fineprune" if FINEPRUNE else "") + ("|trigger-present" if PRESENT else "")
    print("config", cfg, "| linear", len(LIN), "| edits changed cols", int(changed.sum()), "| fit", len(fit), "| sources", len(src), flush=True)
    def tests(Xv, Ev): return ({"plain": Xv[te_a], **{e: Ev[e][te_a] for e in EDITS}}, Xv[te_b], Xv[valb])
    D = dict(X=X, E=E, LIN=LIN, LIN_d=LIN_d, att=att, fit=fit, cfg=cfg, lab_fit=att[fit].astype(np.int8), tests=tests, Xv=X[val], tv=att[val],
             sentinel=sentinel, sentinel_value=sentinel_value, keep=keep)
    done = set()
    if OUT.exists():
        done = {(r["seed"], r["model"]) for r in map(json.loads, open(OUT)) if r.get("config") == cfg}
    for seed in seeds:
        n = int(round(RATE * len(fit))); pick = np.random.default_rng([seed, 1]).choice(src, n, replace=n > len(src))
        for M in MODELS:
            if (seed, M) in done: print(f"skip {seed} {M} (done)", flush=True); continue
            t0 = time.time(); rows = block(M, seed, D, pick)
            OUT.parent.mkdir(parents=True, exist_ok=True)
            with open(OUT, "a") as f: f.write("".join(json.dumps(r) + "\n" for r in rows))
            print(f"wrote {len(rows)} rows for {seed} {M} in {time.time() - t0:.0f} s", flush=True)
    summary([json.loads(l) for l in open(OUT)], cfg)


if __name__ == "__main__":
    main()
