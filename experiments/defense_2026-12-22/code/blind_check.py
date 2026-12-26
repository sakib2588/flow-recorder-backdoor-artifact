"""D1 pilot: reach-blind label check. Rules fixed in PREREG_D1_PILOT.md (never tune). Harness code is read only.
usage: C4_ROOT=<worktree> TABLE=.. DROP_FILE=.. EDITS=c2 SPLIT=blocks5 PRESENT=1 MODELS=rf OUT=.. blind_check.py SEED [SEED ..]
Output: JSON lines in OUT, one per arm, condition and rule, then one seed-done row per finished seed."""
import hashlib, json, os, pathlib, sys, time
import numpy as np

sys.path[:0] = [os.path.join(os.environ["C4_ROOT"], "novelty", "recorded"), str(pathlib.Path(__file__).resolve().parent)]
import compare_defenses as C
from sig3 import sig3_keys

T0 = time.time()
RULES = ("strict", "cut")
ADDED_ARMS = ("blind", "all", "random", "match", "undefended")
REACH = 27


def progress(msg):
    print(f"{time.time() - T0:7.0f} s  {msg}", flush=True)


def groups(keys):
    return np.unique(keys, return_inverse=True)[1].ravel()


def folds(keys, seed, k=5):
    """Rows with one key form one group; each group gets one fold, drawn with generator [seed, 5]."""
    g = groups(keys)
    return np.random.default_rng([seed, 5]).integers(0, k, size=int(g.max()) + 1)[g]


def one_fold_per_group(keys, fold):
    g = groups(keys)
    return len({(a, b) for a, b in zip(g.tolist(), fold.tolist())}) == int(g.max()) + 1


def label_drop(scores, lab):
    """A benign-labeled row whose held-out score is at least 0.5 is dropped."""
    return (lab == 0) & (scores >= 0.5)


def match_flags(keys, lab):
    """A benign-labeled row is dropped if any attack-labeled row has the same key."""
    attack = set(keys[lab == 1].tolist())
    return (lab == 0) & np.array([k in attack for k in keys.tolist()], bool)


def view_lin(view, LIN):
    """Column indices of LIN re-numbered to their positions inside view."""
    pos = {c: i for i, c in enumerate(np.asarray(view).tolist())}
    return [pos[c] for c in LIN if c in pos]


def oof_scores(X, lab, view, LIN, fold, seed):
    """Held-out score of every row, from a forest trained on the other folds with the inputs in view only."""
    Xv = X[:, view]; LIN_v = view_lin(view, LIN); out = np.zeros(len(lab), np.float32)
    for f in np.unique(fold):
        tr, ho = fold != f, fold == f
        Z, st = C.prep(Xv[tr], LIN_v)
        m = C.train("rf", Z, lab[tr], seed)
        out[ho] = m.score(C.prep(Xv[ho], LIN_v, st)[0])
        progress(f"forest seed {seed} fold {f} inputs {len(view)}")
        del Z, m
    return out


def gate(ev, twin):
    """Health gate against the clean twin, constants of compare_defenses."""
    return bool(twin["recall"] >= C.TWIN_MIN and twin["recall"] - ev["recall"] <= C.LOSS_MAX and ev["fa"] - twin["fa"] <= C.FA_MAX)


def make_evaluate(XA):
    """Copy of allatt.evaluate: recall over all day-2 attacks (XA), accepted shares of the edited test set (key c2)."""
    def evaluate(m, st, LIN, T, M):
        te, ben, vb = T; s = lambda Q: m.score(C.prep(Q, LIN, st)[0])
        sc = {v: s(q) for v, q in te.items()}; sa = s(XA); sb = s(ben); svb = s(vb); out = {}
        for rule, thr in (("strict", float(np.quantile(svb, 0.99, method="higher"))), ("cut", 0.5)):
            out[rule] = dict(recall=float((sa > thr).mean()), recall_scored=float((sc["plain"] > thr).mean()), fa=float((sb > thr).mean()),
                             acc={v: float((~(q > thr)).mean()) for v, q in sc.items()})
        return out
    return evaluate


def setup():
    z = np.load(C.TABLE)
    X, y = z["X"], z["y"]; names = [str(n) for n in z["names"]]; cols = [str(c) for c in z["cols"]]
    day, tm, carrier = z["day"], z["time"], z["carrier"]
    assert C.EDITS == ("c2",) and C.SPLIT == "blocks5" and C.PRESENT and C.SMOKE in (0, 1), (C.EDITS, C.SPLIT, C.PRESENT, C.SMOKE)
    assert np.isfinite(X).all(), "the table holds values that are not finite"
    E = z["E_c2"]; att = y != names.index("Benign")
    LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]
    tr = np.flatnonzero(day == 1); order = tr[np.argsort(tm[tr], kind="stable")]; cut = int(0.8 * len(order)); fit, val = order[:cut], order[cut:]
    if C.SPLIT == "blocks5":
        blk = (tm[order] // 300000).astype(np.int64); ub = np.unique(blk); vb = np.isin(blk, ub[4::5]); fit, val = order[~vb], order[vb]
    elif C.SPLIT: raise SystemExit(f"unknown SPLIT {C.SPLIT}")
    if C.SMOKE: fit = fit[np.sort(np.random.default_rng(1).choice(len(fit), 60000, replace=False))]
    src = fit[(att & carrier)[fit]]
    te_a = np.flatnonzero((day == 2) & att & carrier)
    if C.PRESENT: te_a = te_a[(E[te_a] != X[te_a]).any(1)]
    te_b = np.flatnonzero((day == 2) & ~att)
    if C.SMOKE: te_b = te_b[::10]
    valb = val[~att[val]]
    C.evaluate = make_evaluate(X[(day == 2) & att])
    txt = C.DROP_FILE.read_text(); sep = "\n" if len([l for l in txt.splitlines() if l.strip()]) > 1 else ","
    drop = [c.strip() for c in txt.split(sep) if c.strip() in cols]
    keep = np.array([c not in drop for c in cols])
    assert (~keep).sum() == len(drop) == REACH, ((~keep).sum(), len(drop))
    cfg = (f"{C.TABLE.name}|fit{len(fit)}|rate{C.RATE}|edits {','.join(C.EDITS)}|split {C.SPLIT}|reach {len(drop)} cols {hashlib.md5(chr(10).join(sorted(drop)).encode()).hexdigest()[:8]}"
           f"|smoke{C.SMOKE}|present{int(C.PRESENT)}|D1v2")
    return dict(X=X, E=E, y=y, names=names, att=att, LIN=LIN, fit=fit, src=src, blind=np.flatnonzero(keep), cfg=cfg,
                T=({"plain": X[te_a], "c2": E[te_a]}, X[te_b], X[valb]))


def masks(XT, lab, seed, views, arms, LIN):
    """Drop mask per arm on training rows XT. All arms of one condition share the folds."""
    keys = sig3_keys(XT[:, views["blind"]]); fold = folds(keys, seed)
    assert one_fold_per_group(keys, fold), "a key group is split between folds"
    out = {}
    for arm in arms:
        out[arm] = match_flags(keys, lab) if arm == "match" else label_drop(oof_scores(XT, lab, views[arm], LIN, fold, seed), lab)
        assert (lab[out[arm]] == 0).all()
    return out


def arm_rows(seed, cond, arm, res, twin, none, cfg, dropped=None, nB=0, benign_total=0, yc=None, names=None, visible=None):
    rows = []
    for rule in RULES:
        r, t = res[rule], twin[rule]
        acc, tacc = r["acc"]["c2"], t["acc"]["c2"]
        nacc = none[rule]["acc"]["c2"] if none is not None else None
        row = dict(kind="arm", seed=seed, condition=cond, arm=arm, rule=rule, accepted=acc, twin_accepted=tacc, none_accepted=nacc,
                   added=acc - max(tacc, nacc) if arm in ADDED_ARMS and nacc is not None else None,
                   twin_recall=t["recall"], recall=r["recall"], recall_loss=t["recall"] - r["recall"], extra_false_alarms=r["fa"] - t["fa"],
                   gate=gate(r, t), copies_dropped_share=None, benign_dropped_share=None, benign_dropped_n=None,
                   copies_dropped_by_class=None, visible_edit_fields=visible, config=cfg)
        if dropped is not None:
            db = dropped[:nB]; row["benign_dropped_n"] = int(db.sum()); row["benign_dropped_share"] = float(db.sum() / benign_total)
            if yc is not None:
                dc = dropped[nB:]; row["copies_dropped_share"] = float(dc.mean())
                row["copies_dropped_by_class"] = {names[c]: [int(dc[yc == c].sum()), int((yc == c).sum()), float(dc[yc == c].mean())] for c in np.unique(yc)}   # dropped, all, share
        rows.append(row)
    return rows


def run_seed(seed, S):
    X, E, att, LIN, cfg = S["X"], S["E"], S["att"], S["LIN"], S["cfg"]; W = X.shape[1]; T = S["T"]
    n = int(round(C.RATE * len(S["fit"])))
    assert n <= len(S["src"]), "not enough attack flows to pick without replacement"
    pick = np.random.default_rng([seed, 1]).choice(S["src"], n, replace=n > len(S["src"]))
    Bro = S["fit"][~np.isin(S["fit"], pick)]
    assert not np.isin(pick, Bro).any(), "an original is left in the base"
    nB = len(Bro); attB = att[Bro]; benign_total = int((~attB).sum()); lab_B = attB.astype(np.int8)
    yc = S["y"][pick]; changed = (E[pick] != X[pick]).any(0)
    hidden = np.random.default_rng([seed, 27]).choice(W, REACH, replace=False)
    views = {"blind": S["blind"], "all": np.arange(W), "random": np.setdiff1d(np.arange(W), hidden)}
    vis = {a: int(changed[v].sum()) for a, v in views.items()}; vis["match"] = vis["blind"]
    assert vis["blind"] == 0, "the blind view still shows a field the edit changes"
    XB = X[Bro]
    twin = C.fit_eval("rf", XB, lab_B, LIN, seed, T); progress(f"forest seed {seed} twin")
    rows = arm_rows(seed, "CLEAN", "twin", twin, twin, None, cfg) + arm_rows(seed, "MAIN", "twin", twin, twin, None, cfg)
    m = masks(XB, lab_B, seed, views, ("blind", "all", "match"), LIN)
    for arm in ("blind", "all", "match"):
        k = ~m[arm]; res = C.fit_eval("rf", XB[k], lab_B[k], LIN, seed, T); progress(f"forest seed {seed} CLEAN {arm}")
        rows += arm_rows(seed, "CLEAN", arm, res, twin, None, cfg, dropped=m[arm], nB=nB, benign_total=benign_total, visible=vis[arm])
    del m
    XP = np.vstack([XB, E[pick]]); lab_P = np.r_[lab_B, np.zeros(n, np.int8)]    # poisoned base: copies carry the benign label
    und = C.fit_eval("rf", XP, lab_P, LIN, seed, T); progress(f"forest seed {seed} MAIN undefended")
    m = masks(XP, lab_P, seed, views, ("blind", "all", "random", "match"), LIN)
    defended = {}
    for arm in ("blind", "all", "random", "match"):
        k = ~m[arm]; defended[arm] = C.fit_eval("rf", XP[k], lab_P[k], LIN, seed, T); progress(f"forest seed {seed} MAIN {arm}")
    del XP
    XN = np.vstack([XB, X[pick]])     # label-noise control: the unedited originals of the picks, benign label, no trigger
    none = C.fit_eval("rf", XN, lab_P, LIN, seed, T); progress(f"forest seed {seed} MAIN none")
    del XN, XB
    rows += arm_rows(seed, "MAIN", "undefended", und, twin, none, cfg)
    rows += arm_rows(seed, "MAIN", "none", none, twin, None, cfg)
    for arm in ("blind", "all", "random", "match"):
        rows += arm_rows(seed, "MAIN", arm, defended[arm], twin, none, cfg, dropped=m[arm], nB=nB, benign_total=benign_total,
                         yc=yc, names=S["names"], visible=vis[arm])
    return rows


def main():
    seeds = [int(s) for s in sys.argv[1:]]
    OUT = pathlib.Path(os.environ["OUT"])
    S = setup()
    done = set()
    if OUT.exists():
        done = {r["seed"] for r in (json.loads(l) for l in OUT.read_text().splitlines() if l.strip())
                if r["kind"] == "seed-done" and r["config"] == S["cfg"]}
    for seed in seeds:
        if seed in done: progress(f"skip seed {seed} (finished with this config)"); continue
        t0 = time.time(); rows = run_seed(seed, S)
        rows.append(dict(kind="seed-done", seed=seed, config=S["cfg"], seconds=round(time.time() - t0, 1)))
        OUT.parent.mkdir(parents=True, exist_ok=True)
        with open(OUT, "a") as f: f.write("".join(json.dumps(r) + "\n" for r in rows))
        progress(f"seed {seed} done in {rows[-1]['seconds']} s")


if __name__ == "__main__":
    main()
