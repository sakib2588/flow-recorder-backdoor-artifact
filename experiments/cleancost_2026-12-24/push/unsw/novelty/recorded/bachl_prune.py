"""Published baseline: Bachl et al. 2019 RF pruning (variant 3), on the same data, split, poison and baselines as compare_defenses.py v3.
Variant 3 (their Section 4.3): prune leaves that vote benign, least used on a clean validation set first, shallower first on ties.
Pruning a leaf routes its parent to the sibling (the leaf is removed). Leaves are pruned in fixed order, cumulatively, at fractions FRACS
of each tree's benign leaves. Operating point fixed before results (2026-12-21): the largest fraction whose clean-validation recall loss
and false-alarm increase (score cut 0.5, against the unpruned poisoned model) both stay <= 0.02. The full sweep is also written.
Endpoint: added = accepted(edit) - max(twin, none), at the half and 1pc rules, exactly as compare_defenses.py.
One unit = (seed, edit); appended to OUT and skipped on re-run under the same config. Env: as compare_defenses.py (TABLE, DROP_FILE unused,
EDITS, SPLIT, PRESENT, SMOKE, OUT)."""
import copy, json, os, pathlib, sys, time
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import compare_defenses as C

FRACS = (0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 0.95, 0.99)
OUT = pathlib.Path(os.environ.get("OUT", C.ROOT / "results/recorded/confirm/bachl_prune_unsw.jsonl"))


def prune_order(tree, Zval):
    """Benign-voting leaves of one sklearn tree, in variant-3 order: usage on validation ascending, then depth ascending."""
    t = tree.tree_; left, right = t.children_left, t.children_right
    depth = np.zeros(t.node_count, int); parent = np.full(t.node_count, -1)
    for i in range(t.node_count):
        for c in (left[i], right[i]):
            if c >= 0: depth[c] = depth[i] + 1; parent[c] = i
    leaves = np.flatnonzero(left < 0)
    benign = leaves[t.value[leaves, 0, 0] > t.value[leaves, 0, 1]]          # class 0 = benign
    use = np.bincount(tree.apply(Zval), minlength=t.node_count)
    order = benign[np.lexsort((depth[benign], use[benign]))]
    return order, parent


def prune_leaf(tree, leaf, parent, pruned):
    """Route the parent of `leaf` to its sibling, unless the sibling is already gone (then keep the leaf)."""
    t = tree.tree_; p = parent[leaf]
    if p < 0: return False
    sib = t.children_right[p] if t.children_left[p] == leaf else t.children_left[p]
    if sib in pruned: return False
    t.threshold[p] = np.inf if sib == t.children_left[p] else -np.inf      # x <= +inf always goes left; x <= -inf always goes right
    pruned.add(leaf); return True


def zero_use_count(order, use):
    """Length of the prefix of `order` (usage ascending) whose leaves no validation row reaches."""
    k = 0
    while k < len(order) and use[order[k]] == 0: k += 1
    return k


def poison_share(poison_leaves, pruned):
    """Mean over trees of the share of poison copies whose (unpruned-model) leaf has been pruned."""
    return float(np.mean([np.isin(lv, list(pr)).mean() if pr else 0.0 for lv, pr in zip(poison_leaves, pruned)]))


def random_order(order, rng):
    """Control: the same benign leaves in random order (round-2 review: does any pruning remove the backdoor?)."""
    return rng.permutation(order)


def main():
    seeds = [int(s) for s in sys.argv[1:]] or [5309, 3407, 9001]
    z = np.load(C.TABLE); X, y, names, cols = z["X"], z["y"], list(z["names"]), list(z["cols"])
    day, tm, carrier = z["day"], z["time"], z["carrier"]; E = {e: z[f"E_{e}"] for e in C.EDITS}
    att = y != names.index("Benign")
    LIN = [j for j, c in enumerate(cols) if any(s in c for s in ("TTL", "WIN", "FLAGS", "Cwr", "tcpSyn", "tcpAck", "tcpFin"))]
    tr = np.flatnonzero(day == 1); order = tr[np.argsort(tm[tr], kind="stable")]; cut = int(0.8 * len(order)); fit, val = order[:cut], order[cut:]
    if C.SPLIT == "blocks5":
        blk = (tm[order] // 300000).astype(np.int64); ub = np.unique(blk); vb = np.isin(blk, ub[4::5]); fit, val = order[~vb], order[vb]
    elif C.SPLIT: raise SystemExit(f"unknown SPLIT {C.SPLIT}")
    if C.SMOKE: fit = fit[np.sort(np.random.default_rng(1).choice(len(fit), 60000, replace=False))]
    src = fit[(att & carrier)[fit]]
    te_a = np.flatnonzero((day == 2) & att & carrier); te_b = np.flatnonzero((day == 2) & ~att)
    if C.PRESENT: te_a = te_a[np.any([(E[e][te_a] != X[te_a]).any(1) for e in C.EDITS], axis=0)]
    if C.SMOKE: te_b = te_b[::10]
    valb = val[~att[val]]
    T = ({"plain": X[te_a], **{e: E[e][te_a] for e in C.EDITS}}, X[te_b], X[valb])
    cfg = f"{C.TABLE.name}|fit{len(fit)}|rate{C.RATE}|bachl-v4|fracs{len(FRACS)}|smoke{C.SMOKE}" + (f"|split {C.SPLIT}" if C.SPLIT else "") + ("|trigger-present" if C.PRESENT else "")
    print("config", cfg, "| fit", len(fit), "| validation", len(val), flush=True)
    done = {(r["seed"], r["edit"]) for r in map(json.loads, open(OUT)) if r.get("config") == cfg} if OUT.exists() else set()
    for seed in seeds:
        n = int(round(C.RATE * len(fit))); pick = np.random.default_rng([seed, 1]).choice(src, n, replace=n > len(src))   # same draw as compare_defenses.py
        lab_fit = att[fit].astype(np.int8); lab_p = np.concatenate([lab_fit, np.zeros(n, np.int8)])
        if all((seed, e) in done for e in C.EDITS): print(f"skip {seed} (done)", flush=True); continue
        T0 = C.fit_eval("rf", X[fit], lab_fit, LIN, seed, T)
        NONE = C.fit_eval("rf", np.concatenate([X[fit], X[pick]]), lab_p, LIN, seed, T)
        for e in C.EDITS:
            if (seed, e) in done: continue
            t0 = time.time(); Ze, st = C.prep(np.concatenate([X[fit], E[e][pick]]), LIN); m = C.train("rf", Ze, lab_p, seed); del Ze
            Zval = C.prep(X[val], LIN, st)[0]; yval = att[val]
            use_recall = int(yval.sum()) >= 100                                  # UNSW's time-ordered validation slice holds no attacks
            def val_stats():
                p = m.m.predict_proba(Zval)[:, 1] > 0.5; return (float(p[yval].mean()) if use_recall else 0.0), float(p[~yval].mean())
            r0, f0 = val_stats()
            ev0 = C.evaluate(m, st, LIN, T, "rf")
            def cost(ev): return {r: dict(accepted=ev[r]["acc"][e], extra_fa=ev[r]["fa"] - T0[r]["fa"], recall_loss=T0[r]["recall"] - ev[r]["recall"]) for r in ("half", "1pc")}
            base = [prune_order(est, Zval) for est in m.m.estimators_]; nb = sum(len(o) for o, _ in base)
            uses = [np.bincount(est.apply(Zval), minlength=est.tree_.node_count) for est in m.m.estimators_]
            Zp = C.prep(E[e][pick], LIN, st)[0]; pleaves = [est.apply(Zp) for est in m.m.estimators_]; del Zp
            pristine = copy.deepcopy(m.m.estimators_)                           # every variant starts from the same unpruned poisoned forest
            def run(orders, steps):
                m.m.estimators_ = copy.deepcopy(pristine); pruned = [set() for _ in orders]; pos = [0] * len(orders); out = []
                for label, stops in steps:
                    for i, est in enumerate(m.m.estimators_):
                        o, par = orders[i]
                        while pos[i] < stops[i]: prune_leaf(est, o[pos[i]], par, pruned[i]); pos[i] += 1
                    vr, vf = val_stats(); ev = C.evaluate(m, st, LIN, T, "rf")
                    out.append(dict(frac=label, val_recall=vr, val_fa=vf, ev=ev, test=cost(ev), leaves_pruned=int(sum(len(q) for q in pruned)), poison_share=poison_share(pleaves, pruned)))
                    print(f"[{seed} {e}] {label} val FA {vf:.4f} | 1pc acc {ev['1pc']['acc'][e]:.4f} xFA {out[-1]['test']['1pc']['extra_fa']:.4f} | pruned {out[-1]['leaves_pruned']}/{nb} poison share {out[-1]['poison_share']:.3f}", flush=True)
                return out
            steps = [(f, [int(round(f * len(o))) for o, _ in base]) for f in FRACS]
            sweep = [dict(frac=0.0, val_recall=r0, val_fa=f0, ev=ev0, test=cost(ev0), leaves_pruned=0, poison_share=0.0)] + run(base, steps)
            rng = np.random.default_rng([seed, 7])
            rsweep = run([(random_order(o, rng), par) for o, par in base], steps)        # control: same counts, random leaves
            zpt = run(base, [("zero-use", [zero_use_count(o, u) for (o, _), u in zip(base, uses)])])[0]   # pre-registered rule-based point (2026-12-21)
            m.m.estimators_ = pristine
            ok = [s for s in sweep[1:] if (not use_recall or r0 - s["val_recall"] <= C.LOSS_MAX) and s["val_fa"] - f0 <= C.FA_MAX]
            pt = ok[-1] if ok else None
            rows = []
            for rule in ("half", "1pc"):
                b = max(T0[rule]["acc"][e], NONE[rule]["acc"][e])
                cv = lambda sw: [dict(frac=s["frac"], val_recall=s["val_recall"], val_fa=s["val_fa"], leaves_pruned=s["leaves_pruned"], poison_share=s["poison_share"], **s["test"][rule]) for s in sw]
                curve, curve_random = cv(sweep), cv(rsweep)
                zt = zpt["test"][rule]; zero_use = dict(zt, added=zt["accepted"] - b, leaves_pruned=zpt["leaves_pruned"], benign_leaves=nb, poison_share=zpt["poison_share"], val_fa=zpt["val_fa"],
                                                       gate=bool(T0[rule]["recall"] >= C.TWIN_MIN and zt["extra_fa"] <= C.FA_MAX and zt["recall_loss"] <= C.LOSS_MAX))
                row = dict(seed=seed, model="rf", config=cfg, kind="bachl", detector="Bachl RF pruning (variant 3)", edit=e, rule=rule, val_attacks=int(yval.sum()), stop_rule=("recall and false alarms" if use_recall else "false alarms only (no validation attacks)"),
                           twin_accepted=T0[rule]["acc"][e], none_accepted=NONE[rule]["acc"][e], twin_recall=T0[rule]["recall"], benign_leaves=nb, curve=curve, curve_random=curve_random, zero_use=zero_use)
                if pt is None: row.update(chosen_frac=None, note="no fraction met the validation rule")
                else:
                    ev = pt["ev"]; fa_c = ev[rule]["fa"] - T0[rule]["fa"]; loss = T0[rule]["recall"] - ev[rule]["recall"]
                    row.update(chosen_frac=pt["frac"], accepted=ev[rule]["acc"][e], added=ev[rule]["acc"][e] - b, recall_clean=ev[rule]["recall"],
                               extra_false_alarms=fa_c, recall_loss=loss, gate=bool(T0[rule]["recall"] >= C.TWIN_MIN and fa_c <= C.FA_MAX and loss <= C.LOSS_MAX))
                rows.append(row)
            OUT.parent.mkdir(parents=True, exist_ok=True)
            with open(OUT, "a") as fh: fh.write("".join(json.dumps(r) + "\n" for r in rows))
            print(f"[{seed} {e}] wrote; chosen frac {pt['frac'] if pt else None}; added 1pc {rows[1].get('added')}; {time.time() - t0:.0f} s", flush=True)


if __name__ == "__main__":
    main()
