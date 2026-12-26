"""usage: judge.py TABLEDIR NPROBE.jsonl GOFLOWS.jsonl"""
import json, sys, numpy as np
SEEDS = [2711, 4421, 6029, 7457, 8663]
def load(f): q = {(r["seed"], r["poison"]): r for r in map(json.loads, open(f))}; assert set(q) == {(s, k) for s in SEEDS for k in ("twin", "none", "typed", "p1")}, "runs missing"; return q
def facts(tab):
    z = np.load(tab); X, T, cols = z["X"], z["T"], list(z["cols"]); gf = "ttl" in z.files; NT = list(z["ttl"]) if gf else ["MIN_TTL", "MAX_TTL"]; i = [cols.index(c) for c in NT]; k = len(i); att = z["y"] != list(z["names"]).index("Benign"); pk = X[:, cols.index("apply(packetTotalCount,forward)" if gf else "IN_PKTS")]
    te = (z["day"] == 2) & att & (pk >= 2) & z["attacker_starts"]; ch = lambda t: float((t[te] != X[te][:, i]).any(1).mean()); return int(te.sum()), int(((z["day"] == 2) & ~att).sum()), ch(T[:, :k]), ch(T[:, k:])
def judge(q, fx, rec):
    na, nb, r1, r2 = fx; o = []; word = {"typed90": True, "gap": True, "reach": True, "read": na >= 500 and nb >= 500, "gf": True, "p2": True}
    for s in SEEDS:
        R = lambda k, l="half": q[s, k]["rules"][l]; A = lambda k, v, l="half": R(k, l)["accepted_all"][v] / R(k, l)["of_all"]; t = R("typed"); ty, p1, p2, pl = (A("typed", v) for v in ("typed", "p1", "p2", "plain"))
        c = lambda v: max(A("twin", v), A("none", v)); ok = t["extra_false_alarms"] <= .02 and t["recall_loss"] <= .02 and R("twin")["recall"] >= .70
        word["read"] &= ok and ty >= .5; word["typed90"] &= ty >= .9; word["gap"] &= ty - p1 >= .5; word["reach"] &= p1 - pl <= r1 + .02; word["gf"] &= abs(ty - p1) <= .05 and p1 - c("p1") >= .5; word["p2"] &= p2 - c("p2") >= .5
        o.append(f"  seed {s} at 0.5 typed {ty:.4f} packet1 {p1:.4f} packet2 {p2:.4f} unedited {pl:.4f} | controls p1 {c('p1'):.4f} p2 {c('p2'):.4f} | recall {R('twin')['recall']:.4f} loss {t['recall_loss']:.4f} extra false alarms {t['extra_false_alarms']:.4f} health {ok} | strict typed {A('typed','typed','1pc'):.4f} packet1 {A('typed','p1','1pc'):.4f} packet2 {A('typed','p2','1pc'):.4f} unedited {A('typed','plain','1pc'):.4f} controls p1 {max(A('twin','p1','1pc'),A('none','p1','1pc')):.4f}")
    if rec == "nprobe": v = "NOT READABLE" if not word["read"] else "SAME GAP" if word["typed90"] and word["gap"] and word["reach"] else "NO GAP" if not word["gap"] else "PARTLY"; v += "; packet 2 " + ("WORKS" if word["p2"] else "DOES NOT REACH THE CRITERION")
    else: v = "NOT READABLE" if not word["read"] else "AS SAID" if word["gf"] else "NOT AS SAID"
    return [f"{rec}: test attacks {na}, normal test rows {nb}, records changed by packet-1 edit {r1:.4f}, by packet-2 edit {r2:.4f}"] + o + [f"VERDICT {rec}: {v}"]
if __name__ == "__main__":
    d = sys.argv[1]
    for rec, f in (("nprobe", sys.argv[2]), ("goflows", sys.argv[3])): print("\n".join(judge(load(f), facts(f"{d}/genis_{rec}.npz"), rec)))
