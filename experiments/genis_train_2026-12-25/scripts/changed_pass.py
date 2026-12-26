"""After the result, on stored counts only: is (accepted with edit) - (accepted without) the number of test records that the edit changes? Model poisoned with the typed trigger."""
import json, numpy as np, sys, os
def go(tab, js, name):
    z = np.load(tab); X, T, cols = z["X"], z["T"], list(z["cols"]); i = [cols.index(c) for c in ("MIN_TTL", "MAX_TTL")]; att = z["y"] != list(z["names"]).index("Benign"); oa = bool(z["only_attacker"]) if "only_attacker" in z.files else False
    te = (z["day"] == 2) & att & (X[:, cols.index("IN_PKTS")] >= 2) & z["attacker_starts"]
    c = [int((T[te][:, k:k + 2] != X[te][:, i]).any(1).sum()) for k in (0, 2)]; print(name, "test attacks", te.sum(), "changed by packet 1", c[0], "by packet 2", c[1])
    for l in open(js):
        r = json.loads(l)
        if r["poison"] == "typed":
            for th in ("half", "1pc"): a = r["rules"][th]; v = a["accepted_all"]; print("  ", r["seed"], th, "of", a["of_all"], "p1 minus unedited", v["p1"] - v["plain"], "p2 minus unedited", v["p2"] - v["plain"], "typed", v["typed"])
go("genis_train_2026-12-25/out/genis_nprobe.npz", "genis_train_2026-12-25/out/nprobe.jsonl", "GeNIS")
